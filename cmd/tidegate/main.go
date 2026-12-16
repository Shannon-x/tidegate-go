// tidegate 的命令行入口。
//
// 用法：
//
//	tidegate run      -c config.yaml   启动服务
//	tidegate check    -c config.yaml   检查配置、规则，并实测两个出口
//	tidegate classify -c config.yaml example.com ...
//	tidegate fetch-rules -d /etc/tidegate/rules
//	tidegate version
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"tidegate/internal/config"
	"tidegate/internal/exit"
	"tidegate/internal/rules"
	"tidegate/internal/server"
)

var version = "0.3.1"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "run":
		err = cmdRun(args)
	case "check":
		err = cmdCheck(args)
	case "classify":
		err = cmdClassify(args)
	case "fetch-rules":
		err = cmdFetchRules(args)
	case "geo":
		err = cmdGeo(args)
	case "fetch-geo":
		err = cmdFetchGeo(args)
	case "version", "-v", "--version":
		fmt.Println("tidegate", version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误：", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `tidegate

用法：
  tidegate run      -c config.yaml           启动服务
  tidegate check    -c config.yaml           检查配置和规则，并实测两个出口的出口 IP 与延迟
  tidegate classify -c config.yaml 域名...   查看域名会被分到哪一类、走哪个出口
  tidegate fetch-rules -d 规则目录           下载或更新规则里引用的上游域名列表
  tidegate geo      -c config.yaml [分类]    查看 geosite.dat 里有哪些分类、某个分类的内容
                    -find 域名               查某个域名属于哪些分类；加 -ip 查看 geoip.dat
  tidegate fetch-geo -c config.yaml          下载或更新 geosite.dat / geoip.dat（校验 SHA-256）
  tidegate version
`)
}

func loadAll(fs *flag.FlagSet, args []string) (*config.Config, *rules.Classifier, string, error) {
	path := fs.String("c", "/etc/tidegate/config.yaml", "配置文件路径")
	if err := fs.Parse(args); err != nil {
		return nil, nil, "", err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return nil, nil, "", err
	}
	cf, err := rules.Build(cfg)
	if err != nil {
		return nil, nil, "", err
	}
	return cfg, cf, *path, nil
}

func newLogger(level string) *slog.Logger {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(level)); err != nil {
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lv}))
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfg, cf, path, err := loadAll(fs, args)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel)
	for _, cl := range cf.Classes() {
		if cl.Policy == rules.Elastic {
			log.Info("class loaded", "name", cl.Name, "policy", cl.Policy.String(), "rules", cl.RuleCount(),
				"priority", cl.Priority, "shed_start", cl.ShedStart, "shed_end", cl.ShedEnd, "evict", !cl.NoEvict)
			continue
		}
		log.Info("class loaded", "name", cl.Name, "policy", cl.Policy.String(), "rules", cl.RuleCount())
	}
	for _, w := range cf.Warnings() {
		log.Warn(w)
	}
	srv, err := server.New(cfg, cf, log)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 重新加载只替换分类规则；出口、阈值等其他配置需要重启生效。
	reload := func() error {
		ncfg, err := config.Load(path)
		if err != nil {
			return err
		}
		ncf, err := rules.Build(ncfg)
		if err != nil {
			return err
		}
		srv.SetClassifier(ncf)
		for _, w := range ncf.Warnings() {
			log.Warn(w)
		}
		log.Info("rules reloaded")
		return nil
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := reload(); err != nil {
				log.Error("reload failed, keeping current rules", "err", err)
			}
		}
	}()

	if err := srv.ServeAdmin(ctx, reload); err != nil {
		return err
	}
	return srv.Run(ctx)
}

func cmdClassify(args []string) error {
	fs := flag.NewFlagSet("classify", flag.ExitOnError)
	pressure := fs.Float64("p", 0, "假设的压力值（0 到 1）")
	cfg, cf, _, err := loadAll(fs, args)
	if err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("请给出至少一个域名或 IP")
	}
	fmt.Printf("%-36s %-12s %-11s %-6s %-8s %-10s %s\n", "目标", "类别", "策略", "优先级", "出口", "卸载压力", "站点")
	for _, h := range fs.Args() {
		r := server.ExplainWith(cf, h, *pressure, cfg.Residential, cfg.Datacenter)
		shed, prio := "-", "-"
		if r.ShedAt >= 0 {
			shed = strconv.FormatFloat(r.ShedAt, 'f', 2, 64)
		}
		if r.Priority > 0 {
			prio = strconv.Itoa(r.Priority)
		}
		fmt.Printf("%-36s %-12s %-11s %-6s %-8s %-10s %s\n", r.Host, r.Class, r.Policy, prio, r.Exit, shed, r.Site)
	}
	return nil
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	url := fs.String("url", "https://www.cloudflare.com/cdn-cgi/trace", "用来查看出口 IP 的地址")
	skipNet := fs.Bool("offline", false, "只检查配置和规则，不做网络测试")
	cfg, cf, path, err := loadAll(fs, args)
	if err != nil {
		return err
	}
	fmt.Printf("配置文件 %s 检查通过。\n\n流量分类（自上而下匹配，先命中的生效）：\n", path)
	for _, cl := range cf.Classes() {
		extra := ""
		if cl.Policy == rules.Elastic {
			extra = fmt.Sprintf("  优先级 %3d  卸载区间 [%.2f, %.2f]", cl.Priority, cl.ShedStart, cl.ShedEnd)
			if cl.NoEvict {
				extra += "  不驱逐已有连接"
			}
		}
		fmt.Printf("  %-12s %-11s %6d 条规则%s\n", cl.Name, cl.Policy, cl.RuleCount(), extra)
	}
	for _, w := range cf.Warnings() {
		fmt.Println("提示：" + w)
	}
	printShedOrder(cf)
	if *skipNet {
		return nil
	}

	fmt.Println("\n出口实测：")
	ips := map[string]string{}
	failed := false
	for _, name := range []string{cfg.Residential, cfg.Datacenter} {
		ex, err := exit.New(name, cfg.Exits[name], time.Minute)
		if err != nil {
			return err
		}
		fmt.Printf("  [%s] 引流方式：%s", name, ex.Method())
		if si := ex.StatsIface(); si != "" && si != ex.Iface {
			fmt.Printf("；流量统计网卡 %s", si)
		}
		fmt.Println()
		if err := ex.Verify(); err != nil {
			fmt.Printf("    自检失败：%v\n", err)
			failed = true
			continue
		}
		if si := ex.StatsIface(); si != "" {
			if _, _, ok := ex.IfaceBytes(); !ok {
				fmt.Printf("    读不到网卡 %s 的流量计数，占用率信号不会生效\n", si)
				failed = true
			}
		}
		for _, t := range cfg.Probe.Targets {
			host, portStr, _ := net.SplitHostPort(t)
			port, _ := strconv.Atoi(portStr)
			var ip netip.Addr
			if a, err := netip.ParseAddr(host); err == nil {
				ip, host = a, ""
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			start := time.Now()
			c, err := ex.ProbeTCP(ctx, host, ip, uint16(port))
			cancel()
			if err != nil {
				fmt.Printf("    探测 %-22s 失败：%v\n", t, err)
				failed = true
				continue
			}
			c.Close()
			fmt.Printf("    探测 %-22s %.1f ms\n", t, float64(time.Since(start).Microseconds())/1000)
		}
		ip, loc, err := egressIP(ex, *url)
		if err != nil {
			fmt.Printf("    出口 IP 查询失败：%v\n", err)
			failed = true
			continue
		}
		ips[name] = ip
		fmt.Printf("    出口 IP %s %s\n", ip, loc)
	}
	if a, b := ips[cfg.Residential], ips[cfg.Datacenter]; a != "" && a == b {
		fmt.Println("\n警告：两个出口的出口 IP 相同，主线出口的流量并没有真正走隧道。请检查出口的引流设置和本机的策略路由、防火墙打标规则。")
		failed = true
	}
	if failed {
		return fmt.Errorf("出口实测未全部通过")
	}
	fmt.Println("\n两个出口都可用，且出口 IP 不同。")
	return nil
}

// printShedOrder 按压力从低到高列出弹性类的卸载顺序，让“谁先动、谁最后动”一目了然。
func printShedOrder(cf *rules.Classifier) {
	var el []*rules.Class
	for _, cl := range cf.Classes() {
		if cl.Policy == rules.Elastic {
			el = append(el, cl)
		}
	}
	if len(el) < 2 {
		return
	}
	sort.SliceStable(el, func(i, j int) bool {
		if el[i].ShedStart != el[j].ShedStart {
			return el[i].ShedStart < el[j].ShedStart
		}
		return el[i].ShedEnd < el[j].ShedEnd
	})
	fmt.Println("\n拥塞时的卸载顺序（压力值从 0 升到 1；回落时顺序相反）：")
	for i, cl := range el {
		fmt.Printf("  %d. %-12s 压力 %.2f 开始卸载，到 %.2f 全部走备线\n", i+1, cl.Name, cl.ShedStart, cl.ShedEnd)
	}
	fmt.Println("  固定类（pinned）不参与，始终走主线。")
}

// egressIP 经指定出口访问 url，从返回内容里取出口 IP。
// 兼容 Cloudflare trace 格式（ip=...、loc=...）和只返回一个 IP 的服务。
func egressIP(ex *exit.Exit, url string) (ip, loc string, err error) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, portStr, _ := net.SplitHostPort(addr)
			port, _ := strconv.Atoi(portStr)
			if a, perr := netip.ParseAddr(host); perr == nil {
				return ex.DialTCP(ctx, "", a, uint16(port))
			}
			return ex.DialTCP(ctx, host, netip.Addr{}, uint16(port))
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	text := strings.TrimSpace(string(body))
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			ip = v
		}
		if v, ok := strings.CutPrefix(line, "loc="); ok {
			loc = "(" + v + ")"
		}
	}
	if ip == "" {
		if _, perr := netip.ParseAddr(text); perr == nil {
			ip = text
		} else {
			return "", "", fmt.Errorf("无法从返回内容里识别出口 IP")
		}
	}
	return ip, loc, nil
}
