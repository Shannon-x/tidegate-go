package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"tidegate/internal/config"
	"tidegate/internal/geodata"
	"tidegate/internal/rules"
)

// geoPaths 从 -f 或配置文件里取数据文件路径。
func geoPaths(file, cfgPath string, ip bool) (string, error) {
	if file != "" {
		return file, nil
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return "", err
	}
	p, key := cfg.GeoData.GeoSite, "geodata.geosite"
	if ip {
		p, key = cfg.GeoData.GeoIP, "geodata.geoip"
	}
	if p == "" {
		return "", fmt.Errorf("%s 里没有配置 %s，也可以用 -f 直接指定数据文件", cfgPath, key)
	}
	return p, nil
}

// cmdGeo 查看 geosite.dat / geoip.dat 的内容，方便挑选要用的分类。
func cmdGeo(args []string) error {
	fs := flag.NewFlagSet("geo", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/tidegate/config.yaml", "配置文件路径（从中读取数据文件位置）")
	file := fs.String("f", "", "直接指定数据文件，不读配置")
	ip := fs.Bool("ip", false, "查看 geoip.dat（默认查看 geosite.dat）")
	find := fs.String("find", "", "列出包含这个域名（或 IP）的全部分类")
	limit := fs.Int("n", 50, "查看某个分类时最多显示多少条，0 表示全部")
	names, err := parseInterleaved(fs, args)
	if err != nil {
		return err
	}
	path, err := geoPaths(*file, *cfgPath, *ip)
	if err != nil {
		return err
	}
	if *ip {
		return geoIPCmd(path, *find, names, *limit)
	}
	return geoSiteCmd(path, *find, names, *limit)
}

// parseInterleaved 解析参数，允许选项写在位置参数后面（如 geo netflix -n 0）。
// 标准库的 flag 遇到第一个位置参数就停，这里把剩下的接着解析。
func parseInterleaved(fs *flag.FlagSet, args []string) (positional []string, err error) {
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func printCats(names []string, count func(string) (int, bool), filter string) {
	shown := 0
	for _, n := range names {
		if filter != "" && !strings.Contains(n, filter) {
			continue
		}
		c, _ := count(n)
		fmt.Printf("  %-40s %6d\n", n, c)
		shown++
	}
	fmt.Printf("共 %d 个分类。\n", shown)
}

func geoSiteCmd(path, find string, args []string, limit int) error {
	s, err := geodata.LoadSites(path)
	if err != nil {
		return err
	}
	if find != "" {
		domain := rules.NormalizeDomain(find)
		type hit struct {
			name string
			n    int
			rule string
		}
		var hits []hit
		for _, name := range s.Names() {
			n, _ := s.Count(name)
			var matched string
			err := s.Each(name, func(d *geodata.Domain) error {
				if matched == "" && matchDomain(d, domain) {
					matched = typeName(d.Type) + ":" + d.Value
				}
				return nil
			})
			if err != nil {
				return err
			}
			if matched != "" {
				hits = append(hits, hit{name, n, matched})
			}
		}
		if len(hits) == 0 {
			fmt.Printf("%s 里没有分类包含 %s。\n", path, domain)
			return nil
		}
		sort.Slice(hits, func(i, j int) bool {
			if hits[i].n != hits[j].n {
				return hits[i].n < hits[j].n
			}
			return hits[i].name < hits[j].name
		})
		fmt.Printf("包含 %s 的分类（从小到大）：\n", domain)
		marked := false
		for _, h := range hits {
			note := ""
			if !marked && rules.GeoGroupEligible(h.name, h.n) {
				// 与分类器的规则一致：包含它的最小的非大类分类。
				marked, note = true, "   ← 站点分组（同组域名一起进退）"
			}
			fmt.Printf("  geosite:%-36s %6d 条   命中 %s%s\n", h.name, h.n, h.rule, note)
		}
		return nil
	}
	if len(args) == 0 {
		fmt.Printf("%s 里的 geosite 分类（名称、规则条数）：\n", path)
		printCats(s.Names(), s.Count, "")
		return nil
	}
	for _, name := range args {
		name = strings.TrimPrefix(strings.ToLower(name), "geosite:")
		n, ok := s.Count(name)
		if !ok {
			// 当成关键字，列出名字里包含它的分类。
			fmt.Printf("没有叫 %q 的分类。名字里包含它的有：\n", name)
			printCats(s.Names(), s.Count, name)
			continue
		}
		fmt.Printf("geosite:%s 共 %d 条规则：\n", name, n)
		i := 0
		err := s.Each(name, func(d *geodata.Domain) error {
			if limit > 0 && i >= limit {
				return nil
			}
			i++
			attrs := ""
			if len(d.Attrs) > 0 {
				attrs = "  @" + strings.Join(d.Attrs, " @")
			}
			fmt.Printf("  %s:%s%s\n", typeName(d.Type), d.Value, attrs)
			return nil
		})
		if err != nil {
			return err
		}
		if limit > 0 && n > limit {
			fmt.Printf("  ……其余 %d 条省略（-n 0 显示全部）\n", n-limit)
		}
	}
	return nil
}

func typeName(t geodata.DomainType) string {
	switch t {
	case geodata.Full:
		return "full"
	case geodata.Keyword:
		return "keyword"
	case geodata.Regexp:
		return "regexp"
	default:
		return "domain"
	}
}

func matchDomain(d *geodata.Domain, domain string) bool {
	v := strings.ToLower(d.Value)
	switch d.Type {
	case geodata.Full:
		return domain == v
	case geodata.Suffix:
		return domain == v || strings.HasSuffix(domain, "."+v)
	case geodata.Keyword:
		return strings.Contains(domain, v)
	case geodata.Regexp:
		re, err := regexp.Compile(d.Value)
		return err == nil && re.MatchString(domain)
	}
	return false
}

func geoIPCmd(path, find string, args []string, limit int) error {
	g, err := geodata.LoadIPs(path)
	if err != nil {
		return err
	}
	if find != "" {
		addr, err := netip.ParseAddr(find)
		if err != nil {
			return fmt.Errorf("-find 配合 -ip 时需要给一个 IP 地址")
		}
		addr = addr.Unmap()
		found := false
		for _, name := range g.Names() {
			var hit netip.Prefix
			err := g.Each(name, func(p netip.Prefix) error {
				if !hit.IsValid() && p.Contains(addr) {
					hit = p
				}
				return nil
			})
			if err != nil {
				return err
			}
			if hit.IsValid() {
				n, _ := g.Count(name)
				fmt.Printf("  geoip:%-20s %7d 段   命中 %s\n", name, n, hit)
				found = true
			}
		}
		if !found {
			fmt.Printf("%s 里没有分类包含 %s。\n", path, addr)
		}
		return nil
	}
	if len(args) == 0 {
		fmt.Printf("%s 里的 geoip 分类（名称、地址段条数）：\n", path)
		printCats(g.Names(), g.Count, "")
		return nil
	}
	for _, name := range args {
		name = strings.TrimPrefix(strings.ToLower(name), "geoip:")
		n, ok := g.Count(name)
		if !ok {
			fmt.Printf("没有叫 %q 的分类。名字里包含它的有：\n", name)
			printCats(g.Names(), g.Count, name)
			continue
		}
		fmt.Printf("geoip:%s 共 %d 段：\n", name, n)
		i := 0
		err := g.Each(name, func(p netip.Prefix) error {
			if limit > 0 && i >= limit {
				return nil
			}
			i++
			fmt.Printf("  %s\n", p)
			return nil
		})
		if err != nil {
			return err
		}
		if limit > 0 && n > limit {
			fmt.Printf("  ……其余 %d 段省略（-n 0 显示全部）\n", n-limit)
		}
	}
	return nil
}

// cmdFetchGeo 下载或更新 geosite.dat / geoip.dat，并按发布方给出的 SHA-256 校验。
func cmdFetchGeo(args []string) error {
	fs := flag.NewFlagSet("fetch-geo", flag.ExitOnError)
	cfgPath := fs.String("c", "/etc/tidegate/config.yaml", "配置文件路径（下载到其中 geodata 指向的位置）")
	siteURL := fs.String("geosite-url", "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat", "geosite 数据的下载地址")
	// geoip 默认用 Loyalsoldier 的版本：除了各国地址段，还带 telegram、netflix、google 等服务的地址段，
	// v2fly 官方的 geoip.dat 里没有这些。
	ipURL := fs.String("geoip-url", "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat", "geoip 数据的下载地址")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.GeoData.GeoSite == "" && cfg.GeoData.GeoIP == "" {
		return fmt.Errorf("%s 里没有配置 geodata.geosite 或 geodata.geoip", *cfgPath)
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	type job struct {
		kind, url, path string
		check           func([]byte) (int, error)
	}
	var jobs []job
	if p := cfg.GeoData.GeoSite; p != "" {
		jobs = append(jobs, job{"geosite", *siteURL, p, func(b []byte) (int, error) {
			s, err := geodata.ParseSites(b)
			if err != nil {
				return 0, err
			}
			return len(s.Names()), nil
		}})
	}
	if p := cfg.GeoData.GeoIP; p != "" {
		jobs = append(jobs, job{"geoip", *ipURL, p, func(b []byte) (int, error) {
			g, err := geodata.ParseIPs(b)
			if err != nil {
				return 0, err
			}
			return len(g.Names()), nil
		}})
	}
	for _, j := range jobs {
		data, err := downloadLimit(client, j.url, geodata.MaxFileSize)
		if err != nil {
			return fmt.Errorf("下载 %s 失败：%w", j.url, err)
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		// 发布方在同名的 .sha256sum 文件里给出校验值，格式是“十六进制  文件名”。
		sumFile, err := downloadLimit(client, j.url+".sha256sum", 4096)
		if err != nil {
			return fmt.Errorf("下载 %s 的校验文件失败：%w", j.kind, err)
		}
		fields := bytes.Fields(sumFile)
		if len(fields) == 0 || !strings.EqualFold(string(fields[0]), got) {
			return fmt.Errorf("%s 的 SHA-256 与发布方给出的不一致，没有替换本地文件", j.kind)
		}
		n, err := j.check(data)
		if err != nil {
			return fmt.Errorf("下载到的 %s 数据无法解析，没有替换本地文件：%w", j.kind, err)
		}
		if err := os.MkdirAll(filepath.Dir(j.path), 0o755); err != nil {
			return err
		}
		tmp := j.path + ".tmp"
		if err := os.WriteFile(tmp, data, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, j.path); err != nil {
			return err
		}
		fmt.Printf("已更新 %s：%d 个分类，%.1f MB，SHA-256 %s\n", j.path, n, float64(len(data))/(1<<20), got)
	}
	fmt.Println("运行中的服务用 systemctl reload tidegate（或 kill -HUP）加载新数据。")
	return nil
}
