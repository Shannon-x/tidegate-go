// tbhelper 是本地模拟环境用的辅助程序：
//
//	tbhelper serve          在“互联网”命名空间里提供 HTTP、HTTPS、DNS、探测锚点和 UDP 回显
//	tbhelper load  ...      在本机的命名空间里扮演上游程序，经 SOCKS5 产生三类流量并记录结果
//	tbhelper quic  ...      打印一个带指定 SNI 的 QUIC 握手包（十六进制，一行一个数据报）
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tidegate/internal/testutil"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "用法：tbhelper serve | load | quic")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "load":
		load(os.Args[2:])
	case "quic":
		quic(os.Args[2:])
	default:
		os.Exit(2)
	}
}

// ---------------------------------------------------------------- quic

// quic 生成客户端的 QUIC Initial 数据报，供端到端测试经转发链发出。
// -split 时把 ClientHello 拆进两个数据报（浏览器带后量子密钥交换时就是这样）。
func quic(args []string) {
	fs := flag.NewFlagSet("quic", flag.ExitOnError)
	sni := fs.String("sni", "", "ClientHello 里的服务器名，空表示不带 SNI")
	split := fs.Bool("split", false, "拆成两个数据报")
	ver := fs.String("version", "v1", "v1、v2 或 draft29")
	fs.Parse(args)
	version := map[string]uint32{"v1": testutil.QUICv1, "v2": testutil.QUICv2, "draft29": testutil.QUICDraft29}[*ver]
	if version == 0 {
		must(fmt.Errorf("未知的 QUIC 版本 %q", *ver))
	}
	hello, err := testutil.QUICClientHello(*sni)
	must(err)
	dcid := []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}
	if !*split {
		fmt.Println(hex.EncodeToString(testutil.QUICInitial(version, dcid, 0, testutil.QUICCryptoFrame(0, hello), 1200)))
		return
	}
	half := len(hello) / 2
	fmt.Println(hex.EncodeToString(testutil.QUICInitial(version, dcid, 0, testutil.QUICCryptoFrame(0, hello[:half]), 1200)))
	fmt.Println(hex.EncodeToString(testutil.QUICInitial(version, dcid, 1, testutil.QUICCryptoFrame(half, hello[half:]), 1200)))
}

// ---------------------------------------------------------------- serve

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	web := fs.String("web", "192.0.2.10", "网站和 DNS 的 IP")
	anchors := fs.String("anchors", "192.0.2.11:443,192.0.2.12:443", "探测锚点")
	fs.Parse(args)

	// DNS：任意 xxx.test 都解析到网站 IP
	pc, err := net.ListenPacket("udp", *web+":53")
	must(err)
	go testutil.ServeDNS(pc, map[string]netip.Addr{
		"*.test": netip.MustParseAddr(*web),
		// 一个解析到本机的名字，用来验证“域名解析到内网地址”会被拦下。
		"loopback.test": netip.MustParseAddr("127.0.0.1"),
	})

	// 探测锚点：接受连接后立刻关闭
	for _, a := range strings.Split(*anchors, ",") {
		ln, err := net.Listen("tcp", a)
		must(err)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
	}

	// UDP 回显：返回 "来源IP|负载"。443 端口那个用来接 QUIC 握手包，3478 是 STUN 的标准端口。
	for _, port := range []string{":4000", ":443", ":3478"} {
		upc, err := net.ListenPacket("udp", *web+port)
		must(err)
		go func() {
			buf := make([]byte, 4096)
			for {
				n, from, err := upc.ReadFrom(buf)
				if err != nil {
					return
				}
				host, _, _ := net.SplitHostPort(from.String())
				upc.WriteTo([]byte(host+"|"+string(buf[:n])), from)
			}
		}()
	}

	// TCP 443 和 4000：读到客户端的首包后回一行 "来源IP\n" 就关闭。
	// 不是真的 TLS，只用来看带着 ClientHello 的连接是从哪个出口来的。
	for _, port := range []string{":443", ":4000"} {
		ln, err := net.Listen("tcp", *web+port)
		must(err)
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					c.SetDeadline(time.Now().Add(5 * time.Second))
					if _, err := c.Read(make([]byte, 4096)); err != nil {
						return
					}
					host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
					fmt.Fprintf(c, "%s\n", host)
				}()
			}
		}()
	}

	// HTTP：/bytes?n=N 返回 N 字节（n=0 表示一直发），响应头 X-Remote 是服务端看到的来源 IP
	mux := http.NewServeMux()
	chunk := make([]byte, 32<<10)
	mux.HandleFunc("/bytes", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		w.Header().Set("X-Remote", host)
		n, _ := strconv.ParseInt(r.URL.Query().Get("n"), 10, 64)
		if n > 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
		}
		for sent := int64(0); n == 0 || sent < n; {
			c := chunk
			if n > 0 && n-sent < int64(len(c)) {
				c = c[:n-sent]
			}
			m, err := w.Write(c)
			sent += int64(m)
			if err != nil {
				return
			}
		}
	})
	// /ip 返回 "ip=来源IP"，格式与 Cloudflare 的 trace 页面相同，给 tidegate check -url 用。
	mux.HandleFunc("/ip", func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintf(w, "ip=%s\n", host)
	})
	// HTTPS（只开 TLS 1.3，自签证书）在 8443：同一套 /bytes，用来让真实的 TLS 会话穿过整条转发链。
	tln, err := net.Listen("tcp", *web+":8443")
	must(err)
	secure := &http.Server{Handler: mux, TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{selfSigned()}, MinVersion: tls.VersionTLS13,
	}}
	go func() { must(secure.ServeTLS(tln, "", "")) }()

	fmt.Println("tbhelper serve ready")
	must(http.ListenAndServe(*web+":80", mux))
}

// selfSigned 生成一张只在测试里用的自签证书。
func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	must(err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tbhelper.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"*.test"},
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误：", err)
		os.Exit(1)
	}
}

// ---------------------------------------------------------------- load

type phase struct {
	At   float64 `json:"at"`   // 从启动算起的秒数
	Bulk int     `json:"bulk"` // 并发的视频/下载流数量
	Web  int     `json:"web"`  // 并发的网页浏览工作协程数量
}

type stats struct {
	mu        sync.Mutex
	pinnedMs  []float64
	pinnedErr int
	pinnedDC  int

	bulkResi, bulkDC atomic.Int64 // 字节
	webResi, webDC   atomic.Int64
	bulkReconnects   atomic.Int64
	webErr           atomic.Int64
}

var (
	socksAddr string
	resiIPs   = map[string]bool{}
)

// get 经 SOCKS5 请求 http://host/bytes?n=n，把读到的字节数交给 onData，返回服务端看到的来源 IP。
// onData 返回 false 时中止下载。
func get(host string, n int64, timeout time.Duration, onData func(exit string, n int) bool) (string, error) {
	c, err := net.DialTimeout("tcp", socksAddr, 3*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if timeout > 0 {
		c.SetDeadline(time.Now().Add(timeout))
	}
	req := []byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}
	req = append(req, host...)
	req = append(req, 0, 80)
	if _, err := c.Write(req); err != nil {
		return "", err
	}
	var rep [12]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return "", err
	}
	if rep[3] != 0 {
		return "", fmt.Errorf("socks rep=%d", rep[3])
	}
	fmt.Fprintf(c, "GET /bytes?n=%d HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", n, host)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return "", err
	}
	// 不调用 resp.Body.Close()：它会把剩余的响应体读完，对无限长的下载来说永远不会返回。
	// 直接关闭底层连接即可（见上面的 defer c.Close()）。
	remote := resp.Header.Get("X-Remote")
	exit := "dc"
	if resiIPs[remote] {
		exit = "resi"
	}
	buf := make([]byte, 64<<10)
	for {
		m, err := resp.Body.Read(buf)
		if m > 0 && onData != nil && !onData(exit, m) {
			return exit, nil
		}
		if err == io.EOF {
			return exit, nil
		}
		if err != nil {
			return exit, err
		}
	}
}

func load(args []string) {
	fs := flag.NewFlagSet("load", flag.ExitOnError)
	fs.StringVar(&socksAddr, "socks", "127.0.0.1:1080", "SOCKS5 入口")
	resi := fs.String("resi-ips", "203.0.113.1,10.60.0.1", "走主线时服务端看到的来源 IP")
	phasesJSON := fs.String("phases", `[{"at":0,"bulk":0,"web":2}]`, "负载阶段")
	duration := fs.Float64("duration", 60, "总时长（秒）")
	out := fs.String("out", "load.csv", "输出 CSV")
	sites := fs.Int("sites", 200, "普通站点数量")
	bulkSites := fs.Int("bulk-sites", 8, "视频站点数量")
	fs.Parse(args)
	for _, ip := range strings.Split(*resi, ",") {
		resiIPs[ip] = true
	}
	var phases []phase
	must(json.Unmarshal([]byte(*phasesJSON), &phases))

	st := &stats{}
	start := time.Now()
	elapsed := func() float64 { return time.Since(start).Seconds() }
	var wantBulk, wantWeb atomic.Int64

	// 固定类：每 250ms 一个 20KB 的小请求，模拟一次短请求的往返
	go func() {
		for {
			t0 := time.Now()
			exit, err := get("chat.ai.test", 20000, 5*time.Second, nil)
			ms := float64(time.Since(t0).Microseconds()) / 1000
			st.mu.Lock()
			if err != nil {
				st.pinnedErr++
			} else {
				st.pinnedMs = append(st.pinnedMs, ms)
				if exit != "resi" {
					st.pinnedDC++
				}
			}
			st.mu.Unlock()
			if d := 250*time.Millisecond - time.Since(t0); d > 0 {
				time.Sleep(d)
			}
		}
	}()

	// 视频/下载：每个工作协程盯住一个站点持续下载，断了就立刻重连（播放器和下载器的行为）
	bulkWorker := func(id int) {
		host := fmt.Sprintf("video%d.test", id%*bulkSites)
		for int64(id) < wantBulk.Load() {
			_, err := get(host, 0, 0, func(exit string, n int) bool {
				if exit == "resi" {
					st.bulkResi.Add(int64(n))
				} else {
					st.bulkDC.Add(int64(n))
				}
				return int64(id) < wantBulk.Load() // 阶段结束时停止下载
			})
			if int64(id) >= wantBulk.Load() {
				return
			}
			if err != nil {
				st.bulkReconnects.Add(1)
				time.Sleep(200 * time.Millisecond)
			}
		}
	}
	// 网页浏览：随机站点、随机大小，之间有思考时间
	webWorker := func(id int) {
		rng := rand.New(rand.NewSource(int64(id) + 1))
		for int64(id) < wantWeb.Load() {
			host := fmt.Sprintf("www.site%d.test", rng.Intn(*sites))
			size := int64(20_000 + rng.Intn(600_000))
			_, err := get(host, size, 30*time.Second, func(exit string, n int) bool {
				if exit == "resi" {
					st.webResi.Add(int64(n))
				} else {
					st.webDC.Add(int64(n))
				}
				return true
			})
			if err != nil {
				st.webErr.Add(1)
			}
			time.Sleep(time.Duration(300+rng.Intn(1700)) * time.Millisecond)
		}
	}
	var running sync.Map
	spawn := func(kind string, id int, fn func(int)) {
		key := kind + strconv.Itoa(id)
		if _, loaded := running.LoadOrStore(key, true); loaded {
			return
		}
		go func() { fn(id); running.Delete(key) }()
	}

	f, err := os.Create(*out)
	must(err)
	defer f.Close()
	fmt.Fprintln(f, "t,bulk_workers,web_workers,pinned_p50_ms,pinned_p95_ms,pinned_n,pinned_err,pinned_via_dc,bulk_resi_mbps,bulk_dc_mbps,web_resi_mbps,web_dc_mbps,bulk_reconnects,web_err")

	tick := time.NewTicker(time.Second)
	var last [4]int64
	for range tick.C {
		t := elapsed()
		if t > *duration {
			break
		}
		// 应用当前阶段
		cur := phases[0]
		for _, p := range phases {
			if t >= p.At {
				cur = p
			}
		}
		wantBulk.Store(int64(cur.Bulk))
		wantWeb.Store(int64(cur.Web))
		for i := 0; i < cur.Bulk; i++ {
			spawn("b", i, bulkWorker)
		}
		for i := 0; i < cur.Web; i++ {
			spawn("w", i, webWorker)
		}

		st.mu.Lock()
		ms := st.pinnedMs
		st.pinnedMs = nil
		perr, pdc := st.pinnedErr, st.pinnedDC
		st.pinnedErr, st.pinnedDC = 0, 0
		st.mu.Unlock()
		sort.Float64s(ms)
		p50, p95 := 0.0, 0.0
		if len(ms) > 0 {
			p50 = ms[len(ms)/2]
			p95 = ms[len(ms)*95/100]
		}
		now := [4]int64{st.bulkResi.Load(), st.bulkDC.Load(), st.webResi.Load(), st.webDC.Load()}
		mbps := func(i int) float64 { return float64(now[i]-last[i]) * 8 / 1e6 }
		fmt.Fprintf(f, "%.0f,%d,%d,%.1f,%.1f,%d,%d,%d,%.2f,%.2f,%.2f,%.2f,%d,%d\n",
			t, cur.Bulk, cur.Web, p50, p95, len(ms), perr, pdc,
			mbps(0), mbps(1), mbps(2), mbps(3), st.bulkReconnects.Load(), st.webErr.Load())
		last = now
	}
}
