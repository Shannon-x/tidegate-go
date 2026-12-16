package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tidegate/internal/config"
	"tidegate/internal/rules"
	"tidegate/internal/socks5"
	"tidegate/internal/testutil"
)

// 测试环境全部在回环上：主线出口用源地址 127.0.0.2，备线出口用 127.0.0.3，
// 目标服务器把看到的来源 IP 报回来，由此判断连接走了哪个出口。
const (
	resiIP = "127.0.0.2"
	dcIP   = "127.0.0.3"
)

type env struct {
	t       *testing.T
	srv     *Server
	addr    string // SOCKS5 入口
	tcpPort uint16 // whoami TCP 服务
	udpPort uint16 // whoami UDP 服务
	cancel  context.CancelFunc
}

// whoamiTCP：连接建立后先发回对端 IP；随后若收到 "STREAM\n" 就持续发数据，
// 收到 "ECHO\n" 就回显，其余情况只读不回。
func whoamiTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			fmt.Fprintf(c, "%s\n", host)
			br := bufio.NewReader(c)
			line, _ := br.ReadString('\n')
			switch line {
			case "STREAM\n":
				chunk := make([]byte, 64<<10)
				for {
					if _, err := c.Write(chunk); err != nil {
						return
					}
				}
			case "ECHO\n":
				io.Copy(c, br)
			default:
				io.Copy(io.Discard, br)
			}
		}(c)
	}
}

func whoamiUDP(pc net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		host, _, _ := net.SplitHostPort(from.String())
		pc.WriteTo([]byte(host+"|"+string(buf[:n])), from)
	}
}

func newEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnvPorts(t, func(cfg *config.Config, _, _ uint16) {
		if mutate != nil {
			mutate(cfg)
		}
	})
}

// newEnvPorts 和 newEnv 一样，只是把回显服务的 TCP、UDP 端口也交给 mutate，方便写端口规则。
func newEnvPorts(t *testing.T, mutate func(cfg *config.Config, tcpPort, udpPort uint16)) *env {
	t.Helper()
	tln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go whoamiTCP(tln)
	upc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go whoamiUDP(upc)
	dpc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddr("127.0.0.1")
	go testutil.ServeDNS(dpc, map[string]netip.Addr{
		"*.test": local, // 任意 xxx.test 都解析到本机
	})
	dns := dpc.LocalAddr().String()
	tcpPort := uint16(tln.Addr().(*net.TCPAddr).Port)

	cfg := &config.Config{
		Listen: "127.0.0.1:0",
		// 测试目标都在回环上，所以这里放行本机地址；拦截行为由专门的用例覆盖。
		PrivateTargets: "allow",
		Exits: map[string]*config.Exit{
			"resi": {LocalAddr: resiIP, DNS: []string{dns}},
			"dc":   {LocalAddr: dcIP, DNS: []string{dns}},
		},
		Classes: []*config.Class{
			{Name: "blocked", Policy: "reject", Rules: []string{"blocked.test"}},
			{Name: "pinned", Policy: "pinned", Rules: []string{"ai.test"}},
			{Name: "bulk", Policy: "elastic", Shed: []float64{0, 0.4}, Rules: []string{"video.test"}},
		},
		Default: &config.Class{Name: "general", Policy: "elastic", Shed: []float64{0.4, 1}},
		Probe: config.Probe{
			Targets:  []string{tln.Addr().String()},
			Interval: config.Duration(time.Hour), // 测试里手动驱动控制逻辑
			Timeout:  config.Duration(time.Second),
		},
		Sniff: config.Sniff{Ports: []uint16{tcpPort}},
	}
	mutate(cfg, tcpPort, uint16(upc.LocalAddr().(*net.UDPAddr).Port))
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cf, err := rules.Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// 先占一个端口给 SOCKS5 入口，再交给 Run 监听。
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	cfg.Listen = l.Addr().String()
	l.Close()

	srv, err := New(cfg, cf, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Run(ctx); close(done) }()
	for i := 0; ; i++ {
		c, err := net.Dial("tcp", cfg.Listen)
		if err == nil {
			c.Close()
			break
		}
		if i > 200 {
			t.Fatal("SOCKS5 入口没有启动")
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Cleanup(func() {
		cancel()
		<-done
		tln.Close()
		upc.Close()
		dpc.Close()
	})
	return &env{t: t, srv: srv, addr: cfg.Listen, tcpPort: tcpPort,
		udpPort: uint16(upc.LocalAddr().(*net.UDPAddr).Port), cancel: cancel}
}

// connect 通过 SOCKS5 入口向 host:port 发起 CONNECT，返回连接和应答码。
func (e *env) connect(host string, port uint16) (net.Conn, byte) {
	e.t.Helper()
	c, err := net.DialTimeout("tcp", e.addr, 2*time.Second)
	if err != nil {
		e.t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	req := []byte{5, 1, 0, 5, 1, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		req = append(req, 1)
		req = append(req, ip.AsSlice()...)
	} else {
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		e.t.Fatal(err)
	}
	resp := make([]byte, 12)
	if _, err := io.ReadFull(c, resp); err != nil {
		e.t.Fatalf("读取 SOCKS5 应答失败：%v", err)
	}
	return c, resp[3]
}

// via 连接目标并返回服务端看到的来源 IP。
func (e *env) via(host string) string {
	e.t.Helper()
	c, rep := e.connect(host, e.tcpPort)
	defer c.Close()
	if rep != socks5.RepSuccess {
		return fmt.Sprintf("rep=%d", rep)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "err=" + err.Error()
	}
	return strings.TrimSpace(line)
}

func TestRoutingFollowsClassAndPressure(t *testing.T) {
	e := newEnv(t, nil)
	// 找两个普通站点：一个桶小（最后才被卸载），一个桶大（最先被卸载）。
	var early, late string
	for i := 0; early == "" || late == ""; i++ {
		h := fmt.Sprintf("www.s%d.test", i) // 每个都是不同的站点，桶各不相同
		b := rules.Bucket(rules.SiteKey(h, netip.Addr{}))
		if b > 0.9 && early == "" {
			early = h
		}
		if b < 0.1 && late == "" {
			late = h
		}
	}
	type want struct{ pinned, bulk, early, late string }
	steps := []struct {
		p float64
		w want
	}{
		{0, want{resiIP, resiIP, resiIP, resiIP}},
		{0.4, want{resiIP, dcIP, resiIP, resiIP}}, // 视频下载类已全部卸载，普通浏览还没开始
		{0.5, want{resiIP, dcIP, dcIP, resiIP}},   // 普通浏览卸载了约六分之一，桶大的先走
		{1, want{resiIP, dcIP, dcIP, dcIP}},       // 只剩固定类留在主线
	}
	for _, st := range steps {
		e.srv.setPressure(st.p)
		got := want{e.via("chat.ai.test"), e.via("video.test"), e.via(early), e.via(late)}
		if got != st.w {
			t.Errorf("压力 %.1f：得到 %+v，期望 %+v", st.p, got, st.w)
		}
	}
	if got := e.via("blocked.test"); got != fmt.Sprintf("rep=%d", socks5.RepNotAllowed) {
		t.Errorf("被拒绝的域名应返回“不允许”，得到 %s", got)
	}
}

func hello(t *testing.T, sni string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: sni, InsecureSkipVerify: true}) // 仅用于生成测试数据
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Handshake()
	}()
	buf := make([]byte, 16384)
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	n := 0
	for {
		m, err := b.Read(buf[n:])
		n += m
		if err != nil {
			t.Fatal(err)
		}
		if n >= 5 && n >= 5+(int(buf[3])<<8|int(buf[4])) {
			return buf[:n]
		}
	}
}

func TestSniffClassifiesIPDestinations(t *testing.T) {
	e := newEnv(t, nil)
	e.srv.setPressure(1) // 压力最大：只有固定类还走主线

	viaWith := func(first []byte) string {
		c, rep := e.connect("127.0.0.1", e.tcpPort)
		defer c.Close()
		if rep != socks5.RepSuccess {
			t.Fatalf("rep=%d", rep)
		}
		if first != nil {
			c.Write(first)
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(line)
	}
	if got := viaWith(hello(t, "chat.ai.test")); got != resiIP {
		t.Errorf("SNI 属于固定类的连接应走主线，实际来源 %s", got)
	}
	if got := viaWith(hello(t, "other.web.test")); got != dcIP {
		t.Errorf("SNI 属于普通类的连接在压力为 1 时应走备线，实际来源 %s", got)
	}
	if got := viaWith([]byte("GET / HTTP/1.1\r\nHost: chat.ai.test\r\n\r\n")); got != resiIP {
		t.Errorf("HTTP Host 属于固定类的连接应走主线，实际来源 %s", got)
	}
	// 服务端先说话的协议：客户端什么都不发，嗅探超时后照常转发。
	start := time.Now()
	if got := viaWith(nil); got != dcIP {
		t.Errorf("嗅探不到域名时按 IP 归入默认类，应走备线，实际来源 %s", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("嗅探超时等待过长：%v", d)
	}
	if e.srv.sniffHit.Load() != 3 || e.srv.sniffMiss.Load() != 1 {
		t.Errorf("嗅探计数不对：命中 %d，未命中 %d", e.srv.sniffHit.Load(), e.srv.sniffMiss.Load())
	}
}

// 嗅探读走的首包必须原样转发，后续数据也不能错位。
func TestRelayIntegrityWithSniffedPrefix(t *testing.T) {
	e := newEnv(t, nil)
	for _, target := range []string{"127.0.0.1", "echo.web.test"} {
		c, rep := e.connect(target, e.tcpPort)
		if rep != socks5.RepSuccess {
			t.Fatalf("rep=%d", rep)
		}
		c.SetDeadline(time.Now().Add(20 * time.Second))
		br := bufio.NewReader(c)
		payload := make([]byte, 8<<20)
		rand.New(rand.NewSource(1)).Read(payload)
		go func() {
			c.Write([]byte("ECHO\n"))
			c.Write(payload)
			c.(*net.TCPConn).CloseWrite()
		}()
		if _, err := br.ReadString('\n'); err != nil { // 来源 IP 行
			t.Fatal(err)
		}
		h := sha256.New()
		n, err := io.Copy(h, br)
		if err != nil {
			t.Fatalf("%s：读取回显失败：%v", target, err)
		}
		if want := sha256.Sum256(payload); n != int64(len(payload)) || !bytes.Equal(h.Sum(nil), want[:]) {
			t.Fatalf("%s：回显数据不一致（收到 %d 字节，期望 %d）", target, n, len(payload))
		}
		c.Close()
	}
}

func TestEvictionMovesElephantOffResidential(t *testing.T) {
	e := newEnv(t, nil)
	c, rep := e.connect("video.test", e.tcpPort)
	if rep != socks5.RepSuccess {
		t.Fatalf("rep=%d", rep)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != resiIP {
		t.Fatalf("空闲时视频应走主线，实际来源 %q", line)
	}
	c.Write([]byte("STREAM\n"))
	readErr := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, br)
		readErr <- err
	}()

	// 两次采样得到这条连接的速率。
	classes := len(e.srv.cls.Load().Classes())
	e.srv.reg.Sample(time.Now(), classes)
	time.Sleep(300 * time.Millisecond)
	e.srv.reg.Sample(time.Now(), classes)

	// 压力没变时不该驱逐任何连接。
	if n, _ := e.srv.reg.Evict(0, 1e6, 0, 100, time.Now()); n != 0 {
		t.Fatalf("压力为 0 时驱逐了 %d 条连接", n)
	}
	e.srv.setPressure(0.4)
	n, bps := e.srv.reg.Evict(0.4, 1e6, 0, 100, time.Now())
	if n != 1 || bps < 1e6 {
		t.Fatalf("应驱逐 1 条大流量连接，实际 %d 条（%d bps）", n, bps)
	}
	select {
	case <-readErr:
	case <-time.After(3 * time.Second):
		t.Fatal("被驱逐的连接没有断开")
	}
	// 客户端重连后改走备线。
	if got := e.via("video.test"); got != dcIP {
		t.Fatalf("重连后应走备线，实际来源 %s", got)
	}
	// 固定类的大流量连接不受驱逐影响。
	pc, _ := e.connect("chat.ai.test", e.tcpPort)
	defer pc.Close()
	pbr := bufio.NewReader(pc)
	pbr.ReadString('\n')
	pc.Write([]byte("STREAM\n"))
	go io.Copy(io.Discard, pbr)
	e.srv.reg.Sample(time.Now(), classes)
	time.Sleep(300 * time.Millisecond)
	e.srv.reg.Sample(time.Now(), classes)
	e.srv.setPressure(1)
	if n, _ := e.srv.reg.Evict(1, 1e6, 0, 100, time.Now()); n != 0 {
		t.Fatalf("固定类连接被驱逐了（%d 条）", n)
	}
}

func TestElasticFallsBackWhenResidentialDialFails(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		// 让主线出口绑定一块不存在的网卡，模拟隧道不可用。
		c.Exits["resi"] = &config.Exit{BindInterface: "tg-missing0", DNS: c.Exits["dc"].DNS}
	})
	if got := e.via("127.0.0.1"); got != dcIP {
		t.Errorf("弹性流量在主线拨号失败时应回退到备线，实际 %s", got)
	}
	// 固定类不回退：连接成功建立不了，读不到来源 IP。
	c, _ := e.connect("chat.ai.test", e.tcpPort)
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, err := bufio.NewReader(c).ReadString('\n'); err == nil {
		t.Errorf("固定类不应回退到备线，却读到了 %q", line)
	}
	if e.srv.fallbacks.Load() < 1 {
		t.Error("回退计数没有增加")
	}
}

// udpClient 是一个最简的 SOCKS5 UDP 客户端。
type udpClient struct {
	t     *testing.T
	ctl   net.Conn
	pc    *net.UDPConn
	relay *net.UDPAddr
}

func (e *env) udpAssociate() *udpClient {
	e.t.Helper()
	ctl, err := net.DialTimeout("tcp", e.addr, 2*time.Second)
	if err != nil {
		e.t.Fatal(err)
	}
	ctl.SetDeadline(time.Now().Add(5 * time.Second))
	ctl.Write([]byte{5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	resp := make([]byte, 12)
	if _, err := io.ReadFull(ctl, resp); err != nil || resp[3] != 0 {
		e.t.Fatalf("UDP ASSOCIATE 失败：%v %v", resp, err)
	}
	relay := &net.UDPAddr{IP: net.IP(resp[6:10]), Port: int(resp[10])<<8 | int(resp[11])}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		e.t.Fatal(err)
	}
	ctl.SetDeadline(time.Time{})
	e.t.Cleanup(func() { ctl.Close(); pc.Close() })
	return &udpClient{t: e.t, ctl: ctl, pc: pc, relay: relay}
}

// ask 向 host:port 发一个数据报并返回回包里的负载；超时返回空串。
func (u *udpClient) ask(host string, port uint16, msg string) string {
	u.t.Helper()
	pkt := []byte{0, 0, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		pkt = append(pkt, 1)
		pkt = append(pkt, ip.AsSlice()...)
	} else {
		pkt = append(pkt, 3, byte(len(host)))
		pkt = append(pkt, host...)
	}
	pkt = append(pkt, byte(port>>8), byte(port))
	pkt = append(pkt, msg...)
	if _, err := u.pc.WriteToUDP(pkt, u.relay); err != nil {
		u.t.Fatal(err)
	}
	buf := make([]byte, 2048)
	u.pc.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	n, _, err := u.pc.ReadFromUDP(buf)
	if err != nil {
		return ""
	}
	_, off, err := socks5.ParseUDP(buf[:n])
	if err != nil {
		u.t.Fatalf("回包的 SOCKS5 头无法解析：%v", err)
	}
	return string(buf[off:n])
}

func TestUDPAssociate(t *testing.T) {
	e := newEnv(t, nil)
	u := e.udpAssociate()

	if got := u.ask("chat.ai.test", e.udpPort, "a"); got != resiIP+"|a" {
		t.Errorf("固定类 UDP 应走主线，得到 %q", got)
	}
	if got := u.ask("x.web.test", e.udpPort, "b"); got != resiIP+"|b" {
		t.Errorf("压力为 0 时普通类 UDP 应走主线，得到 %q", got)
	}
	// 同一条流在压力升高后不会自己换出口（粘性），被驱逐后才重新选路。
	e.srv.setPressure(1)
	if got := u.ask("x.web.test", e.udpPort, "c"); got != resiIP+"|c" {
		t.Errorf("已建立的 UDP 流应保持原出口，得到 %q", got)
	}
	if n, _ := e.srv.reg.Evict(1, 0, 0, 100, time.Now()); n != 1 {
		t.Fatalf("应有 1 条 UDP 流被重新选路，实际 %d", n)
	}
	if got := u.ask("x.web.test", e.udpPort, "d"); got != dcIP+"|d" {
		t.Errorf("重新选路后应走备线，得到 %q", got)
	}
	if got := u.ask("chat.ai.test", e.udpPort, "e"); got != resiIP+"|e" {
		t.Errorf("固定类 UDP 不受压力影响，得到 %q", got)
	}
	// 新的普通类目标直接走备线；IP 目标同理。
	if got := u.ask("y.web.test", e.udpPort, "f"); got != dcIP+"|f" {
		t.Errorf("得到 %q", got)
	}
	if got := u.ask("127.0.0.1", e.udpPort, "g"); got != dcIP+"|g" {
		t.Errorf("得到 %q", got)
	}
	// 拿不到域名的 QUIC（UDP 443、纯 IP）默认丢弃。这里是一个半路出现的短包头包。
	shortHeader := "\x40" + strings.Repeat("q", 31)
	if got := u.ask("127.0.0.1", 443, shortHeader); got != "" {
		t.Errorf("没有域名的 QUIC 应被丢弃，却收到 %q", got)
	}
	if e.srv.quicDrops.Load() != 1 {
		t.Errorf("QUIC 丢弃计数应为 1，实际 %d", e.srv.quicDrops.Load())
	}
	// 被拒绝的域名
	if got := u.ask("blocked.test", e.udpPort, "i"); got != "" {
		t.Errorf("被拒绝的域名不应有回包，却收到 %q", got)
	}

	// 控制连接关闭后，关联应被清理。
	u.ctl.Close()
	deadline := time.Now().Add(2 * time.Second)
	for e.srv.reg.Count() != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := e.srv.reg.Count(); n != 0 {
		t.Errorf("关联关闭后仍有 %d 条流登记在册", n)
	}
}

// send 向 host:port 发一个数据报，不等回包。
func (u *udpClient) send(host string, port uint16, payload []byte) {
	u.t.Helper()
	pkt := []byte{0, 0, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		pkt = append(append(pkt, 1), ip.AsSlice()...)
	} else {
		pkt = append(append(pkt, 3, byte(len(host))), host...)
	}
	pkt = append(append(pkt, byte(port>>8), byte(port)), payload...)
	if _, err := u.pc.WriteToUDP(pkt, u.relay); err != nil {
		u.t.Fatal(err)
	}
}

// recv 等一个回包并返回负载；超时返回 nil。
func (u *udpClient) recv(wait time.Duration) []byte {
	u.t.Helper()
	buf := make([]byte, 4096)
	u.pc.SetReadDeadline(time.Now().Add(wait))
	n, _, err := u.pc.ReadFromUDP(buf)
	if err != nil {
		return nil
	}
	_, off, err := socks5.ParseUDP(buf[:n])
	if err != nil {
		u.t.Fatalf("回包的 SOCKS5 头无法解析：%v", err)
	}
	return buf[off:n]
}

// 上游程序转发 QUIC 时只给 IP。分流器要从 Initial 包里取出 SNI 来分类，
// 否则同一个网站的 TCP 和 QUIC 会从不同的出口出去。
func TestUDPQUICSniff(t *testing.T) {
	e := newEnv(t, nil)
	e.srv.setPressure(1) // 普通类全部走备线，固定类仍走主线
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	initial := func(pn uint32, off int, part []byte) []byte {
		return testutil.QUICInitial(testutil.QUICv1, dcid, pn, testutil.QUICCryptoFrame(off, part), 1200)
	}
	helloFor := func(sni string) []byte {
		h, err := testutil.QUICClientHello(sni)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	expect := func(got []byte, exitIP string, pkt []byte, what string) {
		t.Helper()
		if want := append([]byte(exitIP+"|"), pkt...); !bytes.Equal(got, want) {
			head := got
			if len(head) > 12 {
				head = head[:12]
			}
			t.Errorf("%s：应经 %s 原样送达，实际开头 %q（长度 %d）", what, exitIP, head, len(got))
		}
	}

	// 固定类域名：压力为 1 也走主线。
	u := e.udpAssociate()
	pkt := initial(0, 0, helloFor("chat.ai.test"))
	u.send("127.0.0.1", e.udpPort, pkt)
	expect(u.recv(time.Second), resiIP, pkt, "固定类 QUIC")
	// 同一条流后续的包沿用结果，不再嗅探。
	u.send("127.0.0.1", e.udpPort, []byte("short-header"))
	expect(u.recv(time.Second), resiIP, []byte("short-header"), "同一条流的后续包")

	// 普通域名：走备线。
	u = e.udpAssociate()
	pkt = initial(0, 0, helloFor("www.s1.test"))
	u.send("127.0.0.1", e.udpPort, pkt)
	expect(u.recv(time.Second), dcIP, pkt, "普通类 QUIC")

	// ClientHello 跨两个数据报：第一个先扣住，第二个到了以后按顺序一起发出。
	u = e.udpAssociate()
	h := helloFor("big.ai.test")
	p1, p2 := initial(0, 0, h[:len(h)/2]), initial(1, len(h)/2, h[len(h)/2:])
	u.send("127.0.0.1", e.udpPort, p1)
	if got := u.recv(100 * time.Millisecond); got != nil {
		t.Errorf("ClientHello 没收全时不应转发，却收到 %d 字节", len(got))
	}
	u.send("127.0.0.1", e.udpPort, p2)
	expect(u.recv(time.Second), resiIP, p1, "跨包 ClientHello 的第一个包")
	expect(u.recv(time.Second), resiIP, p2, "跨包 ClientHello 的第二个包")

	// 剩下的一半一直不来：超时后按没有域名处理，包不能丢。
	u = e.udpAssociate()
	u.send("127.0.0.1", e.udpPort, p1)
	expect(u.recv(2*time.Second), dcIP, p1, "嗅探超时后的包")

	if hit := e.srv.sniffHit.Load(); hit != 3 {
		t.Errorf("嗅探命中次数应为 3，实际 %d", hit)
	}

	// UDP 443 上取不到域名（没有 SNI）仍按 quic_without_domain 丢弃。
	u = e.udpAssociate()
	before := e.srv.quicDrops.Load()
	u.send("127.0.0.1", 443, initial(0, 0, helloFor("")))
	if got := u.recv(300 * time.Millisecond); got != nil {
		t.Errorf("没有 SNI 的 QUIC 应被丢弃，却收到 %d 字节", len(got))
	}
	if e.srv.quicDrops.Load() != before+1 {
		t.Errorf("QUIC 丢弃计数没有增加")
	}

	// 443 端口上不是 QUIC 的 UDP（这里是一个 STUN 绑定请求的开头）照常按默认类转发，不丢。
	// 测试环境的回显服务不在 443 端口上，收不到回包；看计数：没有计入 QUIC 丢弃，默认类多了一条走备线的流。
	u = e.udpAssociate()
	before = e.srv.quicDrops.Load()
	general := &(*e.srv.perClass.Load())[e.srv.cls.Load().Default().Index]
	routed := general.DC.Load()
	stun := append([]byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...)
	u.send("127.0.0.1", 443, stun)
	u.recv(200 * time.Millisecond)
	if e.srv.quicDrops.Load() != before {
		t.Errorf("不是 QUIC 的 UDP 443 不应计入 QUIC 丢弃")
	}
	if got := general.DC.Load() - routed; got != 1 {
		t.Errorf("不是 QUIC 的 UDP 443 应按默认类转发，默认类走备线的流增加了 %d 条", got)
	}
}

// 默认拒绝发往本机和内网的请求：分流器后面是本机自己和主线一侧的内网，
// 不拦的话任何用户都能经它访问管理接口或路由器后台。
func TestPrivateTargetsRejected(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.PrivateTargets = "" }) // 空值即默认的 reject

	// 纯 IP：在回复成功之前就拒绝。
	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "::ffff:127.0.0.1"} {
		c, rep := e.connect(ip, e.tcpPort)
		c.Close()
		if rep != socks5.RepNotAllowed {
			t.Errorf("%s 应被拒绝，应答码 %d", ip, rep)
		}
	}
	// 域名解析到本机：SOCKS5 应答已经发出，但不会建立到目标的连接。
	c, rep := e.connect("www.s1.test", e.tcpPort)
	if rep != socks5.RepSuccess {
		t.Fatalf("域名目标的应答码 %d", rep)
	}
	if n, _ := c.Read(make([]byte, 16)); n != 0 {
		t.Errorf("解析到本机的域名不应连通，却读到 %d 字节", n)
	}
	c.Close()
	// UDP：纯 IP 和解析到本机的域名都不转发。
	u := e.udpAssociate()
	if got := u.ask("127.0.0.1", e.udpPort, "a"); got != "" {
		t.Errorf("发往本机的 UDP 不应有回包，却收到 %q", got)
	}
	if got := u.ask("www.s2.test", e.udpPort, "b"); got != "" {
		t.Errorf("解析到本机的 UDP 不应有回包，却收到 %q", got)
	}
	if n := e.srv.forbidden.Load(); n != 11 {
		t.Errorf("拦截计数应为 11，实际 %d", n)
	}
	// 探测目标是运维自己配的，不受这条限制：链路不应被判为断开。
	for i := 0; i < 5; i++ {
		e.srv.prober.Round(context.Background(), time.Now())
	}
	if st := e.srv.prober.Stats(); !st.Valid || st.Loss != 0 {
		t.Errorf("探测不应被拦截：%+v", st)
	}
}

func TestExplain(t *testing.T) {
	e := newEnv(t, nil)
	r := mustExplain(t, e.srv, "chat.ai.test")
	if r.Class != "pinned" || r.Exit != "resi" || r.ShedAt != -1 {
		t.Errorf("固定类说明不对：%+v", r)
	}
	r = mustExplain(t, e.srv, "video.test")
	if r.Class != "bulk" || r.ShedAt < 0 || r.ShedAt > 0.4 {
		t.Errorf("视频类说明不对：%+v", r)
	}
	// ShedAt 必须与实际选路一致：略低于它走主线，略高于它走备线。
	for i := 0; i < 50; i++ {
		h := fmt.Sprintf("n%d.test", i)
		r := mustExplain(t, e.srv, h)
		e.srv.setPressure(r.ShedAt - 0.001)
		if got := mustExplain(t, e.srv, h).Exit; got != "resi" {
			t.Fatalf("%s 在压力略低于 %.3f 时应走主线，实际 %s", h, r.ShedAt, got)
		}
		e.srv.setPressure(r.ShedAt + 0.001)
		if got := mustExplain(t, e.srv, h).Exit; got != "dc" {
			t.Fatalf("%s 在压力略高于 %.3f 时应走备线，实际 %s", h, r.ShedAt, got)
		}
	}
}

// 回环上的转发吞吐，用来确认转发路径没有明显的性能问题。
func BenchmarkRelayThroughput(b *testing.B) {
	t := &testing.T{}
	_ = t
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	go whoamiTCP(ln)

	cfg := &config.Config{
		Listen:         "127.0.0.1:0",
		PrivateTargets: "allow",
		Exits:          map[string]*config.Exit{"resi": {LocalAddr: resiIP}, "dc": {LocalAddr: dcIP}},
		Probe:          config.Probe{Targets: []string{ln.Addr().String()}, Interval: config.Duration(time.Hour), Timeout: config.Duration(time.Second)},
	}
	cfg.ApplyDefaults()
	cf, _ := rules.Build(cfg)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	cfg.Listen = l.Addr().String()
	l.Close()
	srv, err := New(cfg, cf, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Run(ctx)
	time.Sleep(100 * time.Millisecond)

	c, err := net.Dial("tcp", cfg.Listen)
	if err != nil {
		b.Fatal(err)
	}
	defer c.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	c.Write([]byte{5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	io.ReadFull(c, make([]byte, 12))
	br := bufio.NewReaderSize(c, 256<<10)
	c.Write([]byte("STREAM\n"))
	br.ReadString('\n')

	buf := make([]byte, 256<<10)
	b.SetBytes(int64(len(buf)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := io.ReadFull(br, buf); err != nil {
			b.Fatal(err)
		}
	}
}

func mustExplain(t *testing.T, s *Server, spec string) ClassifyResult {
	t.Helper()
	r, err := s.Explain(spec, 0)
	if err != nil {
		t.Fatalf("Explain(%q)：%v", spec, err)
	}
	return r
}
