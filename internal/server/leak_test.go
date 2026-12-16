package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"tidegate/internal/config"
	"tidegate/internal/rules"
	"tidegate/internal/testutil"
)

// stunRequest 是一个最小的 STUN 绑定请求：20 字节的报文头，没有属性。
func stunRequest() []byte {
	b := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}
	return append(b, []byte("transaction!")...)
}

func expectVia(t *testing.T, got []byte, exitIP string, pkt []byte, what string) {
	t.Helper()
	if want := append([]byte(exitIP+"|"), pkt...); !bytes.Equal(got, want) {
		head := got
		if len(head) > 12 {
			head = head[:12]
		}
		t.Errorf("%s：应经 %s 原样送达，实际开头 %q（长度 %d）", what, exitIP, head, len(got))
	}
}

// 端口规则：和域名、IP 规则一样按类的先后匹配，命中就归那个类。
func TestPortRules(t *testing.T) {
	e := newEnvPorts(t, func(cfg *config.Config, tcpPort, udpPort uint16) {
		cfg.Classes = append(cfg.Classes,
			&config.Class{Name: "ports", Policy: "pinned", Rules: []string{
				fmt.Sprintf("tcp:%d", tcpPort), fmt.Sprintf("udp:%d", udpPort),
			}})
	})
	e.srv.setPressure(1)

	if got := e.via("x.web.test"); got != resiIP {
		t.Errorf("命中 TCP 端口规则的连接应固定走主线，实际 %q", got)
	}
	// 排在前面的类先命中：video.test 属于弹性的 bulk 类，不会落到后面的端口规则上。
	if got := e.via("v.video.test"); got != dcIP {
		t.Errorf("前面的类应先生效，实际 %q", got)
	}
	u := e.udpAssociate()
	if got := u.ask("x.web.test", e.udpPort, "a"); got != resiIP+"|a" {
		t.Errorf("命中 UDP 端口规则的数据报应固定走主线，实际 %q", got)
	}
	// tcp: 规则不管 UDP：换一个没有 UDP 规则的端口，按默认类走备线。
	other, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	go whoamiUDP(other)
	if got := u.ask("x.web.test", uint16(other.LocalAddr().(*net.UDPAddr).Port), "b"); got != dcIP+"|b" {
		t.Errorf("没有命中端口规则的 UDP 应按默认类处理，实际 %q", got)
	}
}

// STUN 是网页探测出口地址的手段：写了 protocol:stun 的固定类，无论端口是多少都走主线；
// 一条已经在备线上的流里后来才出现 STUN 时，整条流改到主线。
func TestSTUNPinned(t *testing.T) {
	e := newEnv(t, func(cfg *config.Config) {
		cfg.Classes = append(cfg.Classes, &config.Class{Name: "rtc", Policy: "pinned", Rules: []string{"protocol:stun"}})
	})
	e.srv.setPressure(1)

	u := e.udpAssociate()
	u.send("127.0.0.1", e.udpPort, stunRequest())
	expectVia(t, u.recv(time.Second), resiIP, stunRequest(), "STUN 请求")
	// 同一条流上的其他数据报（比如随后的媒体流）跟着留在主线。
	u.send("127.0.0.1", e.udpPort, []byte("media"))
	expectVia(t, u.recv(time.Second), resiIP, []byte("media"), "STUN 之后的数据报")

	// 先有别的数据，流定在了备线；之后出现 STUN，流改到主线，并且不再回到备线。
	u = e.udpAssociate()
	u.send("127.0.0.1", e.udpPort, []byte("first"))
	expectVia(t, u.recv(time.Second), dcIP, []byte("first"), "没有 STUN 时")
	before := e.srv.reroutes.Load()
	u.send("127.0.0.1", e.udpPort, stunRequest())
	expectVia(t, u.recv(time.Second), resiIP, stunRequest(), "后来出现的 STUN 请求")
	u.send("127.0.0.1", e.udpPort, []byte("later"))
	expectVia(t, u.recv(time.Second), resiIP, []byte("later"), "改道之后的数据报")
	if got := e.srv.reroutes.Load() - before; got != 1 {
		t.Errorf("应记一次改道，实际 %d", got)
	}

	// 长度对不上的不是 STUN：按默认类走备线。
	u = e.udpAssociate()
	bad := append(stunRequest(), 0)
	u.send("127.0.0.1", e.udpPort, bad)
	expectVia(t, u.recv(time.Second), dcIP, bad, "不是 STUN 的数据报")
}

// 同一个目标地址上先后出现不同站点的 QUIC 连接（同一个 CDN 地址很常见）：流已经在备线上时，
// 新连接属于固定类就要整条流改到主线；流在主线上时，不会因为新连接是普通站点而改到备线。
func TestQUICNewConnectionOnExistingFlow(t *testing.T) {
	e := newEnv(t, nil)
	e.srv.setPressure(1)
	helloFor := func(sni string) []byte {
		h, err := testutil.QUICClientHello(sni)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	initial := func(dcid byte, pn uint32, off int, part []byte) []byte {
		id := bytes.Repeat([]byte{dcid}, 8)
		return testutil.QUICInitial(testutil.QUICv1, id, pn, testutil.QUICCryptoFrame(off, part), 1200)
	}
	dst := "127.0.0.1"

	t.Run("备线上的流出现固定类的新连接", func(t *testing.T) {
		u := e.udpAssociate()
		a := initial(1, 0, 0, helloFor("www.s1.test"))
		u.send(dst, e.udpPort, a)
		expectVia(t, u.recv(time.Second), dcIP, a, "普通站点的连接")
		hits := e.srv.sniffHit.Load()
		// 同一条连接的重传：不必再读，照旧走备线。
		u.send(dst, e.udpPort, a)
		expectVia(t, u.recv(time.Second), dcIP, a, "同一条连接的重传")
		if e.srv.sniffHit.Load() != hits {
			t.Errorf("同一条连接的重传不应再读一遍握手")
		}
		// 解不开的 Initial（已有连接握手后半段的包）：照常转发，不动这条流。
		broken := initial(9, 0, 0, helloFor("chat.ai.test"))
		broken[len(broken)-1] ^= 0xff
		u.send(dst, e.udpPort, broken)
		expectVia(t, u.recv(time.Second), dcIP, broken, "解不开的 Initial")

		b := initial(2, 0, 0, helloFor("chat.ai.test"))
		u.send(dst, e.udpPort, b)
		expectVia(t, u.recv(time.Second), resiIP, b, "固定类的新连接")
		u.send(dst, e.udpPort, []byte("short-header"))
		expectVia(t, u.recv(time.Second), resiIP, []byte("short-header"), "改道之后的包")
		// 到了主线之后，再来普通站点的连接也不会回备线。
		c := initial(3, 0, 0, helloFor("www.s2.test"))
		u.send(dst, e.udpPort, c)
		expectVia(t, u.recv(time.Second), resiIP, c, "主线上的流里出现普通站点的连接")
	})

	t.Run("新连接的 ClientHello 跨两个数据报", func(t *testing.T) {
		u := e.udpAssociate()
		a := initial(1, 0, 0, helloFor("www.s1.test"))
		u.send(dst, e.udpPort, a)
		expectVia(t, u.recv(time.Second), dcIP, a, "普通站点的连接")

		h := helloFor("big.ai.test")
		p1, p2 := initial(2, 0, 0, h[:len(h)/2]), initial(2, 1, len(h)/2, h[len(h)/2:])
		u.send(dst, e.udpPort, p1)
		if got := u.recv(100 * time.Millisecond); got != nil {
			t.Errorf("新连接的握手没收全时不应从备线发出去，却收到 %d 字节", len(got))
		}
		// 原来那条连接的包在这期间照常走备线。
		u.send(dst, e.udpPort, []byte("old-connection"))
		expectVia(t, u.recv(time.Second), dcIP, []byte("old-connection"), "等待期间原连接的包")
		u.send(dst, e.udpPort, p2)
		expectVia(t, u.recv(time.Second), resiIP, p1, "新连接的第一个握手包")
		expectVia(t, u.recv(time.Second), resiIP, p2, "新连接的第二个握手包")
	})

	t.Run("新连接仍属于普通站点", func(t *testing.T) {
		u := e.udpAssociate()
		a := initial(1, 0, 0, helloFor("www.s1.test"))
		u.send(dst, e.udpPort, a)
		expectVia(t, u.recv(time.Second), dcIP, a, "第一条连接")
		before := e.srv.reroutes.Load()
		b := initial(2, 0, 0, helloFor("www.s2.test"))
		u.send(dst, e.udpPort, b)
		expectVia(t, u.recv(time.Second), dcIP, b, "第二条普通站点的连接")
		if e.srv.reroutes.Load() != before {
			t.Errorf("都该走备线时不应改道")
		}
	})

	t.Run("新连接属于拒绝类", func(t *testing.T) {
		u := e.udpAssociate()
		a := initial(1, 0, 0, helloFor("www.s1.test"))
		u.send(dst, e.udpPort, a)
		expectVia(t, u.recv(time.Second), dcIP, a, "第一条连接")
		b := initial(2, 0, 0, helloFor("x.blocked.test"))
		u.send(dst, e.udpPort, b)
		if got := u.recv(200 * time.Millisecond); got != nil {
			t.Errorf("拒绝类的新连接不应被转发，却收到 %d 字节", len(got))
		}
		// 原来的连接不受影响。
		u.send(dst, e.udpPort, []byte("still-here"))
		expectVia(t, u.recv(time.Second), dcIP, []byte("still-here"), "原连接的包")
	})
}

// 丢弃的结论只保留很短的时间：规则或线路恢复之后，同一个目标很快就能重新通。
func TestUDPDropExpires(t *testing.T) {
	e := newEnv(t, nil)
	e.srv.dropTTL.Store(int64(150 * time.Millisecond))
	u := e.udpAssociate()
	if got := u.ask("x.blocked.test", e.udpPort, "a"); got != "" {
		t.Fatalf("拒绝类不应有回包，却收到 %q", got)
	}
	// 把拒绝规则去掉，重新加载。
	cfg := *e.srv.cfg
	cfg.Classes = cfg.Classes[1:]
	cf, err := rules.Build(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetClassifier(cf)
	time.Sleep(200 * time.Millisecond)
	if got := u.ask("x.blocked.test", e.udpPort, "b"); got != resiIP+"|b" {
		t.Errorf("丢弃的结论过期后应重新判断，实际 %q", got)
	}
}

// 路由核对：出口的流量按现在的路由不会从 expect_interface 出去时，主线上不发起任何连接。
// 固定类宁可不通；弹性类改走备线。
func TestRouteCheckRefusesWrongInterface(t *testing.T) {
	e := newEnv(t, func(cfg *config.Config) {
		// 回环上的流量从 lo 出去，这里要求它从一块不存在的网卡出去。
		cfg.Exits["resi"].ExpectInterface = "tg-absent0"
	})
	if !e.srv.routeBad[0].Load() {
		t.Fatalf("启动时就应发现主线出口的去向不对")
	}
	if got := e.via("chat.ai.test"); got == resiIP || got == dcIP {
		t.Errorf("固定类不应连通，实际经 %q 连上了", got)
	}
	if got := e.via("x.web.test"); got != dcIP {
		t.Errorf("弹性类应改走备线，实际 %q", got)
	}
	u := e.udpAssociate()
	if got := u.ask("127.0.0.1", e.udpPort, "a"); got != dcIP+"|a" {
		t.Errorf("弹性类 UDP 应改走备线，实际 %q", got)
	}
	if got := u.ask("chat.ai.test", e.udpPort, "b"); got != "" {
		t.Errorf("固定类 UDP 不应有回包，却收到 %q", got)
	}
	if n := e.srv.resi.RouteRefused.Load(); n == 0 {
		t.Errorf("应记录被拒绝的连接数")
	}
	if got := e.srv.resi.Dials.Load() - e.srv.resi.DialFails.Load(); got != 0 {
		t.Errorf("主线上不应有任何成功的连接，实际 %d", got)
	}
}

func TestRouteCheckFallbackPolicy(t *testing.T) {
	e := newEnv(t, func(cfg *config.Config) {
		cfg.Exits["resi"].ExpectInterface = "tg-absent0"
		cfg.PinnedWhenDown = "fallback"
	})
	if got := e.via("chat.ai.test"); got != dcIP {
		t.Errorf("pinned_when_down 为 fallback 时固定类应改走备线，实际 %q", got)
	}
}

// 去向从对变成不对的那一刻，这个出口上已有的连接要断开：它们后续的包同样会走错。
func TestRouteCheckClosesFlowsWhenRouteBreaks(t *testing.T) {
	e := newEnv(t, func(cfg *config.Config) {
		cfg.Exits["resi"].ExpectInterface = "lo"
	})
	if e.srv.routeBad[0].Load() {
		t.Fatalf("回环上的流量从 lo 出去，核对应通过")
	}
	c, rep := e.connect("chat.ai.test", e.tcpPort)
	defer c.Close()
	if rep != 0 {
		t.Fatalf("rep=%d", rep)
	}
	buf := make([]byte, 64)
	if n, err := c.Read(buf); err != nil || strings.TrimSpace(string(buf[:n])) != resiIP {
		t.Fatalf("应经主线连通：%q %v", buf[:n], err)
	}
	d, rep := e.connect("x.web.test", e.tcpPort)
	defer d.Close()
	if n, err := d.Read(buf); rep != 0 || err != nil || strings.TrimSpace(string(buf[:n])) != resiIP {
		t.Fatalf("应经主线连通：%q %v", buf[:n], err)
	}

	// 换一个不从 lo 出去的核对目标，相当于隧道的路由没了。
	e.srv.sentinels = []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}
	e.srv.checkRoutes(time.Now())
	if !e.srv.routeBad[0].Load() {
		t.Fatalf("应判定主线出口的去向不对")
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(buf); err == nil {
		t.Errorf("主线上已有的固定类连接应被断开")
	}
	d.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := d.Read(buf); err == nil {
		t.Errorf("主线上已有的弹性类连接应被断开")
	}
	var kinds []string
	for _, ev := range e.srv.Events() {
		kinds = append(kinds, ev.Kind)
	}
	if !strings.Contains(strings.Join(kinds, ","), "route-bad") {
		t.Errorf("应记录 route-bad 事件，实际 %v", kinds)
	}

	// 恢复之后重新可用。
	e.srv.sentinels = []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:443")}
	e.srv.checkRoutes(time.Now())
	if e.srv.routeBad[0].Load() {
		t.Fatalf("恢复后核对应通过")
	}
	if got := e.via("chat.ai.test"); got != resiIP {
		t.Errorf("恢复后固定类应经主线连通，实际 %q", got)
	}
}

// 管理接口设置了令牌时，不带令牌或令牌不对的请求一律拒绝。
func TestAdminToken(t *testing.T) {
	const token = "0123456789abcdef-token"
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	admin := l.Addr().String()
	l.Close()
	e := newEnv(t, func(cfg *config.Config) {
		cfg.Admin = admin
		cfg.AdminToken = token
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reloaded := 0
	if err := e.srv.ServeAdmin(ctx, func() error { reloaded++; return nil }); err != nil {
		t.Fatal(err)
	}
	do := func(method, path, auth string) int {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+admin+path, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, path := range []string{"/status", "/flows", "/events", "/metrics", "/classify?host=a.test"} {
		if code := do("GET", path, ""); code != http.StatusUnauthorized {
			t.Errorf("不带令牌访问 %s 应得到 401，实际 %d", path, code)
		}
		if code := do("GET", path, "Bearer "+token); code != http.StatusOK {
			t.Errorf("带令牌访问 %s 应得到 200，实际 %d", path, code)
		}
	}
	for _, auth := range []string{"", "Bearer wrong-token-0123456789", "Basic " + token, token} {
		if code := do("POST", "/reload", auth); code != http.StatusUnauthorized {
			t.Errorf("令牌 %q 不应被接受，实际 %d", auth, code)
		}
		if code := do("POST", "/override?pressure=1", auth); code != http.StatusUnauthorized {
			t.Errorf("令牌 %q 不应被接受，实际 %d", auth, code)
		}
	}
	if reloaded != 0 {
		t.Errorf("没有令牌的请求不应触发重新加载")
	}
	if code := do("POST", "/reload", "Bearer "+token); code != http.StatusOK || reloaded != 1 {
		t.Errorf("带令牌的重新加载应成功：%d，次数 %d", code, reloaded)
	}
}

func TestParseTarget(t *testing.T) {
	ok := map[string]rules.Target{
		"example.com":        {Domain: "example.com"},
		"Example.COM:443":    {Domain: "example.com", Port: 443},
		"8.8.8.8":            {IP: netip.MustParseAddr("8.8.8.8")},
		"8.8.8.8:53/udp":     {IP: netip.MustParseAddr("8.8.8.8"), Port: 53, Net: rules.UDP},
		"example.com:25/TCP": {Domain: "example.com", Port: 25, Net: rules.TCP},
		"2001:db8::1":        {IP: netip.MustParseAddr("2001:db8::1")},
		"[2001:db8::1]:853":  {IP: netip.MustParseAddr("2001:db8::1"), Port: 853},
	}
	for in, want := range ok {
		got, err := ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %+v, %v；应为 %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "example.com/udp", "example.com:0", "example.com:99999", "example.com:53/sctp", ":53"} {
		if got, err := ParseTarget(in); err == nil {
			t.Errorf("ParseTarget(%q) 应报错，却得到 %+v", in, got)
		}
	}
}
