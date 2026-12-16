package exit

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"tidegate/internal/config"
)

func loIndex(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile("/sys/class/net/lo/ifindex")
	if err != nil {
		t.Skipf("读不到回环网卡的编号：%v", err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// 请求的编码：消息头、rtmsg 和各个属性的位置、长度、对齐。
func TestBuildRouteRequest(t *testing.T) {
	q := routeQuery{
		dst: netip.MustParseAddr("203.0.113.9"), src: netip.MustParseAddr("10.60.0.25"),
		mark: 0x101, proto: syscall.IPPROTO_TCP, dport: 443,
	}
	b := buildRouteRequest(q, 7, 1000)
	if got := binary.NativeEndian.Uint32(b[0:]); int(got) != len(b) || len(b)%4 != 0 {
		t.Fatalf("消息长度字段 %d，实际 %d", got, len(b))
	}
	if typ := binary.NativeEndian.Uint16(b[4:]); typ != syscall.RTM_GETROUTE {
		t.Errorf("消息类型 %d", typ)
	}
	if seq := binary.NativeEndian.Uint32(b[8:]); seq != 7 {
		t.Errorf("序号 %d", seq)
	}
	if b[16] != syscall.AF_INET || b[17] != 32 || b[18] != 32 {
		t.Errorf("rtmsg 的地址族和前缀长度不对：% x", b[16:28])
	}
	got := map[uint16][]byte{}
	for p := nlmsgHdrLen + rtmsgLen; p < len(b); {
		l := int(binary.NativeEndian.Uint16(b[p:]))
		got[binary.NativeEndian.Uint16(b[p+2:])] = b[p+4 : p+l]
		p += (l + 3) &^ 3
	}
	want := map[uint16][]byte{
		rtaDst: {203, 0, 113, 9}, rtaSrc: {10, 60, 0, 25},
		rtaMark: u32(0x101), rtaUID: u32(1000),
		rtaIPProto: {syscall.IPPROTO_TCP}, rtaDport: {0x01, 0xbb},
	}
	for k, v := range want {
		if string(got[k]) != string(v) {
			t.Errorf("属性 %d = % x，应为 % x", k, got[k], v)
		}
	}
	if _, ok := got[rtaOif]; ok {
		t.Errorf("没有指定网卡时不应带 RTA_OIF")
	}

	// IPv6 目标配 IPv4 源地址：源地址不适用，不带。
	b = buildRouteRequest(routeQuery{dst: netip.MustParseAddr("2001:db8::1"), src: netip.MustParseAddr("10.60.0.25")}, 1, 0)
	if b[16] != syscall.AF_INET6 || b[17] != 128 || b[18] != 0 {
		t.Errorf("IPv6 请求的 rtmsg 不对：% x", b[16:28])
	}
}

func TestParseRouteReply(t *testing.T) {
	// 一条 RTM_NEWROUTE：出口网卡 7，首选源地址 10.60.0.25，网关 10.60.0.1，路由表 101。
	msg := make([]byte, nlmsgHdrLen+rtmsgLen)
	binary.NativeEndian.PutUint16(msg[4:], syscall.RTM_NEWROUTE)
	binary.NativeEndian.PutUint32(msg[8:], 42)
	msg[16] = syscall.AF_INET
	msg = nlAttr(msg, rtaTable, u32(101))
	msg = nlAttr(msg, rtaOif, u32(7))
	msg = nlAttr(msg, rtaPrefsrc, []byte{10, 60, 0, 25})
	msg = nlAttr(msg, rtaGateway, []byte{10, 60, 0, 1})
	binary.NativeEndian.PutUint32(msg[0:], uint32(len(msg)))
	r, err := parseRouteReply(msg, 42)
	if err != nil {
		t.Fatal(err)
	}
	if r.oif != 7 || r.table != 101 || r.prefsrc.String() != "10.60.0.25" || r.gateway.String() != "10.60.0.1" {
		t.Errorf("解析结果不对：%+v", r)
	}
	// 序号对不上的答复不能当成这次查询的结果。
	if _, err := parseRouteReply(msg, 43); err == nil {
		t.Errorf("序号不符的答复应被忽略")
	}

	// 内核判定不可达：NLMSG_ERROR 带负的 errno。
	e := make([]byte, nlmsgHdrLen+4+nlmsgHdrLen)
	binary.NativeEndian.PutUint32(e[0:], uint32(len(e)))
	binary.NativeEndian.PutUint16(e[4:], syscall.NLMSG_ERROR)
	binary.NativeEndian.PutUint32(e[8:], 42)
	code := -int32(syscall.ENETUNREACH)
	binary.NativeEndian.PutUint32(e[16:], uint32(code))
	if _, err := parseRouteReply(e, 42); !errors.Is(err, syscall.ENETUNREACH) {
		t.Errorf("err = %v，应为 ENETUNREACH", err)
	}
}

// 向真正的内核查询：回环地址一定从 lo 出去。
func TestLookupRouteLoopback(t *testing.T) {
	lo := loIndex(t)
	r, err := lookupRoute(routeQuery{dst: netip.MustParseAddr("127.0.0.1"), proto: syscall.IPPROTO_TCP, dport: 80})
	if err != nil {
		t.Fatalf("查询回环地址的路由失败：%v", err)
	}
	if r.oif != lo {
		t.Errorf("127.0.0.1 的出口网卡编号 %d，lo 是 %d", r.oif, lo)
	}
	// 连续查很多次：套接字复用不应串结果。
	for i := 0; i < 200; i++ {
		if r, err := lookupRoute(routeQuery{dst: netip.MustParseAddr("127.0.0.9")}); err != nil || r.oif != lo {
			t.Fatalf("第 %d 次查询：%+v %v", i, r, err)
		}
	}
	// 源地址不在本机：内核拒绝。
	if _, err := lookupRoute(routeQuery{dst: netip.MustParseAddr("127.0.0.1"), src: netip.MustParseAddr("192.0.2.77")}); err == nil {
		t.Errorf("用不属于本机的源地址查询应失败")
	}
}

// listener 接受连接并计数，用来确认“被拒绝的连接一个包都没发出去”。
func countingListener(t *testing.T, network, addr string) (netip.AddrPort, func() int) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Skipf("无法监听 %s %s：%v", network, addr, err)
	}
	t.Cleanup(func() { ln.Close() })
	n := make(chan int, 1)
	n <- 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
			n <- <-n + 1
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), func() int {
		time.Sleep(50 * time.Millisecond)
		v := <-n
		n <- v
		return v
	}
}

func TestCheckRoute(t *testing.T) {
	loIndex(t)
	ap, accepted := countingListener(t, "tcp4", "127.0.0.1:0")

	ok := newExit(t, &config.Exit{ExpectInterface: "lo"})
	if err := ok.CheckRoute(ap.Addr(), syscall.IPPROTO_TCP, ap.Port()); err != nil {
		t.Fatalf("回环上的流量从 lo 出去，核对应通过：%v", err)
	}
	c, err := ok.DialTCP(context.Background(), "", ap.Addr(), ap.Port())
	if err != nil {
		t.Fatalf("核对通过时应能连上：%v", err)
	}
	c.Close()
	if n := accepted(); n != 1 {
		t.Fatalf("应有 1 条连接，实际 %d", n)
	}
	if desc, err := ok.DescribeRoute(ap.Addr()); err != nil || !strings.Contains(desc, "lo") {
		t.Errorf("DescribeRoute = %q, %v", desc, err)
	}

	// 网卡不存在：拒绝，并且没有发起连接。
	absent := newExit(t, &config.Exit{ExpectInterface: "tg-absent0"})
	_, err = absent.DialTCP(context.Background(), "", ap.Addr(), ap.Port())
	if !errors.Is(err, ErrRoute) {
		t.Fatalf("err = %v，应为路由核对未通过", err)
	}
	if n := accepted(); n != 1 {
		t.Errorf("核对未通过时不应发起连接，监听方却多收到 %d 条", n-1)
	}
	if absent.RouteRefused.Load() != 1 || absent.DialFails.Load() != 1 {
		t.Errorf("计数不对：refused=%d fails=%d", absent.RouteRefused.Load(), absent.DialFails.Load())
	}
	// UDP 和探测走的是同一道检查。
	if err := absent.CheckUDP(ap); !errors.Is(err, ErrRoute) {
		t.Errorf("UDP：err = %v", err)
	}
	if _, err := absent.ProbeTCP(context.Background(), "", ap.Addr(), ap.Port()); !errors.Is(err, ErrRoute) {
		t.Errorf("探测：err = %v", err)
	}

	// 网卡存在，但流量并不从它出去：外部地址不会从 lo 出去。
	wrong := newExit(t, &config.Exit{ExpectInterface: "lo"})
	if err := wrong.CheckRoute(netip.MustParseAddr("192.0.2.1"), syscall.IPPROTO_TCP, 443); !errors.Is(err, ErrRoute) {
		t.Errorf("192.0.2.1 不会从 lo 出去，核对应不通过：%v", err)
	}

	// 没有配置 expect_interface：不核对。
	none := newExit(t, &config.Exit{})
	if err := none.CheckRoute(netip.MustParseAddr("192.0.2.1"), syscall.IPPROTO_TCP, 443); err != nil {
		t.Errorf("没有配置时不应核对：%v", err)
	}
	if none.Enforced() || !ok.Enforced() || !newExit(t, &config.Exit{BindInterface: "lo"}).Enforced() {
		t.Errorf("Enforced 的判断不对")
	}
}

// 域名解析的请求同样受路由核对约束：去向不对时不发查询。
func TestCheckRouteCoversDNS(t *testing.T) {
	loIndex(t)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	got := make(chan struct{}, 8)
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			got <- struct{}{}
		}
	}()
	e := newExit(t, &config.Exit{ExpectInterface: "tg-absent0", DNS: []string{pc.LocalAddr().String()}})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := e.Resolve(ctx, "example.test"); err == nil {
		t.Fatalf("解析应失败")
	}
	select {
	case <-got:
		t.Errorf("路由核对未通过时不应发出解析请求")
	case <-time.After(100 * time.Millisecond):
	}
}

// 只按源地址引流的出口，没有源地址的那个地址族一律拒绝，不能不绑地址就连出去。
func TestSourceOnlyRefusesOtherFamily(t *testing.T) {
	// 这一段不需要本机支持 IPv6：检查发生在创建套接字之前。
	e := newExit(t, &config.Exit{LocalAddr: "127.0.0.2", IPv6: true})
	v6 := netip.MustParseAddr("2001:db8::1")
	if _, err := e.DialTCP(context.Background(), "", v6, 443); !errors.Is(err, ErrNoSource) {
		t.Fatalf("err = %v，应为没有这个地址族的源地址", err)
	}
	if err := e.CheckUDP(netip.AddrPortFrom(v6, 443)); !errors.Is(err, ErrNoSource) {
		t.Errorf("UDP：err = %v", err)
	}
	if e.SupportsUDP(v6) || !e.SupportsUDP(netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("绑定了 IPv4 源地址的 UDP 套接字只能发 IPv4")
	}
	// 反过来，只有 IPv6 源地址时 IPv4 连接同样拒绝。
	only6 := newExit(t, &config.Exit{LocalAddr6: "2001:db8::2", IPv6: true})
	if _, err := only6.DialTCP(context.Background(), "", netip.MustParseAddr("192.0.2.1"), 443); !errors.Is(err, ErrNoSource) {
		t.Errorf("只有 IPv6 源地址时 IPv4 连接应被拒绝：%v", err)
	}
	// 地址族写反了，创建出口时就报错。
	for _, c := range []*config.Exit{{LocalAddr: "::1"}, {LocalAddr6: "127.0.0.1", IPv6: true}} {
		c.DNS = []string{"127.0.0.1:53"}
		if _, err := New("x", c, time.Minute); err == nil {
			t.Errorf("%+v 应报错", c)
		}
	}

	// 以下需要本机有 IPv6 回环。
	ap6, accepted := countingListener(t, "tcp6", "[::1]:0")
	if _, err := e.DialTCP(context.Background(), "", ap6.Addr(), ap6.Port()); !errors.Is(err, ErrNoSource) {
		t.Fatalf("err = %v，应为没有这个地址族的源地址", err)
	}
	if n := accepted(); n != 0 {
		t.Errorf("不应发起 IPv6 连接，监听方却收到 %d 条", n)
	}

	// 写了 local_addr6：IPv6 连接绑定它。
	both := newExit(t, &config.Exit{LocalAddr: "127.0.0.2", LocalAddr6: "::1", IPv6: true})
	c, err := both.DialTCP(context.Background(), "", ap6.Addr(), ap6.Port())
	if err != nil {
		t.Fatalf("有 local_addr6 时应能连上：%v", err)
	}
	if la := c.LocalAddr().(*net.TCPAddr).IP.String(); la != "::1" {
		t.Errorf("IPv6 连接的源地址 %s，应为 ::1", la)
	}
	c.Close()

	// 还配了别的引流方式（这里是打标）时，IPv6 由那种方式负责，不受这条限制。
	if os.Geteuid() == 0 {
		mark := newExit(t, &config.Exit{LocalAddr: "127.0.0.2", FwMark: 0x1, IPv6: true})
		c, err := mark.DialTCP(context.Background(), "", ap6.Addr(), ap6.Port())
		if err != nil {
			t.Fatalf("另有引流方式时应能连上：%v", err)
		}
		c.Close()
	}
}

func TestIsLocal(t *testing.T) {
	if err := RefreshLocal(); err != nil {
		t.Fatal(err)
	}
	addrs, _ := net.InterfaceAddrs()
	n := 0
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ad, _ := netip.AddrFromSlice(ipn.IP)
		ad = ad.Unmap()
		n++
		if !IsLocal(ad) {
			t.Errorf("%s 配置在本机网卡上，应被认作本机地址", ad)
		}
		if e := (&Exit{Guard: true}); e.Allowed(ad) {
			t.Errorf("开启拦截时不应放行本机地址 %s", ad)
		}
	}
	if n == 0 {
		t.Skip("本机没有任何网卡地址")
	}
	if IsLocal(netip.MustParseAddr("192.0.2.123")) {
		t.Errorf("192.0.2.123 不是本机地址")
	}
	if e := (&Exit{Guard: false}); !e.Allowed(netip.MustParseAddr("127.0.0.1")) {
		t.Errorf("关闭拦截时应放行")
	}
}

// 订阅路由变化：能启动、能随 ctx 结束；有权限时改一下回环网卡上的地址，应收到通知。
func TestWatchNetwork(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := make(chan struct{}, 16)
	if err := WatchNetwork(ctx, func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}); err != nil {
		t.Fatalf("订阅失败：%v", err)
	}
	ip, err := exec.LookPath("ip")
	if err != nil || os.Geteuid() != 0 {
		t.Log("没有 ip 命令或不是 root，只检查订阅能建立")
		return
	}
	if out, err := exec.Command(ip, "addr", "add", "192.0.2.201/32", "dev", "lo").CombinedOutput(); err != nil {
		t.Logf("改不了回环网卡的地址（%s），只检查订阅能建立", strings.TrimSpace(string(out)))
		return
	}
	defer exec.Command(ip, "addr", "del", "192.0.2.201/32", "dev", "lo").Run()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Errorf("地址变化后没有收到通知")
	}
}
