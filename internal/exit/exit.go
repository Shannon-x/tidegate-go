// Package exit 封装一个出口：按配置把套接字绑定到指定网卡、源地址、fwmark，
// 或者以指定属组创建套接字，并提供经由该出口的 DNS 解析（带缓存）。
package exit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"tidegate/internal/config"
)

type Exit struct {
	Name  string
	Iface string
	// Guard 为真时，DialTCP 拒绝发往本机、内网等地址的连接（探测不受影响）。
	Guard bool

	localAddr  netip.Addr // IPv4 源地址
	localAddr6 netip.Addr // IPv6 源地址
	fwmark     uint32
	gid        uint32
	hasGID     bool
	statsIface string
	ipv6       bool
	timeout    time.Duration

	// 路由核对（见 route.go）：流量必须从 expectIface 出去；routeMark 是防火墙给这个出口的
	// 流量打的标记，按属组引流时用它来模拟打标后的选路。
	expectIface string
	routeMark   uint32
	expectIdx   ifaceCache
	bindIdx     ifaceCache

	dnsServers []string
	dnsAddrs   []netip.AddrPort // 与 dnsServers 一一对应
	dnsNext    atomic.Uint32
	resolver   *net.Resolver
	cache      *dnsCache

	// 经该出口转发的累计字节数与连接数（供状态页和无网卡计数时使用）。
	BytesUp   atomic.Int64 // 发往远端
	BytesDown atomic.Int64 // 从远端收到
	Dials     atomic.Int64
	DialFails atomic.Int64
	// 因为路由核对没通过而没有发起的连接数（含探测和域名解析）。
	RouteRefused atomic.Int64
}

// New 根据配置创建出口。
func New(name string, c *config.Exit, dnsTTL time.Duration) (*Exit, error) {
	e := &Exit{
		Name:       name,
		Iface:      c.BindInterface,
		fwmark:     c.FwMark,
		ipv6:       c.IPv6,
		timeout:    c.ConnectTimeout.D(),
		dnsServers: c.DNS,
		statsIface: c.StatsInterface,

		expectIface: c.ExpectInterface,
		routeMark:   c.RouteMark,
	}
	if e.statsIface == "" {
		e.statsIface = c.BindInterface
	}
	if c.GID != "" {
		gid, err := lookupGID(c.GID)
		if err != nil {
			return nil, fmt.Errorf("出口 %s 的 gid：%w", name, err)
		}
		e.gid, e.hasGID = gid, true
	}
	for _, d := range c.DNS {
		ap, err := netip.ParseAddrPort(d)
		if err != nil {
			return nil, fmt.Errorf("出口 %s 的 dns %q 需要写成 ip:port", name, d)
		}
		e.dnsAddrs = append(e.dnsAddrs, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
	}
	if c.LocalAddr != "" {
		a, err := netip.ParseAddr(c.LocalAddr)
		if err != nil || !a.Unmap().Is4() {
			return nil, fmt.Errorf("出口 %s 的 local_addr %q 需要是一个 IPv4 地址", name, c.LocalAddr)
		}
		e.localAddr = a.Unmap()
	}
	if c.LocalAddr6 != "" {
		a, err := netip.ParseAddr(c.LocalAddr6)
		if err != nil || !a.Is6() || a.Is4In6() {
			return nil, fmt.Errorf("出口 %s 的 local_addr6 %q 需要是一个 IPv6 地址", name, c.LocalAddr6)
		}
		e.localAddr6 = a
	}
	e.resolver = &net.Resolver{
		PreferGo: true,
		// 忽略系统 resolv.conf 里的服务器，改用配置的 DNS，并且查询本身也从这个出口发出，
		// 这样解析器看到的是出口 IP，CDN 调度结果与实际出口一致。
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			i := int(e.dnsNext.Add(1)-1) % len(e.dnsServers)
			ap := e.dnsAddrs[i]
			tcp := strings.HasPrefix(network, "tcp")
			proto := uint8(syscall.IPPROTO_UDP)
			if tcp {
				proto = syscall.IPPROTO_TCP
			}
			// 解析请求和普通连接一样要从这个出口出去，同样先核对去向。
			if err := e.preflight(ap.Addr(), proto, ap.Port()); err != nil {
				return nil, err
			}
			if e.hasGID {
				sotype := syscall.SOCK_DGRAM
				if tcp {
					sotype = syscall.SOCK_STREAM
				}
				return e.dialRaw(ctx, sotype, ap, 3*time.Second)
			}
			d := net.Dialer{Timeout: 3 * time.Second, Control: e.control}
			if src := e.sourceFor(ap.Addr()); src.IsValid() {
				if tcp {
					d.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
				} else {
					d.LocalAddr = &net.UDPAddr{IP: src.AsSlice()}
				}
			}
			return d.DialContext(ctx, network, ap.String())
		},
	}
	e.cache = newDNSCache(dnsTTL)
	return e, nil
}

// control 在 connect/bind 之前设置套接字选项（标准库拨号器的回调）。
func (e *Exit) control(network, _ string, rc syscall.RawConn) error {
	noPort := (e.localAddr.IsValid() && network == "tcp4") || (e.localAddr6.IsValid() && network == "tcp6")
	if e.Iface == "" && e.fwmark == 0 && !noPort {
		return nil
	}
	var serr error
	err := rc.Control(func(fd uintptr) {
		if noPort {
			// 尽力而为：老内核不支持时只是回到原来的行为。
			syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBindAddressNoPort, 1)
		}
		serr = e.setOpts(int(fd))
	})
	if err != nil {
		return err
	}
	return serr
}

// keepAlive 是出口连接的 TCP 保活参数：空闲 60 秒后每 15 秒探测一次，4 次无应答断开。
var keepAlive = net.KeepAliveConfig{
	Enable:   true,
	Idle:     60 * time.Second,
	Interval: 15 * time.Second,
	Count:    4,
}

func (e *Exit) dialer() *net.Dialer {
	return &net.Dialer{
		Timeout:         e.timeout,
		Control:         e.control,
		KeepAliveConfig: keepAlive,
	}
}

// sourceFor 返回连接 dst 时要绑定的源地址：IPv4 目标用 local_addr，IPv6 目标用 local_addr6。
// 没有配置对应的那一个时返回无效地址。
func (e *Exit) sourceFor(dst netip.Addr) netip.Addr {
	if dst.Unmap().Is4() {
		return e.localAddr
	}
	return e.localAddr6
}

// sourceOnly 报告这个出口是不是只靠源地址引流（没有绑网卡、打标或属组）。
func (e *Exit) sourceOnly() bool {
	return (e.localAddr.IsValid() || e.localAddr6.IsValid()) && e.Iface == "" && e.fwmark == 0 && !e.hasGID
}

// ErrNoSource 表示出口只靠源地址引流，却没有目标这个地址族的源地址。这时套接字上没有任何
// 引流设置，连接会按本机默认路由出去，所以直接拒绝。
var ErrNoSource = errors.New("没有这个地址族的源地址")

// preflight 在创建套接字之前检查能不能经这个出口把流量发往 dst，不发任何包。
func (e *Exit) preflight(dst netip.Addr, proto uint8, port uint16) error {
	dst = dst.Unmap()
	if e.sourceOnly() && !e.sourceFor(dst).IsValid() {
		return fmt.Errorf("出口 %s 只按源地址引流：%w（%s）", e.Name, ErrNoSource, dst)
	}
	if err := e.CheckRoute(dst, proto, port); err != nil {
		e.RouteRefused.Add(1)
		return err
	}
	return nil
}

// ErrNoAddress 表示域名解析成功但没有该出口可用的地址族。
var ErrNoAddress = errors.New("没有可用的地址")

// DialTCP 经该出口连接目标。host 非空时先经该出口解析域名。
func (e *Exit) DialTCP(ctx context.Context, host string, ip netip.Addr, port uint16) (*net.TCPConn, error) {
	e.Dials.Add(1)
	conn, err := e.dialTCP(ctx, host, ip, port, e.Guard)
	if err != nil {
		e.DialFails.Add(1)
	}
	return conn, err
}

// ProbeTCP 与 DialTCP 相同，但不计入拨号统计，供链路探测使用。
func (e *Exit) ProbeTCP(ctx context.Context, host string, ip netip.Addr, port uint16) (*net.TCPConn, error) {
	return e.dialTCP(ctx, host, ip, port, false)
}

func (e *Exit) dialTCP(ctx context.Context, host string, ip netip.Addr, port uint16, guard bool) (*net.TCPConn, error) {
	var addrs []netip.Addr
	if host != "" {
		var err error
		if addrs, err = e.Resolve(ctx, host); err != nil {
			return nil, err
		}
	} else {
		if ip.Is6() && !e.ipv6 {
			return nil, fmt.Errorf("出口 %s 未启用 IPv6：%w", e.Name, ErrNoAddress)
		}
		addrs = []netip.Addr{ip}
	}
	if guard {
		// 解析之后再检查：域名可以解析到内网地址，只看域名拦不住。
		ok := make([]netip.Addr, 0, len(addrs))
		for _, a := range addrs {
			if !IsSpecial(a) && !IsLocal(a) {
				ok = append(ok, a)
			}
		}
		if len(ok) == 0 {
			return nil, ErrForbidden
		}
		addrs = ok
	}
	d := e.dialer()
	var lastErr error
	// 最多尝试前 3 个地址，避免在坏地址上耗尽超时。
	tried := 0
	for _, a := range addrs {
		if tried >= 3 {
			break
		}
		a = a.Unmap()
		var c net.Conn
		var err error
		if err = e.preflight(a, syscall.IPPROTO_TCP, port); err != nil {
			// 没有发出任何包，不算一次尝试。
			lastErr = err
			continue
		}
		tried++
		if e.hasGID {
			if c, err = e.dialRaw(ctx, syscall.SOCK_STREAM, netip.AddrPortFrom(a, port), e.timeout); err == nil {
				c.(*net.TCPConn).SetKeepAliveConfig(keepAlive)
			}
		} else {
			network, dd := "tcp4", *d
			if a.Is6() {
				network = "tcp6"
			}
			if src := e.sourceFor(a); src.IsValid() {
				dd.LocalAddr = &net.TCPAddr{IP: src.AsSlice()}
			}
			c, err = dd.DialContext(ctx, network, netip.AddrPortFrom(a, port).String())
		}
		if err == nil {
			return c.(*net.TCPConn), nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	if lastErr == nil {
		lastErr = ErrNoAddress
	}
	return nil, lastErr
}

// ListenUDP 创建一个经该出口收发的 UDP 套接字。
func (e *Exit) ListenUDP(ctx context.Context) (*net.UDPConn, error) {
	if e.hasGID {
		return e.listenUDPRaw()
	}
	lc := net.ListenConfig{Control: e.control}
	network, addr := "udp4", "0.0.0.0:0"
	switch {
	case e.localAddr.IsValid():
		addr = netip.AddrPortFrom(e.localAddr, 0).String()
	case e.localAddr6.IsValid():
		network, addr = "udp6", netip.AddrPortFrom(e.localAddr6, 0).String()
	case e.ipv6:
		network, addr = "udp", "[::]:0"
	}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

// Resolve 经该出口解析域名，结果带缓存。
func (e *Exit) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return e.cache.lookup(ctx, host, func(ctx context.Context) ([]netip.Addr, error) {
		network := "ip4"
		if e.ipv6 {
			network = "ip"
		}
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addrs, err := e.resolver.LookupNetIP(ctx, network, host)
		if err != nil {
			return nil, err
		}
		out := addrs[:0]
		for _, a := range addrs {
			out = append(out, a.Unmap())
		}
		if len(out) == 0 {
			return nil, ErrNoAddress
		}
		return out, nil
	})
}

// SupportsIPv6 表示该出口是否允许 IPv6 目标。
func (e *Exit) SupportsIPv6() bool { return e.ipv6 }

// SupportsUDP 报告这个出口的 UDP 套接字能不能发往 a。出口的 UDP 套接字只有一个：绑定了
// 源地址时它只属于那一个地址族；没有绑定时，开了 ipv6 就是双栈，否则只有 IPv4。
func (e *Exit) SupportsUDP(a netip.Addr) bool {
	v4 := a.Unmap().Is4()
	switch {
	case e.localAddr.IsValid():
		return v4
	case e.localAddr6.IsValid():
		return !v4 && e.ipv6
	default:
		return v4 || e.ipv6
	}
}

// CheckUDP 在向 a 发 UDP 数据报之前核对去向，不发任何包。
func (e *Exit) CheckUDP(a netip.AddrPort) error {
	return e.preflight(a.Addr(), syscall.IPPROTO_UDP, a.Port())
}

// Method 用一句话描述这个出口的引流方式，供日志和 check 展示。
func (e *Exit) Method() string {
	var parts []string
	if e.Iface != "" {
		parts = append(parts, "绑定网卡 "+e.Iface)
	}
	if e.fwmark != 0 {
		parts = append(parts, fmt.Sprintf("打标 0x%x", e.fwmark))
	}
	if e.localAddr.IsValid() {
		parts = append(parts, "源地址 "+e.localAddr.String())
	}
	if e.localAddr6.IsValid() {
		parts = append(parts, "IPv6 源地址 "+e.localAddr6.String())
	}
	if e.hasGID {
		parts = append(parts, fmt.Sprintf("属组 %d", e.gid))
	}
	m := "本机默认路由"
	if len(parts) > 0 {
		m = strings.Join(parts, " + ")
	}
	if e.expectIface != "" {
		m += "；核对去向 " + e.expectIface
		if e.routeMark != 0 {
			m += fmt.Sprintf("（防火墙标记 0x%x）", e.routeMark)
		}
	}
	return m
}

// StatsIface 返回用来统计这条线路流量的网卡名，没有时为空。
func (e *Exit) StatsIface() string { return e.statsIface }

// IfaceBytes 读取线路网卡（stats_interface，没写时是 bind_interface）的累计收发字节数。
// 两者都没有配置、或者读不到时 ok 为 false。
func (e *Exit) IfaceBytes() (rx, tx uint64, ok bool) {
	if e.statsIface == "" {
		return 0, 0, false
	}
	read := func(name string) (uint64, bool) {
		b, err := os.ReadFile("/sys/class/net/" + e.statsIface + "/statistics/" + name)
		if err != nil {
			return 0, false
		}
		v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		return v, err == nil
	}
	rx, ok1 := read("rx_bytes")
	tx, ok2 := read("tx_bytes")
	return rx, tx, ok1 && ok2
}
