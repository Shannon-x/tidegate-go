package exit

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// 路由核对。
//
// 绑定网卡（bind_interface）的套接字只能从那块网卡发包，内核替我们保证了去向。另外三种
// 引流方式（打标、源地址、属组）靠的是本机的策略路由和防火墙规则：隧道对应的路由表里
// 一旦没有路由（隧道被拆掉、规则被别的脚本清空），内核会接着查主路由表，包就按默认路由
// 从另一块网卡出去了，连接照样能建立，程序自己看不出来。
//
// 所以出口配置了 expect_interface 时，每次发起连接之前先问内核：按这个套接字的源地址和
// 标记，发往这个目标的包会从哪块网卡出去？答案不是 expect_interface，就不发起连接。
// 这和 ip route get <目标> from <源地址> mark <标记> 是同一个查询（RTM_GETROUTE），
// 走的是内核真正选路时用的那套规则和路由表，不需要任何特权。
//
// 按属组引流时，标记是防火墙在包发出之后才打上的，套接字本身没有标记。这时内核实际
// 选了两次路：先不带标记选一次（决定源地址），防火墙打标后带着标记再选一次。核对时照样
// 做两次，第二次用配置里的 route_mark。

// ErrRoute 表示路由核对没有通过：流量不会从出口配置的网卡出去。
var ErrRoute = errors.New("路由核对未通过")

const (
	rtaDst     = 1
	rtaSrc     = 2
	rtaOif     = 4
	rtaGateway = 5
	rtaPrefsrc = 7
	rtaTable   = 15
	rtaMark    = 16
	rtaUID     = 25
	rtaIPProto = 27
	rtaDport   = 29

	nlmsgHdrLen = 16
	rtmsgLen    = 12
)

// routeResult 是一次路由查询的结果。
type routeResult struct {
	oif     int
	prefsrc netip.Addr
	gateway netip.Addr
	table   uint32
}

type routeQuery struct {
	dst   netip.Addr
	src   netip.Addr // 无效表示不指定
	oif   int
	mark  uint32
	proto uint8 // syscall.IPPROTO_TCP / IPPROTO_UDP，0 表示不指定
	dport uint16
}

// 复用少量 netlink 套接字。每次查询是一次 sendto 加一次 recvfrom，内核在 sendto 里就把
// 答复准备好了，不会阻塞。
var nlPool = make(chan int, 8)

var nlSeq atomic.Uint32

func nlGet() (int, error) {
	select {
	case fd := <-nlPool:
		return fd, nil
	default:
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return -1, os.NewSyscallError("socket(netlink)", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return -1, os.NewSyscallError("bind(netlink)", err)
	}
	// 查询本来不会等待；设一个接收超时只是为了内核行为出乎意料时不至于卡住调用方。
	tv := syscall.Timeval{Sec: 2}
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	return fd, nil
}

func nlPut(fd int) {
	select {
	case nlPool <- fd:
	default:
		syscall.Close(fd)
	}
}

func nlAttr(b []byte, typ uint16, data []byte) []byte {
	l := 4 + len(data)
	var h [4]byte
	binary.NativeEndian.PutUint16(h[0:], uint16(l))
	binary.NativeEndian.PutUint16(h[2:], typ)
	b = append(b, h[:]...)
	b = append(b, data...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func u32(v uint32) []byte {
	var b [4]byte
	binary.NativeEndian.PutUint32(b[:], v)
	return b[:]
}

// buildRouteRequest 组出一条 RTM_GETROUTE 请求。
func buildRouteRequest(q routeQuery, seq uint32, uid uint32) []byte {
	dst := q.dst.Unmap()
	family, bits := uint8(syscall.AF_INET), uint8(32)
	if dst.Is6() {
		family, bits = syscall.AF_INET6, 128
	}
	b := make([]byte, nlmsgHdrLen+rtmsgLen, 128)
	binary.NativeEndian.PutUint16(b[4:], syscall.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(b[6:], syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(b[8:], seq)
	rtm := b[nlmsgHdrLen:]
	rtm[0] = family
	rtm[1] = bits
	b = nlAttr(b, rtaDst, dst.AsSlice())
	if src := q.src.Unmap(); src.IsValid() && src.Is6() == dst.Is6() {
		b[nlmsgHdrLen+2] = bits // rtm_src_len
		b = nlAttr(b, rtaSrc, src.AsSlice())
	}
	if q.oif != 0 {
		b = nlAttr(b, rtaOif, u32(uint32(q.oif)))
	}
	if q.mark != 0 {
		b = nlAttr(b, rtaMark, u32(q.mark))
	}
	b = nlAttr(b, rtaUID, u32(uid))
	if q.proto != 0 {
		// 策略路由可以按协议和端口写规则（ip rule ipproto / dport）。老内核不认识这两个属性，会直接忽略。
		b = nlAttr(b, rtaIPProto, []byte{q.proto})
		if q.dport != 0 {
			var p [2]byte
			binary.BigEndian.PutUint16(p[:], q.dport)
			b = nlAttr(b, rtaDport, p[:])
		}
	}
	binary.NativeEndian.PutUint32(b[0:], uint32(len(b)))
	return b
}

// parseRouteReply 解析内核对 RTM_GETROUTE 的答复。
func parseRouteReply(b []byte, seq uint32) (routeResult, error) {
	var r routeResult
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return r, fmt.Errorf("解析 netlink 答复失败：%w", err)
	}
	for i := range msgs {
		m := &msgs[i]
		if m.Header.Seq != seq {
			continue
		}
		switch m.Header.Type {
		case syscall.NLMSG_ERROR:
			if len(m.Data) < 4 {
				return r, errors.New("netlink 答复过短")
			}
			if code := int32(binary.NativeEndian.Uint32(m.Data)); code != 0 {
				return r, syscall.Errno(-code)
			}
		case syscall.RTM_NEWROUTE:
			attrs, err := syscall.ParseNetlinkRouteAttr(m)
			if err != nil {
				return r, fmt.Errorf("解析路由属性失败：%w", err)
			}
			for _, a := range attrs {
				switch a.Attr.Type {
				case rtaOif:
					if len(a.Value) >= 4 {
						r.oif = int(binary.NativeEndian.Uint32(a.Value))
					}
				case rtaPrefsrc:
					if ad, ok := netip.AddrFromSlice(a.Value); ok {
						r.prefsrc = ad.Unmap()
					}
				case rtaGateway:
					if ad, ok := netip.AddrFromSlice(a.Value); ok {
						r.gateway = ad.Unmap()
					}
				case rtaTable:
					if len(a.Value) >= 4 {
						r.table = binary.NativeEndian.Uint32(a.Value)
					}
				}
			}
			if r.oif == 0 {
				return r, errors.New("内核的答复里没有出口网卡")
			}
			return r, nil
		}
	}
	return r, errors.New("内核没有给出路由")
}

// lookupRoute 问内核一条路由。内核判定不可达（表里是 unreachable、prohibit，或者根本没有路由）
// 时返回对应的 errno。
func lookupRoute(q routeQuery) (routeResult, error) {
	fd, err := nlGet()
	if err != nil {
		return routeResult{}, err
	}
	seq := nlSeq.Add(1)
	req := buildRouteRequest(q, seq, uint32(os.Geteuid()))
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return routeResult{}, os.NewSyscallError("sendto(netlink)", err)
	}
	var buf [4096]byte
	for {
		n, _, err := syscall.Recvfrom(fd, buf[:], 0)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			// 套接字状态不明（超时、缓冲溢出），不放回池里。
			syscall.Close(fd)
			return routeResult{}, os.NewSyscallError("recvfrom(netlink)", err)
		}
		r, perr := parseRouteReply(buf[:n], seq)
		nlPut(fd)
		return r, perr
	}
}

// ifaceIndex 返回网卡的编号。隧道网卡重建后编号会变，所以只缓存很短的时间。
type ifaceCache struct {
	mu    sync.Mutex
	name  string
	index int
	at    time.Time
}

func (c *ifaceCache) get(name string) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.name == name && c.index != 0 && time.Since(c.at) < time.Second {
		return c.index, nil
	}
	b, err := os.ReadFile("/sys/class/net/" + name + "/ifindex")
	if err != nil {
		c.index = 0
		return 0, fmt.Errorf("网卡 %s 不存在", name)
	}
	idx, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || idx <= 0 {
		c.index = 0
		return 0, fmt.Errorf("读不到网卡 %s 的编号", name)
	}
	c.name, c.index, c.at = name, idx, time.Now()
	return idx, nil
}

func ifaceName(index int) string {
	if ifi, err := net.InterfaceByIndex(index); err == nil {
		return ifi.Name
	}
	return "#" + strconv.Itoa(index)
}

// routeFor 按这个出口的引流设置，查出发往 dst 的包会走的路由。
func (e *Exit) routeFor(dst netip.Addr, proto uint8, port uint16) (routeResult, error) {
	dst = dst.Unmap()
	q := routeQuery{dst: dst, src: e.sourceFor(dst), mark: e.fwmark, proto: proto, dport: port}
	if e.Iface != "" {
		idx, err := e.bindIdx.get(e.Iface)
		if err != nil {
			return routeResult{}, err
		}
		q.oif = idx
	}
	r, err := lookupRoute(q)
	if err != nil || e.routeMark == 0 {
		return r, err
	}
	// 防火墙打标后的第二次选路：带上标记，源地址用第一次选出来的那个。
	q.mark = e.routeMark
	if !q.src.IsValid() {
		q.src = r.prefsrc
	}
	return lookupRoute(q)
}

// CheckRoute 核对发往 dst 的流量是不是会从 expect_interface 出去。没有配置 expect_interface
// 时直接通过。proto 是 syscall.IPPROTO_TCP 或 IPPROTO_UDP。
func (e *Exit) CheckRoute(dst netip.Addr, proto uint8, port uint16) error {
	if e.expectIface == "" {
		return nil
	}
	want, err := e.expectIdx.get(e.expectIface)
	if err != nil {
		return fmt.Errorf("出口 %s：%w：%v", e.Name, ErrRoute, err)
	}
	r, err := e.routeFor(dst, proto, port)
	if err != nil {
		return fmt.Errorf("出口 %s：%w：到 %s 没有可用的路由（%v）", e.Name, ErrRoute, dst, err)
	}
	if r.oif != want {
		return fmt.Errorf("出口 %s：%w：到 %s 的流量会从 %s 出去，不是 %s", e.Name, ErrRoute, dst, ifaceName(r.oif), e.expectIface)
	}
	return nil
}

// DescribeRoute 用一句话说明发往 dst 的流量按现在的规则会怎么走，供 check 和日志展示。
func (e *Exit) DescribeRoute(dst netip.Addr) (string, error) {
	r, err := e.routeFor(dst, syscall.IPPROTO_TCP, 443)
	if err != nil {
		return "", err
	}
	s := "从 " + ifaceName(r.oif) + " 出去"
	if r.prefsrc.IsValid() {
		s += "，源地址 " + r.prefsrc.String()
	}
	if r.gateway.IsValid() {
		s += "，网关 " + r.gateway.String()
	}
	if r.table != 0 && r.table != 254 {
		s += "，路由表 " + strconv.FormatUint(uint64(r.table), 10)
	}
	return s, nil
}

// ExpectInterface 返回配置的 expect_interface，没有时为空。
func (e *Exit) ExpectInterface() string { return e.expectIface }

// Enforced 报告这个出口的去向有没有保证：绑定了网卡（内核保证），或者配置了路由核对。
func (e *Exit) Enforced() bool { return e.Iface != "" || e.expectIface != "" }
