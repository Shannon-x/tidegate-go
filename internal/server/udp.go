package server

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"tidegate/internal/exit"
	"tidegate/internal/flow"
	"tidegate/internal/rules"
	"tidegate/internal/sniff"
	"tidegate/internal/socks5"
)

// UDP 缓冲池。套接字空闲时不占用缓冲区：只有内核报告可读时才取一个，处理完立刻归还，
// 所以内存占用取决于同时在处理的数据报数量，而不是 UDP 关联的数量。
const udpBufSize = 65536

var udpPool = sync.Pool{New: func() any { b := make([]byte, udpBufSize); return &b }}

// recvUDP 从 rc 收一个数据报到 buf[off:]。buf 来自 udpPool，调用方负责归还。
func recvUDP(rc syscall.RawConn, off int) (bp *[]byte, n int, from netip.AddrPort, err error) {
	var sa syscall.Sockaddr
	var rerr error
	cerr := rc.Read(func(fd uintptr) bool {
		if bp == nil {
			bp = udpPool.Get().(*[]byte)
		}
		for {
			n, sa, rerr = syscall.Recvfrom(int(fd), (*bp)[off:], syscall.MSG_DONTWAIT)
			if rerr != syscall.EINTR {
				break
			}
		}
		if rerr == syscall.EAGAIN {
			// 暂时没有数据：归还缓冲区，等运行时通知可读后再来。
			udpPool.Put(bp)
			bp = nil
			return false
		}
		return true
	})
	if cerr != nil || rerr != nil {
		if bp != nil {
			udpPool.Put(bp)
		}
		if cerr != nil {
			return nil, 0, from, cerr
		}
		return nil, 0, from, rerr
	}
	switch a := sa.(type) {
	case *syscall.SockaddrInet4:
		from = netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
	case *syscall.SockaddrInet6:
		from = netip.AddrPortFrom(netip.AddrFrom16(a.Addr).Unmap(), uint16(a.Port))
	}
	return bp, n, from, nil
}

// assoc 是一次 SOCKS5 UDP ASSOCIATE：一个面向客户端的套接字，加上每个出口各一个对外套接字。
type assoc struct {
	s      *Server
	ctx    context.Context
	client *net.UDPConn
	peerIP netip.Addr // 只接受来自发起该关联的客户端 IP 的数据报

	clientAddr atomic.Pointer[netip.AddrPort]

	mu     sync.Mutex
	closed bool
	outs   [2]*net.UDPConn // 0 主线，1 备线
	flows  map[string]*udpFlow
	// byRemote 按（出口，远端地址）索引流，用来给回包放行和记账。
	// 同一个关联里可能有多个域名解析到同一个远端地址，所以值是一个小切片。
	byRemote map[remoteKey][]*udpFlow
}

type remoteKey struct {
	idx  int
	addr netip.AddrPort
}

type udpFlow struct {
	f       *flow.Flow
	key     string
	idx     int
	ex      *exit.Exit
	out     *net.UDPConn
	target  netip.AddrPort
	drop    bool
	ready   bool     // 域名已解析完成
	pending [][]byte // 解析完成前暂存的数据报
	last    atomic.Int64
	// redecide 由驱逐逻辑置位：下一个数据报到来时重新选路。
	redecide atomic.Bool

	// 目标是纯 IP 的 QUIC：先把开头的数据报喂给 quic 取 SNI，取到（或确定取不到）后才选路。
	// 在这之前这条流只是占位，数据报暂存在 pending 里。
	quic     *sniff.QUIC
	quicDest socks5.Dest
	timer    *time.Timer
}

const maxPendingUDP = 8

func (s *Server) handleAssociate(ctx context.Context, ctl *net.TCPConn) {
	laddr, _ := ctl.LocalAddr().(*net.TCPAddr)
	raddr, _ := ctl.RemoteAddr().(*net.TCPAddr)
	if laddr == nil || raddr == nil {
		return
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: laddr.IP})
	if err != nil {
		socks5.WriteReply(ctl, socks5.RepGeneralFailure, netip.AddrPort{})
		return
	}
	a := &assoc{
		s: s, ctx: ctx, client: pc,
		peerIP:   raddr.AddrPort().Addr().Unmap(),
		flows:    make(map[string]*udpFlow),
		byRemote: make(map[remoteKey][]*udpFlow),
	}
	s.assocs.Store(a, struct{}{})
	defer func() {
		s.assocs.Delete(a)
		a.close()
	}()

	bind := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	if socks5.WriteReply(ctl, socks5.RepSuccess, netip.AddrPortFrom(bind.Addr().Unmap(), bind.Port())) != nil {
		return
	}
	go a.clientLoop()
	// 关联的生命周期跟随这条 TCP 控制连接。
	io.Copy(io.Discard, ctl)
}

func (a *assoc) close() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	flows := a.flows
	a.flows, a.byRemote = map[string]*udpFlow{}, map[remoteKey][]*udpFlow{}
	outs := a.outs
	a.mu.Unlock()

	a.client.Close()
	for _, o := range outs {
		if o != nil {
			o.Close()
		}
	}
	for _, uf := range flows {
		if uf.timer != nil {
			uf.timer.Stop()
		}
		if uf.f != nil {
			a.s.reg.Remove(uf.f)
		}
	}
}

// clientLoop 读取客户端发来的数据报并转发到选定的出口。
func (a *assoc) clientLoop() {
	rc, err := a.client.SyscallConn()
	if err != nil {
		return
	}
	for {
		bp, n, from, err := recvUDP(rc, 0)
		if err != nil {
			return
		}
		a.fromClient((*bp)[:n], from)
		udpPool.Put(bp)
	}
}

func (a *assoc) fromClient(pkt []byte, from netip.AddrPort) {
	if from.Addr() != a.peerIP {
		return
	}
	if cur := a.clientAddr.Load(); cur == nil || *cur != from {
		a.clientAddr.Store(&from)
	}
	hlen, err := socks5.UDPHeaderLen(pkt)
	if err != nil {
		return
	}
	payload := pkt[hlen:]
	// 用头部里的原始地址字节做键：map[string(bytes)] 的查找不会分配内存，
	// 只有新建流时才需要真正解析地址。
	rawKey := pkt[3:hlen]

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	uf := a.flows[string(rawKey)]
	if uf != nil && uf.redecide.Load() {
		a.dropFlowLocked(uf)
		uf = nil
	}
	if uf == nil {
		dest, _, perr := socks5.ParseUDP(pkt)
		if perr != nil {
			a.mu.Unlock()
			return
		}
		if dest.Host == "" && a.s.sniffUDP && sniff.LooksLikeQUIC(payload) {
			uf = a.startQUICLocked(string(rawKey), dest)
		} else {
			uf = a.newFlowLocked(string(rawKey), dest, "", sniff.QUICLike(payload))
		}
	}
	var held [][]byte
	if uf.quic != nil {
		host, st := uf.quic.Feed(payload)
		if st == sniff.NeedMore && len(uf.pending) < maxPendingUDP {
			// ClientHello 还没收全：先存着，等同一条流的下一个数据报。
			uf.pending = append(uf.pending, append([]byte(nil), payload...))
			a.mu.Unlock()
			return
		}
		uf, held = a.finishQUICLocked(uf, host)
	}
	if uf.drop {
		a.mu.Unlock()
		return
	}
	if !uf.ready {
		if len(uf.pending) < maxPendingUDP {
			uf.pending = append(uf.pending, append([]byte(nil), payload...))
		}
		a.mu.Unlock()
		return
	}
	out, target := uf.out, uf.target
	a.mu.Unlock()

	uf.last.Store(time.Now().UnixNano())
	uf.send(out, target, held...)
	uf.send(out, target, payload)
}

// send 把数据报发往远端并记账。
func (uf *udpFlow) send(out *net.UDPConn, target netip.AddrPort, payloads ...[]byte) {
	for _, p := range payloads {
		if _, err := out.WriteToUDPAddrPort(p, target); err == nil {
			uf.f.Up.Add(int64(len(p)))
			uf.ex.BytesUp.Add(int64(len(p)))
		}
	}
}

// startQUICLocked 为一条看起来是 QUIC 的新流建立占位，等取到 SNI 再选路。调用时持有 a.mu。
func (a *assoc) startQUICLocked(key string, dest socks5.Dest) *udpFlow {
	uf := &udpFlow{key: key, quic: new(sniff.QUIC), quicDest: dest}
	uf.last.Store(time.Now().UnixNano())
	a.flows[key] = uf
	// 剩下的包一直不来时不能无限期扣着已收到的包。
	uf.timer = time.AfterFunc(a.s.cfg.Sniff.Timeout.D(), func() {
		a.mu.Lock()
		if a.closed || a.flows[key] != uf || uf.quic == nil {
			a.mu.Unlock()
			return
		}
		nf, held := a.finishQUICLocked(uf, "")
		if nf.drop || !nf.ready {
			a.mu.Unlock()
			return
		}
		out, target := nf.out, nf.target
		a.mu.Unlock()
		nf.send(out, target, held...)
	})
	return uf
}

// finishQUICLocked 结束嗅探：用取到的域名（可能为空）正式选路，返回新流和之前暂存的数据报。
// 调用时持有 a.mu。
func (a *assoc) finishQUICLocked(old *udpFlow, host string) (*udpFlow, [][]byte) {
	if old.timer != nil {
		old.timer.Stop()
	}
	old.quic = nil
	delete(a.flows, old.key)
	if host != "" {
		a.s.sniffHit.Add(1)
	} else {
		a.s.sniffMiss.Add(1)
	}
	return a.newFlowLocked(old.key, old.quicDest, host, true), old.pending
}

// newFlowLocked 为一个新的目标做分类和选路。sniffed 是从 QUIC 握手里取到的域名，没有则为空；
// quicLike 表示这条流的第一个数据报像 QUIC。调用时持有 a.mu。
func (a *assoc) newFlowLocked(key string, dest socks5.Dest, sniffed string, quicLike bool) *udpFlow {
	s := a.s
	uf := &udpFlow{key: key}
	uf.last.Store(time.Now().UnixNano())
	a.flows[key] = uf

	if dest.Host == "" && !s.resi.Allowed(dest.IP) {
		s.forbidden.Add(1)
		uf.drop = true
		return uf
	}
	domain := rules.NormalizeDomain(dest.Host)
	if domain == "" {
		domain = sniffed
	}
	cf := s.cls.Load()
	cl, site := cf.Lookup(domain, dest.IP)
	if domain == "" && quicLike && dest.Port == 443 && cl == cf.Default() && s.cfg.UDP.QUICWithoutDomain == "reject" {
		// 拿不到域名的 QUIC 无法可靠分类：丢弃后客户端会回落到 TCP，届时可以嗅探 SNI。
		// 这也包括半路出现的 QUIC（分流器重启后，原来走主线的连接不能悄悄改从备线出去）。
		// 443 端口上不像 QUIC 的 UDP（STUN、DTLS、WireGuard 等）不在此列，照常转发。
		s.quicDrops.Add(1)
		uf.drop = true
		return uf
	}
	bucket := rules.Bucket(site)
	ex, onResi, shed, ok := s.route(cl, bucket)
	if !ok {
		s.rejected.Add(1)
		uf.drop = true
		return uf
	}
	idx := 1
	if onResi {
		idx = 0
	}
	out, err := a.outLocked(idx, ex)
	if err != nil {
		s.dialErrors.Add(1)
		uf.drop = true
		return uf
	}
	s.count(cl, onResi, shed)
	uf.idx, uf.ex, uf.out = idx, ex, out
	uf.f = &flow.Flow{UDP: true, Class: cl, Bucket: bucket, Site: site, Dest: dest.String(), OnResi: onResi}
	if sniffed != "" {
		uf.f.Dest = sniffed + " (" + dest.String() + ")"
	}
	uf.f.Kill = func() { uf.redecide.Store(true) }
	s.reg.Add(uf.f)

	if dest.Host == "" {
		if dest.IP.Is6() && !ex.SupportsIPv6() {
			a.dropFlowLocked(uf)
			uf.drop = true
			a.flows[key] = uf
			return uf
		}
		uf.target = netip.AddrPortFrom(dest.IP, dest.Port)
		uf.ready = true
		a.addRemoteLocked(uf)
		return uf
	}
	// 域名目标：异步解析，期间到达的数据报先暂存。
	go a.resolve(uf, dest)
	return uf
}

func (a *assoc) resolve(uf *udpFlow, dest socks5.Dest) {
	ctx, cancel := context.WithTimeout(a.ctx, 5*time.Second)
	addrs, err := uf.ex.Resolve(ctx, dest.Host)
	cancel()

	a.mu.Lock()
	if a.closed || a.flows[uf.key] != uf {
		a.mu.Unlock()
		return
	}
	if err == nil {
		// 解析之后再检查一次：域名可以解析到内网地址。
		ok := addrs[:0:0]
		for _, ad := range addrs {
			if uf.ex.Allowed(ad) {
				ok = append(ok, ad)
			}
		}
		if len(ok) == 0 && len(addrs) > 0 {
			a.s.forbidden.Add(1)
		}
		addrs = ok
	}
	if err != nil || len(addrs) == 0 {
		uf.drop = true
		uf.pending = nil
		if uf.f != nil {
			a.s.reg.Remove(uf.f)
		}
		a.mu.Unlock()
		return
	}
	uf.target = netip.AddrPortFrom(addrs[0], dest.Port)
	uf.ready = true
	a.addRemoteLocked(uf)
	pending := uf.pending
	uf.pending = nil
	out, target := uf.out, uf.target
	a.mu.Unlock()

	for _, p := range pending {
		if _, err := out.WriteToUDPAddrPort(p, target); err == nil {
			uf.f.Up.Add(int64(len(p)))
			uf.ex.BytesUp.Add(int64(len(p)))
		}
	}
}

// dropFlowLocked 移除一条流的选路结果。调用时持有 a.mu。
func (a *assoc) dropFlowLocked(uf *udpFlow) {
	delete(a.flows, uf.key)
	if uf.ready {
		k := remoteKey{uf.idx, uf.target}
		list := a.byRemote[k]
		for i, x := range list {
			if x == uf {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(a.byRemote, k)
		} else {
			a.byRemote[k] = list
		}
	}
	if uf.f != nil {
		a.s.reg.Remove(uf.f)
	}
}

// addRemoteLocked 登记一条已就绪的流的远端地址。调用时持有 a.mu。
func (a *assoc) addRemoteLocked(uf *udpFlow) {
	k := remoteKey{uf.idx, uf.target}
	a.byRemote[k] = append(a.byRemote[k], uf)
}

// outLocked 返回该关联在指定出口上的对外套接字，首次使用时创建。调用时持有 a.mu。
func (a *assoc) outLocked(idx int, ex *exit.Exit) (*net.UDPConn, error) {
	if a.outs[idx] != nil {
		return a.outs[idx], nil
	}
	out, err := ex.ListenUDP(a.ctx)
	if err != nil {
		return nil, err
	}
	a.outs[idx] = out
	go a.remoteLoop(idx, ex, out)
	return out, nil
}

// remoteLoop 读取远端的回包，加上 SOCKS5 头后发回客户端。
func (a *assoc) remoteLoop(idx int, ex *exit.Exit, out *net.UDPConn) {
	rc, err := out.SyscallConn()
	if err != nil {
		return
	}
	for {
		// 在负载前预留头部空间，这样加头时不需要移动负载。
		bp, n, from, err := recvUDP(rc, socks5.MaxUDPHeader)
		if err != nil {
			return
		}
		a.fromRemote(idx, ex, *bp, n, from)
		udpPool.Put(bp)
	}
}

func (a *assoc) fromRemote(idx int, ex *exit.Exit, buf []byte, n int, from netip.AddrPort) {
	a.mu.Lock()
	var uf *udpFlow
	// 多条流共用一个远端地址时，把回包记在最近发过包的那条上。
	for _, x := range a.byRemote[remoteKey{idx, from}] {
		if uf == nil || x.last.Load() > uf.last.Load() {
			uf = x
		}
	}
	a.mu.Unlock()
	if uf == nil {
		return // 只转发来自已联系过的远端的回包
	}
	ca := a.clientAddr.Load()
	if ca == nil {
		return
	}
	hlen := socks5.PutUDPHeader(buf[:socks5.MaxUDPHeader], from)
	pkt := buf[socks5.MaxUDPHeader-hlen : socks5.MaxUDPHeader+n]
	uf.last.Store(time.Now().UnixNano())
	if _, err := a.client.WriteToUDPAddrPort(pkt, *ca); err == nil {
		uf.f.Down.Add(int64(n))
		ex.BytesDown.Add(int64(n))
	}
}

// sweep 清理空闲的 UDP 流。
func (a *assoc) sweep(now time.Time, idle time.Duration) {
	cutoff := now.Add(-idle).UnixNano()
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, uf := range a.flows {
		if uf.last.Load() < cutoff {
			if uf.timer != nil {
				uf.timer.Stop()
			}
			a.dropFlowLocked(uf)
		}
	}
}

// janitor 周期性清理所有关联里的空闲 UDP 流。
func (s *Server) janitor(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			idle := s.cfg.UDP.IdleTimeout.D()
			s.assocs.Range(func(k, _ any) bool {
				k.(*assoc).sweep(now, idle)
				return true
			})
		}
	}
}
