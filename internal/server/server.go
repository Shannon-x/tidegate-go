// Package server 把各部分组装起来：SOCKS5 入口、分类选路、TCP/UDP 转发和控制循环。
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"tidegate/internal/config"
	"tidegate/internal/control"
	"tidegate/internal/exit"
	"tidegate/internal/flow"
	"tidegate/internal/monitor"
	"tidegate/internal/rules"
	"tidegate/internal/sniff"
	"tidegate/internal/socks5"
)

type Server struct {
	cfg *config.Config
	log *slog.Logger

	resi, dc *exit.Exit
	cls      atomic.Pointer[rules.Classifier]
	reg      *flow.Registry

	// 数据面实际使用的压力值（float64 的位模式）。控制循环写，转发路径读。
	pressure atomic.Uint64
	// 主线链路是否被判定为断开。
	down atomic.Bool

	sem        chan struct{}
	sniffPorts map[uint16]bool
	sniffUDP   bool     // 对纯 IP 目标的 UDP 数据报做 QUIC 域名识别
	assocs     sync.Map // *assoc -> struct{}

	// 计数器
	accepted   atomic.Int64
	overLimit  atomic.Int64
	rejected   atomic.Int64
	forbidden  atomic.Int64
	sniffHit   atomic.Int64
	sniffMiss  atomic.Int64
	dialErrors atomic.Int64
	fallbacks  atomic.Int64
	evicted    atomic.Int64
	quicDrops  atomic.Int64
	reroutes   atomic.Int64 // 备线上的 UDP 流因为出现了该走主线的新会话而改道的次数
	perClass   atomic.Pointer[[]classCounters]

	// 路由核对的状态：下标 0 主线，1 备线。routeBad 为真表示按现在的路由规则，
	// 这个出口的流量不会从它配置的网卡出去。
	routeBad  [2]atomic.Bool
	sentinels []netip.AddrPort
	// UDP 丢弃结论的保留时间（纳秒）。
	dropTTL atomic.Int64
	// 主线线路的连接数上限（见 conns.go）。
	conn connLimiter

	// 控制面
	ctl       *control.Controller
	prober    *monitor.Prober
	resiMeter *monitor.RateMeter
	dcMeter   *monitor.RateMeter

	mu       sync.Mutex // 保护以下状态页数据
	status   Status
	events   []Event
	override *override
	routes   []RouteStatus
}

type classCounters struct {
	Resi atomic.Int64 // 选路到主线的连接数
	DC   atomic.Int64 // 选路到备线的连接数
	Shed atomic.Int64 // 其中因压力被卸载到备线的连接数
}

type override struct {
	pressure float64
	until    time.Time
}

// New 创建服务。classifier 已由调用方构建好（方便 check 子命令复用）。
func New(cfg *config.Config, cf *rules.Classifier, log *slog.Logger) (*Server, error) {
	s := &Server{cfg: cfg, log: log, reg: flow.NewRegistry()}
	s.dropTTL.Store(int64(defaultDropTTL))
	var err error
	ttl := cfg.Limits.DNSCacheTTL.D()
	if s.resi, err = exit.New(cfg.Residential, cfg.Exits[cfg.Residential], ttl); err != nil {
		return nil, err
	}
	if s.dc, err = exit.New(cfg.Datacenter, cfg.Exits[cfg.Datacenter], ttl); err != nil {
		return nil, err
	}
	guard := cfg.PrivateTargets != "allow"
	s.resi.Guard, s.dc.Guard = guard, guard
	if err := exit.RefreshLocal(); err != nil {
		log.Warn("读取本机地址失败，发往本机公网地址的请求暂时拦不住", "err", err)
	}
	for _, ex := range []*exit.Exit{s.resi, s.dc} {
		log.Info("exit", "name", ex.Name, "method", ex.Method(), "stats_interface", ex.StatsIface())
		if err := ex.Verify(); err != nil {
			if errors.Is(err, exit.ErrNoSetgid) {
				// 权限问题重试也不会好，直接报错退出，比带病运行容易发现。
				return nil, err
			}
			// 例如隧道网卡还没起来：照常启动，弹性流量在主线拨号失败时会改走备线。
			log.Warn("出口自检未通过，先继续启动", "err", err)
		}
	}
	if !s.resi.Enforced() {
		log.Warn("主线出口没有绑定网卡，也没有配置 expect_interface：隧道的路由不在时，流量会按本机默认路由出去，程序发现不了。建议写上 expect_interface", "exit", s.resi.Name)
	}
	s.SetClassifier(cf)
	s.initConns()
	s.sem = make(chan struct{}, cfg.Limits.MaxConns)
	s.sniffUDP = config.Bool(cfg.Sniff.Enabled, true)
	s.sniffPorts = make(map[uint16]bool)
	for _, p := range cfg.Sniff.Ports {
		s.sniffPorts[p] = true
	}

	k := cfg.Control
	s.ctl = control.New(control.Params{
		CapacityMbps: k.CapacityMbps,
		RTTEnterMs:   k.RTTEnterMs, RTTExitMs: k.RTTExitMs,
		LossEnter: k.LossEnter, LossExit: k.LossExit,
		UtilEnter: k.UtilEnter, UtilExit: k.UtilExit,
		TripAfter: k.TripAfter.D(), RaiseStep: k.RaiseStep, RaiseCooldown: k.RaiseCooldown.D(),
		ClearAfter: k.ClearAfter.D(), LowerStep: k.LowerStep, LowerCooldown: k.LowerCooldown.D(),
		FlapWindow: k.FlapWindow.D(), BackoffInitial: k.BackoffInitial.D(),
		BackoffMax: k.BackoffMax.D(), BackoffReset: k.BackoffReset.D(),
		CeilingTTL: k.CeilingTTL.D(), CeilingMargin: k.CeilingMargin,
		ConnLimit: cfg.Connections.Limit, ConnEnter: cfg.Connections.Enter,
		ConnExit: cfg.Connections.Exit, ConnShedAll: cfg.Connections.ShedAll,
	})

	var targets []monitor.Target
	for _, t := range cfg.Probe.Targets {
		ap, err := netip.ParseAddrPort(t)
		if err == nil {
			targets = append(targets, monitor.Target{IP: ap.Addr().Unmap(), Port: ap.Port()})
			// 探测目标同时用来定期核对出口的去向。
			s.sentinels = append(s.sentinels, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
			continue
		}
		host, portStr, _ := net.SplitHostPort(t)
		port, perr := net.LookupPort("tcp", portStr)
		if perr != nil {
			return nil, fmt.Errorf("probe.targets 里的 %q 端口无效", t)
		}
		targets = append(targets, monitor.Target{Host: host, Port: uint16(port)})
	}
	p := cfg.Probe
	s.prober = monitor.NewProber(s.resi.ProbeTCP, targets, monitor.Options{
		Timeout: p.Timeout.D(), Window: p.Window, Smooth: p.Smooth, DownAfter: p.DownAfter,
		BaselineMs: p.BaselineMs, BaselineWindow: p.BaselineWindow.D(),
	})
	// 流量取约 6 秒半衰期的平滑值：既能跟上变化，又不被单次突发带偏。
	s.resiMeter = monitor.NewRateMeter(4 * time.Second)
	s.dcMeter = monitor.NewRateMeter(4 * time.Second)
	return s, nil
}

// SetClassifier 原子地替换分类器（启动时和重新加载规则时调用）。
func (s *Server) SetClassifier(cf *rules.Classifier) {
	cc := make([]classCounters, len(cf.Classes()))
	s.perClass.Store(&cc)
	s.cls.Store(cf)
}

// Pressure 返回数据面当前使用的压力值。
func (s *Server) Pressure() float64 { return math.Float64frombits(s.pressure.Load()) }

func (s *Server) setPressure(p float64) { s.pressure.Store(math.Float64bits(p)) }

// Run 启动监听和控制循环，直到 ctx 结束。
func (s *Server) Run(ctx context.Context) error {
	lc := net.ListenConfig{KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: 60 * time.Second, Interval: 15 * time.Second, Count: 4,
	}}
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return fmt.Errorf("监听 %s 失败：%w", s.cfg.Listen, err)
	}
	s.log.Info("listening", "addr", ln.Addr().String(), "dry_run", s.cfg.DryRun)
	if host, _, _ := net.SplitHostPort(s.cfg.Listen); s.cfg.Username == "" {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			s.log.Warn("SOCKS5 入口没有监听在回环地址，也没有设置用户名密码，任何能连到该端口的人都可以使用", "listen", s.cfg.Listen)
		}
	}

	s.loadState()
	s.checkRoutes(time.Now())
	go s.controlLoop(ctx)
	go s.janitor(ctx)
	go s.watchRoutes(ctx)
	go s.pollPeers(ctx)
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.saveState()
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			// 例如文件描述符耗尽：稍等再试，不要空转。
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff < time.Second {
				backoff *= 2
			}
			s.log.Error("accept failed", "err", err, "retry_in", backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		select {
		case s.sem <- struct{}{}:
		default:
			s.overLimit.Add(1)
			c.Close()
			continue
		}
		s.accepted.Add(1)
		go func() {
			defer func() { <-s.sem }()
			s.handleConn(ctx, c.(*net.TCPConn))
		}()
	}
}

func (s *Server) handleConn(ctx context.Context, c *net.TCPConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(s.cfg.Limits.HandshakeTimeout.D()))
	req, err := socks5.Handshake(c, s.cfg.Username, s.cfg.Password)
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	switch req.Cmd {
	case socks5.CmdConnect:
		s.handleConnect(ctx, c, req.Dest)
	case socks5.CmdUDPAssociate:
		if !config.Bool(s.cfg.UDP.Enabled, true) {
			socks5.WriteReply(c, socks5.RepCmdNotSupported, netip.AddrPort{})
			return
		}
		s.handleAssociate(ctx, c)
	default:
		socks5.WriteReply(c, socks5.RepCmdNotSupported, netip.AddrPort{})
	}
}

// route 给出一条新连接应走的出口。
//
//	ok=false 表示拒绝；shed=true 表示这是一条弹性流量，因为当前压力被卸载到了备线。
//
// udp 表示这是一条 UDP 流。连接数上限默认只数 TCP 连接，这时 UDP 流不占名额，也就不因为
// 连接数而改道；配置了 count_udp 才和 TCP 一样处理。
func (s *Server) route(cl *rules.Class, bucket float64, udp bool) (ex *exit.Exit, onResi, shed, ok bool, why routeWhy) {
	limited := !udp || s.conn.countUDP
	switch cl.Policy {
	case rules.Reject:
		return nil, false, false, false, whyNormal
	case rules.Datacenter:
		return s.dc, false, false, true, whyNormal
	case rules.Pinned:
		if (s.down.Load() || s.routeBad[0].Load()) && s.cfg.PinnedWhenDown == "fallback" && !s.cfg.DryRun {
			return s.dc, false, false, true, whyNormal
		}
		// 连接数顶到上限：只有明确标了 overflow 的固定类才让出主线。
		if th := s.connThreshold(cl); limited && th > 0 && s.connOver(th) {
			return s.dc, false, false, true, whyConnOverflow
		}
		return s.resi, true, false, true, whyNormal
	default: // Elastic
		if bucket < cl.Fraction(s.Pressure()) {
			// 按压力值该走主线，但连接数已经到了 shed_all：不等控制循环把压力值调上去。
			if th := s.connThreshold(cl); limited && th > 0 && s.connOver(th) {
				return s.dc, false, true, true, whyConnShed
			}
			return s.resi, true, false, true, whyNormal
		}
		return s.dc, false, true, true, whyNormal
	}
}

func (s *Server) count(cl *rules.Class, onResi, shed bool) {
	cc := *s.perClass.Load()
	if cl.Index >= len(cc) {
		return
	}
	if onResi {
		cc[cl.Index].Resi.Add(1)
	} else {
		cc[cl.Index].DC.Add(1)
		if shed {
			cc[cl.Index].Shed.Add(1)
		}
	}
}

// 嗅探首包用的缓冲池。ClientHello 带后量子密钥交换时约 1.7 KB，8 KB 足够。
var peekPool = sync.Pool{New: func() any { b := make([]byte, 8192); return &b }}

// peek 在限定时间内读取客户端首包并尝试取出域名。返回已读到的数据，必须原样转发给上游。
func (s *Server) peek(c *net.TCPConn, buf []byte) (n int, domain string) {
	c.SetReadDeadline(time.Now().Add(s.cfg.Sniff.Timeout.D()))
	defer c.SetReadDeadline(time.Time{})
	for n < len(buf) {
		m, err := c.Read(buf[n:])
		n += m
		if m > 0 {
			host, st := sniff.Sniff(buf[:n])
			if st == sniff.Found {
				return n, host
			}
			if st == sniff.No {
				return n, ""
			}
		}
		if err != nil {
			break
		}
	}
	return n, ""
}

func (s *Server) handleConnect(ctx context.Context, c *net.TCPConn, dest socks5.Dest) {
	cf := s.cls.Load()
	domain := rules.NormalizeDomain(dest.Host)
	if dest.Host == "" && !s.resi.Allowed(dest.IP) {
		// 本机和内网地址：在回复成功之前就拒绝。域名目标要等解析后由出口检查。
		s.forbidden.Add(1)
		socks5.WriteReply(c, socks5.RepNotAllowed, netip.AddrPort{})
		return
	}

	var early []byte
	releaseEarly := func() {}
	defer func() { releaseEarly() }()
	needSniff := domain == "" && config.Bool(s.cfg.Sniff.Enabled, true) && s.sniffPorts[dest.Port]
	if needSniff {
		// 要拿到客户端首包才能判断域名，所以必须先回复成功。
		if socks5.WriteReply(c, socks5.RepSuccess, netip.AddrPort{}) != nil {
			return
		}
		bp := peekPool.Get().(*[]byte)
		releaseEarly = func() { peekPool.Put(bp); releaseEarly = func() {} }
		n, host := s.peek(c, *bp)
		early = (*bp)[:n]
		if host != "" {
			domain = host
			s.sniffHit.Add(1)
		} else {
			s.sniffMiss.Add(1)
		}
	}

	cl, site := cf.LookupTarget(rules.Target{Domain: domain, IP: dest.IP, Port: dest.Port, Net: rules.TCP})
	bucket := rules.Bucket(site)
	ex, onResi, shed, ok, why := s.route(cl, bucket, false)
	if !ok {
		s.rejected.Add(1)
		if !needSniff {
			socks5.WriteReply(c, socks5.RepNotAllowed, netip.AddrPort{})
		}
		return
	}
	// 走主线的连接从拨号开始就占着一个名额，直到它登记进流表（之后由流表计数）。
	reserved := false
	release := func() {
		if reserved {
			reserved = false
			s.releaseResi()
		}
	}
	defer release()
	if onResi {
		if reserved = s.reserveResi(cl); !reserved {
			// 几条连接同时到达，最后一个名额刚被别人占掉。
			ex, onResi = s.dc, false
			if cl.Policy == rules.Elastic {
				shed, why = true, whyConnShed
			} else {
				why = whyConnOverflow
			}
		}
	}
	s.noteConn(why)
	if !needSniff {
		// 先回复再拨号：客户端可以立刻发出首包，省掉一个往返的等待。
		if socks5.WriteReply(c, socks5.RepSuccess, netip.AddrPort{}) != nil {
			return
		}
	}

	up, err := ex.DialTCP(ctx, dest.Host, dest.IP, dest.Port)
	if errors.Is(err, exit.ErrForbidden) {
		s.forbidden.Add(1)
		return
	}
	if err != nil && onResi && cl.Policy == rules.Elastic && ctx.Err() == nil {
		// 弹性流量在主线拨号失败时改走备线，固定类不做这个回退。
		s.fallbacks.Add(1)
		release()
		ex, onResi, shed = s.dc, false, true
		up, err = ex.DialTCP(ctx, dest.Host, dest.IP, dest.Port)
	}
	if err != nil {
		s.dialErrors.Add(1)
		s.log.Debug("dial failed", "dest", dest.String(), "exit", ex.Name, "err", err)
		return
	}
	defer up.Close()
	s.count(cl, onResi, shed)

	f := &flow.Flow{Class: cl, Bucket: bucket, Site: site, Dest: dest.String(), OnResi: onResi}
	if domain != "" && dest.Host == "" {
		f.Dest = domain + " (" + dest.String() + ")"
	}
	var once sync.Once
	f.Kill = func() {
		once.Do(func() {
			up.SetLinger(0) // 立刻 RST，让远端马上停止发送，尽快腾出主线带宽
			up.Close()
			c.Close()
		})
	}
	s.reg.Add(f)
	defer s.reg.Remove(f)
	release() // 流表已经把它算进去了

	if len(early) > 0 {
		if _, err := up.Write(early); err != nil {
			return
		}
		f.Up.Add(int64(len(early)))
		ex.BytesUp.Add(int64(len(early)))
	}
	releaseEarly() // 首包已转发，缓冲区不必占用到连接结束
	s.relay(c, up, f, ex)
}
