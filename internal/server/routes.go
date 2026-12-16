package server

import (
	"context"
	"syscall"
	"time"

	"tidegate/internal/exit"
	"tidegate/internal/flow"
)

// RouteStatus 是一个出口的路由核对状态。
type RouteStatus struct {
	Exit string `json:"exit"`
	// Expect 是配置的 expect_interface；为空表示这个出口没有开启核对。
	Expect string `json:"expect_interface,omitempty"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// watchRoutes 在本机的网卡、地址、路由或策略路由规则有变化时立刻重新核对出口的去向，
// 另外按探测间隔定时核对一遍，订阅不到通知时也不至于一直不知道。
func (s *Server) watchRoutes(ctx context.Context) {
	kick := make(chan struct{}, 1)
	notify := func() {
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	if err := exit.WatchNetwork(ctx, notify); err != nil {
		s.log.Warn("订阅路由变化失败，改为只按探测间隔定时核对", "err", err)
	}
	t := time.NewTicker(s.cfg.Probe.Interval.D())
	defer t.Stop()
	lastLocal := time.Now()
	for {
		changed := false
		select {
		case <-ctx.Done():
			return
		case <-kick:
			changed = true
			// 一次改动通常是一串通知（先删路由再删规则再删网卡）：稍等一下，合并成一次核对。
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			select {
			case <-kick:
			default:
			}
		case <-t.C:
		}
		now := time.Now()
		if changed || now.Sub(lastLocal) >= 30*time.Second {
			exit.RefreshLocal()
			lastLocal = now
		}
		s.checkRoutes(now)
	}
}

// checkRoutes 核对两个出口的去向，状态有变化时记录事件；出口的去向刚变成不对时，
// 断开这个出口上已有的连接，它们后续的包同样会走错。
func (s *Server) checkRoutes(now time.Time) {
	var out []RouteStatus
	for i, ex := range []*exit.Exit{s.resi, s.dc} {
		st := RouteStatus{Exit: ex.Name, Expect: ex.ExpectInterface(), OK: true}
		if st.Expect != "" {
			for _, t := range s.sentinels {
				if t.Addr().Is6() && !ex.SupportsIPv6() {
					continue
				}
				if err := ex.CheckRoute(t.Addr(), syscall.IPPROTO_TCP, t.Port()); err != nil {
					st.OK, st.Detail = false, err.Error()
					break
				}
			}
		}
		was := s.routeBad[i].Swap(!st.OK)
		switch {
		case !st.OK && !was:
			onResi := i == 0
			n := s.reg.KillWhere(func(f *flow.Flow) bool { return f.OnResi == onResi })
			s.addEvent(Event{Time: now, Kind: "route-bad", Cause: ex.Name, Detail: st.Detail})
			s.log.Warn("exit route check failed, refusing connections on this exit", "exit", ex.Name, "err", st.Detail, "flows_closed", n)
		case st.OK && was:
			s.addEvent(Event{Time: now, Kind: "route-ok", Cause: ex.Name})
			s.log.Warn("exit route check passed again", "exit", ex.Name)
		}
		out = append(out, st)
	}
	s.mu.Lock()
	s.routes = out
	s.mu.Unlock()
}
