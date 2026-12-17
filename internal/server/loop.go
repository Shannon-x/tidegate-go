package server

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"time"

	"tidegate/internal/config"
	"tidegate/internal/control"
	"tidegate/internal/flow"
	"tidegate/internal/monitor"
	"tidegate/internal/rules"
)

// Event 是一次值得记录的控制动作，保留最近若干条供状态页查看。
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // raise / lower / down / up / evict / override / route-bad / route-ok / conn-level
	From   float64   `json:"from"`
	To     float64   `json:"to"`
	Cause  string    `json:"cause,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

const maxEvents = 200

// ClassStatus 是某一类流量的当前状态。
type ClassStatus struct {
	Name   string `json:"name"`
	Policy string `json:"policy"`
	Rules  int    `json:"rules"`
	// 以下三项只对弹性类有意义：优先级（越大越重要）、卸载区间、是否驱逐已有连接。
	Priority     int         `json:"priority,omitempty"`
	Shed         *[2]float64 `json:"shed,omitempty"`
	Evict        *bool       `json:"evict,omitempty"`
	ResiFraction float64     `json:"resi_fraction"`
	ResiFlows    int         `json:"resi_flows"`
	DCFlows      int         `json:"dc_flows"`
	ResiMbps     float64     `json:"resi_mbps"`
	DCMbps       float64     `json:"dc_mbps"`
	ConnsResi    int64       `json:"conns_resi_total"`
	ConnsDC      int64       `json:"conns_dc_total"`
	ConnsShed    int64       `json:"conns_shed_total"`
}

// Status 是状态页返回的完整快照。
type Status struct {
	Time   time.Time `json:"time"`
	DryRun bool      `json:"dry_run"`
	// Pressure 是数据面实际生效的压力值；ControllerPressure 是控制器算出的值。
	// 观察模式或人工干预时两者不同。
	Pressure           float64       `json:"pressure"`
	ControllerPressure float64       `json:"controller_pressure"`
	Verdict            string        `json:"verdict"`
	Cause              string        `json:"cause,omitempty"`
	Blocked            string        `json:"blocked,omitempty"`
	Override           *float64      `json:"override,omitempty"`
	OverrideUntil      *time.Time    `json:"override_until,omitempty"`
	Probe              monitor.Stats `json:"probe"`
	ResiMbps           float64       `json:"resi_mbps"`
	DCMbps             float64       `json:"dc_mbps"`
	Util               float64       `json:"util"`
	CapacityMbps       float64       `json:"capacity_mbps"`
	ActiveFlows        int64         `json:"active_flows"`
	Controller         control.State `json:"controller"`
	Classes            []ClassStatus `json:"classes"`
	Routes             []RouteStatus `json:"routes"`
	Conns              ConnStatus    `json:"conns"`
	Counters           Counters      `json:"counters"`
}

type Counters struct {
	Accepted   int64 `json:"accepted"`
	OverLimit  int64 `json:"over_limit"`
	Rejected   int64 `json:"rejected"`
	Forbidden  int64 `json:"forbidden"`
	SniffHit   int64 `json:"sniff_hit"`
	SniffMiss  int64 `json:"sniff_miss"`
	DialErrors int64 `json:"dial_errors"`
	Fallbacks  int64 `json:"fallbacks"`
	Evicted    int64 `json:"evicted"`
	QUICDrops  int64 `json:"quic_drops"`
	// RouteRefused 是因为路由核对没通过而没有发起的连接数；UDPReroutes 是备线上的 UDP 流
	// 因为出现了该走主线的新会话而改到主线的次数。
	RouteRefused int64 `json:"route_refused"`
	UDPReroutes  int64 `json:"udp_reroutes"`
	// ConnShed 是因为连接数到了 shed_all 而改走备线的弹性连接数；ConnOverflow 是因为
	// 连接数到了 overflow 而改走备线的固定类连接数。
	ConnShed     int64 `json:"conn_shed"`
	ConnOverflow int64 `json:"conn_overflow"`
}

func (s *Server) addEvent(e Event) {
	s.mu.Lock()
	s.events = append(s.events, e)
	if len(s.events) > maxEvents {
		s.events = s.events[len(s.events)-maxEvents:]
	}
	s.mu.Unlock()
}

// Snapshot 返回最近一次控制循环生成的状态。其中的计数器、活跃连接数和出口的去向核对结果
// 取当前值：路由出问题时，不用等到下一轮控制循环就能在状态页上看到。
func (s *Server) Snapshot() Status {
	s.mu.Lock()
	st := s.status
	st.Routes = s.routes
	s.mu.Unlock()
	st.ActiveFlows = s.reg.Count()
	st.Counters = s.counters()
	st.Conns = s.connStatus()
	return st
}

func (s *Server) counters() Counters {
	return Counters{
		Accepted: s.accepted.Load(), OverLimit: s.overLimit.Load(), Rejected: s.rejected.Load(), Forbidden: s.forbidden.Load(),
		SniffHit: s.sniffHit.Load(), SniffMiss: s.sniffMiss.Load(),
		DialErrors: s.dialErrors.Load(), Fallbacks: s.fallbacks.Load(),
		Evicted: s.evicted.Load(), QUICDrops: s.quicDrops.Load(),
		RouteRefused: s.resi.RouteRefused.Load() + s.dc.RouteRefused.Load(),
		UDPReroutes:  s.reroutes.Load(),
		ConnShed:     s.conn.shed.Load(),
		ConnOverflow: s.conn.overflowed.Load(),
	}
}

// Events 返回最近的控制事件（时间正序）。
func (s *Server) Events() []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Event(nil), s.events...)
}

// TopFlows 返回当前速率最高的 n 条流。
func (s *Server) TopFlows(n int) []flow.Snapshot {
	return s.reg.Top(n, s.resi.Name, s.dc.Name, time.Now())
}

// SetOverride 人工设定压力值，ttl 到期后自动恢复由控制器决定。p 为负数表示取消。
func (s *Server) SetOverride(p float64, ttl time.Duration) {
	s.mu.Lock()
	if p < 0 {
		s.override = nil
	} else {
		s.override = &override{pressure: math.Min(1, p), until: time.Now().Add(ttl)}
	}
	s.mu.Unlock()
	s.addEvent(Event{Time: time.Now(), Kind: "override", To: p, Detail: ttl.String()})
	s.log.Warn("manual override", "pressure", p, "ttl", ttl.String())
}

func (s *Server) controlLoop(ctx context.Context) {
	interval := s.cfg.Probe.Interval.D()
	t := time.NewTicker(interval)
	defer t.Stop()
	lastSave := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.tick(ctx, now)
			if now.Sub(lastSave) >= time.Minute {
				s.saveState()
				lastSave = now
			}
		}
	}
}

func (s *Server) tick(ctx context.Context, now time.Time) {
	cfg := s.cfg
	s.prober.Round(ctx, now)
	ps := s.prober.Stats()

	// 主线流量优先取网卡计数器（包含全部经隧道的流量），取不到时用自身转发的字节数。
	var resiTotal uint64
	if rx, tx, ok := s.resi.IfaceBytes(); ok {
		resiTotal = rx + tx
	} else {
		resiTotal = uint64(s.resi.BytesUp.Load() + s.resi.BytesDown.Load())
	}
	resiMbps := s.resiMeter.Update(now, resiTotal)
	dcMbps := s.dcMeter.Update(now, uint64(s.dc.BytesUp.Load()+s.dc.BytesDown.Load()))

	cf := s.cls.Load()
	classes := cf.Classes()
	cstats := s.reg.Sample(now, len(classes))

	util := -1.0
	if cfg.Control.CapacityMbps > 0 {
		util = resiMbps / cfg.Control.CapacityMbps
	}
	conns := s.totalConns()
	s.noteConnLevel(now, conns)
	d := s.ctl.Step(control.Input{
		Now: now, Valid: ps.Valid, Down: ps.Down,
		RTTInflMs: ps.InflMs, Loss: ps.Loss, Util: util, ResiMbps: resiMbps,
		ReturnMbps:  func(to float64) float64 { return float64(s.reg.ReturnBps(to)) / 1e6 },
		Conns:       int(conns),
		ReturnConns: func(to float64) int { return s.reg.ReturnConns(to, s.conn.countUDP) },
	})

	wasDown := s.down.Swap(d.Verdict == control.Down)
	if isDown := d.Verdict == control.Down; isDown != wasDown {
		kind := "up"
		if isDown {
			kind = "down"
		}
		s.addEvent(Event{Time: now, Kind: kind, From: d.Prev, To: d.Pressure})
		s.log.Warn("residential link state changed", "state", kind, "loss", ps.Loss)
	}

	// 实际生效的压力值：人工干预优先；观察模式下数据面始终按 0 处理。
	effective := d.Pressure
	s.mu.Lock()
	ov := s.override
	if ov != nil && now.After(ov.until) {
		s.override, ov = nil, nil
	}
	s.mu.Unlock()
	if ov != nil {
		effective = ov.pressure
	}
	if cfg.DryRun {
		effective = 0
	}
	prevEffective := s.Pressure()
	s.setPressure(effective)

	if d.Raised || d.Lowered {
		kind := "lower"
		if d.Raised {
			kind = "raise"
		}
		detail := ""
		if d.Flap {
			detail = "flap"
		}
		s.addEvent(Event{Time: now, Kind: kind, From: d.Prev, To: d.Pressure, Cause: d.Cause, Detail: detail})
		s.log.Info("pressure "+kind,
			"from", round2(d.Prev), "to", round2(d.Pressure), "cause", d.Cause, "flap", d.Flap,
			"rtt_ms", round1(ps.RTTMs), "baseline_ms", round1(ps.BaselineMs), "infl_ms", round1(ps.InflMs),
			"loss", round2(ps.Loss), "resi_mbps", round1(resiMbps), "dc_mbps", round1(dcMbps),
			"conns", conns, "dry_run", cfg.DryRun)
	}

	// 驱逐：压力刚上调，或者拥塞仍在持续时，把按当前压力值不该留在主线的大流量连接迁走。
	// 只因为连接数多而上调时不驱逐：那时带宽没有用满，断开几条大流量连接腾不出多少名额，
	// 连接数上限只决定新连接的去向。
	if config.Bool(cfg.Evict.Enabled, true) && effective > 0 && d.Cause != "conns" &&
		(effective > prevEffective || d.Verdict == control.Congested || d.Verdict == control.Down) {
		n, bps := s.reg.Evict(effective, int64(cfg.Evict.MinRateMbps*1e6), cfg.Evict.MinAge.D(), cfg.Evict.MaxPerStep, now)
		if n > 0 {
			s.evicted.Add(int64(n))
			s.addEvent(Event{Time: now, Kind: "evict", From: effective, To: effective,
				Detail: itoa(n) + " flows, " + ftoa(float64(bps)/1e6) + " Mbps"})
			s.log.Info("evicted flows from residential exit", "flows", n, "mbps", round1(float64(bps)/1e6), "pressure", round2(effective))
		}
	}

	st := Status{
		Time: now, DryRun: cfg.DryRun,
		Pressure: effective, ControllerPressure: d.Pressure,
		Verdict: d.Verdict.String(), Cause: d.Cause, Blocked: d.Blocked,
		Probe: ps, ResiMbps: resiMbps, DCMbps: dcMbps, Util: util,
		CapacityMbps: cfg.Control.CapacityMbps,
		ActiveFlows:  s.reg.Count(), Controller: s.ctl.State(),
		Counters: s.counters(),
	}
	if ov != nil {
		st.Override, st.OverrideUntil = &ov.pressure, &ov.until
	}
	cc := *s.perClass.Load()
	for i, cl := range classes {
		cs := ClassStatus{
			Name: cl.Name, Policy: cl.Policy.String(), Rules: cl.RuleCount(),
			ResiFraction: cl.Fraction(effective),
			ResiFlows:    cstats[i].ResiFlows, DCFlows: cstats[i].DCFlows,
			ResiMbps: float64(cstats[i].ResiBps) / 1e6, DCMbps: float64(cstats[i].DCBps) / 1e6,
		}
		if cl.Policy == rules.Elastic {
			evict := !cl.NoEvict
			cs.Priority, cs.Shed, cs.Evict = cl.Priority, &[2]float64{cl.ShedStart, cl.ShedEnd}, &evict
		}
		if i < len(cc) {
			cs.ConnsResi, cs.ConnsDC, cs.ConnsShed = cc[i].Resi.Load(), cc[i].DC.Load(), cc[i].Shed.Load()
		}
		st.Classes = append(st.Classes, cs)
	}
	s.mu.Lock()
	st.Routes = s.routes
	s.status = st
	s.mu.Unlock()

	s.log.Debug("tick", "verdict", d.Verdict.String(), "pressure", round2(effective),
		"rtt_ms", round1(ps.RTTMs), "infl_ms", round1(ps.InflMs), "loss", round2(ps.Loss),
		"resi_mbps", round1(resiMbps), "dc_mbps", round1(dcMbps), "flows", st.ActiveFlows, "blocked", d.Blocked)
}

func round1(x float64) float64 { return math.Round(x*10) / 10 }
func round2(x float64) float64 { return math.Round(x*100) / 100 }

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func ftoa(x float64) string {
	b, _ := json.Marshal(round1(x))
	return string(b)
}

// 状态文件：保存压力值和延迟基线，重启后不必从头学起。
type savedState struct {
	SavedAt    time.Time `json:"saved_at"`
	Pressure   float64   `json:"pressure"`
	BaselineMs float64   `json:"baseline_ms"`
}

func (s *Server) saveState() {
	path := s.cfg.StateFile
	if path == "" {
		return
	}
	b, _ := json.Marshal(savedState{SavedAt: time.Now(), Pressure: s.ctl.Pressure(), BaselineMs: s.prober.Baseline()})
	tmp := path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		s.log.Warn("save state failed", "err", err)
		return
	}
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		s.log.Warn("save state failed", "err", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		s.log.Warn("save state failed", "err", err)
	}
}

func (s *Server) loadState() {
	path := s.cfg.StateFile
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var st savedState
	if json.Unmarshal(b, &st) != nil {
		return
	}
	age := time.Since(st.SavedAt)
	// 压力值只在短时间内有参考意义；基线可以沿用更久。
	if age < 15*time.Minute {
		s.ctl.SetPressure(st.Pressure)
		if !s.cfg.DryRun {
			s.setPressure(s.ctl.Pressure())
		}
	}
	if age < 24*time.Hour {
		s.prober.SeedBaseline(time.Now(), st.BaselineMs)
	}
	s.log.Info("state restored", "age", age.Round(time.Second).String(), "pressure", s.ctl.Pressure(), "baseline_ms", round1(st.BaselineMs))
}
