package control

import (
	"testing"
	"time"
)

func testParams() Params {
	return Params{
		RTTEnterMs: 60, RTTExitMs: 25,
		LossEnter: 0.08, LossExit: 0.03,
		UtilEnter: 0.85, UtilExit: 0.65,
		TripAfter: 6 * time.Second, RaiseStep: 0.2, RaiseCooldown: 10 * time.Second,
		ClearAfter: 60 * time.Second, LowerStep: 0.1, LowerCooldown: 30 * time.Second,
		FlapWindow: 3 * time.Minute, BackoffInitial: 2 * time.Minute,
		BackoffMax: 30 * time.Minute, BackoffReset: 30 * time.Minute,
		CeilingTTL: 10 * time.Minute, CeilingMargin: 0.9,
	}
}

// plant 是一条被模拟的主线链路：固定类需求、弹性类需求和容量都可以随时间变化。
// 弹性流量按压力值线性卸载（相当于所有弹性流量属于同一类、卸载区间 [0,1]）。
type plant struct {
	capacity float64
	pinned   float64
	elastic  float64
}

func (pl plant) offered(p float64) float64 { return pl.pinned + pl.elastic*(1-p) }

// signals 给出压力值为 p 时控制器会看到的信号。
func (pl plant) signals(p float64) (infl, resi float64) {
	load := pl.offered(p)
	resi = load
	if resi > pl.capacity {
		resi = pl.capacity
	}
	switch {
	case load > pl.capacity:
		infl = 200 // 队列堆积
	case load > 0.9*pl.capacity:
		infl = 40 // 接近满载，落在滞回区间
	default:
		infl = 5
	}
	return
}

type sim struct {
	c      *Controller
	now    time.Time
	raises int
	lowers int
	flaps  int
	trace  []float64
}

func newSim(p Params) *sim {
	return &sim{c: New(p), now: time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)}
}

// run 以 2 秒为步长模拟 d 时长。withReturn 决定是否向控制器提供回流量估计。
func (s *sim) run(pl *plant, d time.Duration, withReturn bool) {
	for end := s.now.Add(d); s.now.Before(end); s.now = s.now.Add(2 * time.Second) {
		infl, resi := pl.signals(s.c.Pressure())
		in := Input{Now: s.now, Valid: true, RTTInflMs: infl, Util: -1, ResiMbps: resi}
		if withReturn {
			cur := s.c.Pressure()
			in.ReturnMbps = func(to float64) float64 { return pl.elastic * (cur - to) }
		}
		dec := s.c.Step(in)
		if dec.Raised {
			s.raises++
		}
		if dec.Lowered {
			s.lowers++
		}
		if dec.Flap {
			s.flaps++
		}
		s.trace = append(s.trace, dec.Pressure)
	}
}

func TestOnsetShedsUntilItFits(t *testing.T) {
	s := newSim(testParams())
	pl := &plant{capacity: 50, pinned: 20, elastic: 100}
	s.run(pl, 4*time.Second, true)
	if s.c.Pressure() != 0 {
		t.Fatalf("拥塞持续不到 trip_after 就动作了：%.2f", s.c.Pressure())
	}
	s.run(pl, 60*time.Second, true)
	p := s.c.Pressure()
	if pl.offered(p) > pl.capacity+1e-9 {
		t.Fatalf("一分钟后仍然过载：压力 %.2f，负载 %.1f > 容量 %.1f", p, pl.offered(p), pl.capacity)
	}
	if p >= 1 {
		t.Fatalf("卸载过头：压力到了 %.2f，而 0.7 就已经装得下", p)
	}
}

func TestHeadroomGatePreventsPrematureReturn(t *testing.T) {
	s := newSim(testParams())
	pl := &plant{capacity: 50, pinned: 20, elastic: 100}
	s.run(pl, 9*time.Minute, true)
	if s.flaps != 0 {
		t.Fatalf("有回流量估计时不应出现回切后立刻拥塞，却发生了 %d 次", s.flaps)
	}
	if pl.offered(s.c.Pressure()) > pl.capacity {
		t.Fatalf("稳定后仍过载：压力 %.2f", s.c.Pressure())
	}
}

func TestRecoversWhenDemandDrops(t *testing.T) {
	s := newSim(testParams())
	pl := &plant{capacity: 50, pinned: 20, elastic: 100}
	s.run(pl, 2*time.Minute, true)
	if s.c.Pressure() < 0.7 {
		t.Fatalf("前置条件不满足：压力 %.2f", s.c.Pressure())
	}
	pl.elastic = 10 // 高峰结束
	start := s.now
	s.run(pl, 12*time.Minute, true)
	if s.c.Pressure() != 0 {
		t.Fatalf("需求下降 12 分钟后压力仍为 %.2f", s.c.Pressure())
	}
	// 回切应该是一步一步的，而不是一次归零。
	if s.lowers < 5 {
		t.Fatalf("回切只用了 %d 步，期望逐步回落", s.lowers)
	}
	_ = start
}

// 没有回流量估计、容量上限也已过期时，控制器只能靠试探。
// 这种最坏情况下，指数退避必须把来回切换的次数压住。
func TestBackoffBoundsFlapping(t *testing.T) {
	p := testParams()
	p.CeilingTTL = time.Second // 让学到的上限立刻失效，逼出最坏情况
	s := newSim(p)
	// 容量 45：压力 0.8 时负载 40，畅通；0.7 时负载 50，直接过载，中间没有滞回区间可停。
	pl := &plant{capacity: 45, pinned: 20, elastic: 100}
	s.run(pl, 3*time.Hour, false)
	// 退避序列 2、4、8、16、30、30…分钟，3 小时内试探次数应当是个位数。
	if s.flaps > 9 {
		t.Fatalf("3 小时内来回切换了 %d 次，退避没有起作用", s.flaps)
	}
	if s.flaps < 2 {
		t.Fatalf("3 小时内只试探了 %d 次，控制器可能卡死不再尝试回切", s.flaps)
	}
	// 大部分时间应停在装得下的水位上。
	over := 0
	for _, pr := range s.trace {
		if pl.offered(pr) > pl.capacity+1e-9 {
			over++
		}
	}
	if frac := float64(over) / float64(len(s.trace)); frac > 0.03 {
		t.Fatalf("有 %.1f%% 的时间处于过载，期望不超过 3%%", frac*100)
	}
	// 试探失败后应回到安全水位 0.8，而不是一路冲到 1。
	for i, pr := range s.trace {
		if i > 60 && pr > 0.8+1e-9 {
			t.Fatalf("第 %d 步压力为 %.2f，试探失败后不应超过安全水位 0.8", i, pr)
		}
	}
	t.Logf("3 小时内试探 %d 次，过载时间占比 %.2f%%", s.flaps, 100*float64(over)/float64(len(s.trace)))
}

func TestHysteresisBandHolds(t *testing.T) {
	s := newSim(testParams())
	// 延迟高出 40ms：介于退出阈值 25 和进入阈值 60 之间，不应有任何动作。
	s.c.SetPressure(0.5)
	for i := 0; i < 600; i++ {
		d := s.c.Step(Input{Now: s.now, Valid: true, RTTInflMs: 40, Util: -1, ResiMbps: 30})
		if d.Raised || d.Lowered || d.Verdict != Hold {
			t.Fatalf("滞回区间内发生了动作：%+v", d)
		}
		s.now = s.now.Add(2 * time.Second)
	}
}

func TestShortSpikeIgnored(t *testing.T) {
	s := newSim(testParams())
	step := func(infl float64) Decision {
		d := s.c.Step(Input{Now: s.now, Valid: true, RTTInflMs: infl, Util: -1})
		s.now = s.now.Add(2 * time.Second)
		return d
	}
	for i := 0; i < 50; i++ {
		// 拥塞两轮（4 秒）后恢复一轮，反复出现：始终达不到连续 6 秒。
		step(300)
		step(300)
		if d := step(5); d.Raised || s.c.Pressure() != 0 {
			t.Fatalf("短暂抖动触发了上调：%+v", d)
		}
	}
}

func TestLossAndUtilTriggers(t *testing.T) {
	p := testParams()
	p.CapacityMbps = 100
	for name, in := range map[string]Input{
		"loss": {Valid: true, Loss: 0.10, Util: 0.2},
		"util": {Valid: true, Util: 0.90, ResiMbps: 90},
	} {
		s := newSim(p)
		var last Decision
		for i := 0; i < 5; i++ {
			in.Now = s.now
			last = s.c.Step(in)
			s.now = s.now.Add(2 * time.Second)
		}
		if s.c.Pressure() == 0 || last.Cause != name {
			t.Errorf("%s 信号没有触发上调：压力 %.2f，原因 %q", name, s.c.Pressure(), last.Cause)
		}
	}
	// 没有配置容量时，占用率信号不参与判断。
	p.CapacityMbps = 0
	s := newSim(p)
	for i := 0; i < 10; i++ {
		s.c.Step(Input{Now: s.now, Valid: true, Util: 5})
		s.now = s.now.Add(2 * time.Second)
	}
	if s.c.Pressure() != 0 {
		t.Error("未配置容量时不应按占用率上调")
	}
}

func TestSevereRaisesFaster(t *testing.T) {
	mild, severe := newSim(testParams()), newSim(testParams())
	for i := 0; i < 4; i++ {
		mild.c.Step(Input{Now: mild.now, Valid: true, RTTInflMs: 70, Util: -1})
		severe.c.Step(Input{Now: severe.now, Valid: true, RTTInflMs: 400, Util: -1})
		mild.now, severe.now = mild.now.Add(2*time.Second), severe.now.Add(2*time.Second)
	}
	if mild.c.Pressure() != 0.2 || severe.c.Pressure() != 0.4 {
		t.Fatalf("轻度拥塞应上调 0.2、严重拥塞应上调 0.4，实际 %.2f / %.2f", mild.c.Pressure(), severe.c.Pressure())
	}
}

func TestDownAndRecovery(t *testing.T) {
	s := newSim(testParams())
	d := s.c.Step(Input{Now: s.now, Valid: true, Down: true})
	if !d.Raised || d.Pressure != 1 || d.Verdict != Down {
		t.Fatalf("链路断开应立即把压力升到 1：%+v", d)
	}
	// 恢复后逐步回落到 0
	for i := 0; i < 400 && s.c.Pressure() > 0; i++ {
		s.now = s.now.Add(2 * time.Second)
		s.c.Step(Input{Now: s.now, Valid: true, RTTInflMs: 3, Util: -1})
	}
	if s.c.Pressure() != 0 {
		t.Fatalf("链路恢复后压力没有回到 0：%.2f", s.c.Pressure())
	}
}

func TestInvalidInputFreezes(t *testing.T) {
	s := newSim(testParams())
	s.c.SetPressure(0.6)
	for i := 0; i < 100; i++ {
		d := s.c.Step(Input{Now: s.now, Valid: false, RTTInflMs: 999, Loss: 1})
		if d.Pressure != 0.6 || d.Verdict != Unknown {
			t.Fatalf("样本不足时不应调整：%+v", d)
		}
		s.now = s.now.Add(2 * time.Second)
	}
}

// 固定类流量自己就把主线占满时，压力到 1 就停住，不会越界或反复横跳。
func TestPinnedAloneSaturates(t *testing.T) {
	s := newSim(testParams())
	pl := &plant{capacity: 30, pinned: 40, elastic: 50}
	s.run(pl, 10*time.Minute, true)
	if s.c.Pressure() != 1 {
		t.Fatalf("压力应停在 1，实际 %.2f", s.c.Pressure())
	}
	if s.lowers != 0 {
		t.Fatalf("持续拥塞期间不应回切，却回切了 %d 次", s.lowers)
	}
}

// 回切后又拥塞，只有第一次上调算“回切失败”（撤销那一步）。
// 如果撤销之后仍然拥塞，比如主线带宽恰好在这时大幅缩水，后面的上调必须恢复正常步长，
// 不能每次只挪一小步，也不能把退避时间一路翻倍。
func TestOnlyFirstRaiseAfterLoweringIsFlap(t *testing.T) {
	s := newSim(testParams())
	step := func(infl float64, until func(Decision) bool) Decision {
		for i := 0; i < 600; i++ {
			d := s.c.Step(Input{Now: s.now, Valid: true, RTTInflMs: infl, Util: -1})
			s.now = s.now.Add(2 * time.Second)
			if until(d) {
				return d
			}
		}
		t.Fatalf("等待的事件没有发生，压力 %.2f", s.c.Pressure())
		return Decision{}
	}
	step(70, func(d Decision) bool { return d.Pressure >= 0.4-1e-9 })
	d := step(5, func(d Decision) bool { return d.Lowered })
	if !near(d.Pressure, 0.3) {
		t.Fatalf("前置条件：应回切到 0.3，实际 %.2f", d.Pressure)
	}
	d = step(400, func(d Decision) bool { return d.Raised })
	if !d.Flap || !near(d.Pressure, 0.4) {
		t.Fatalf("回切后第一次上调应撤销回切并回到 0.4：%+v", d)
	}
	d = step(400, func(d Decision) bool { return d.Raised })
	if d.Flap || !near(d.Pressure, 0.8) {
		t.Fatalf("之后的上调应按严重拥塞的正常步长到 0.8，且不再算回切失败：%+v", d)
	}
}

func near(a, b float64) bool { return a-b < 1e-9 && b-a < 1e-9 }
