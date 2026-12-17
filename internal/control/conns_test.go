package control

import (
	"testing"
	"time"
)

func connParams() Params {
	p := testParams()
	p.ConnLimit, p.ConnEnter, p.ConnExit, p.ConnShedAll = 1000, 0.80, 0.65, 0.90
	return p
}

// quiet 是一轮各项信号都正常、只有连接数为 conns 的输入。
func quiet(now time.Time, conns int) Input {
	return Input{Now: now, Valid: true, RTTInflMs: 5, Util: -1, ResiMbps: 30, Conns: conns}
}

func TestConnsIgnoredWithoutLimit(t *testing.T) {
	c := New(testParams())
	now := time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)
	for i := 0; i < 60; i++ {
		d := c.Step(quiet(now.Add(time.Duration(i)*2*time.Second), 5000))
		if d.Verdict != Clear || d.Raised {
			t.Fatalf("没有配置上限时连接数不该有任何影响：%+v", d)
		}
	}
}

func TestConnsRaiseStepwise(t *testing.T) {
	c := New(connParams())
	now := time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)

	d := c.Step(quiet(now, 820))
	if d.Verdict != Congested || d.Cause != "conns" || d.Raised {
		t.Fatalf("到了 enter 应判定为拥塞但先不动作：%+v", d)
	}
	d = c.Step(quiet(now.Add(4*time.Second), 820))
	if d.Raised {
		t.Fatalf("持续不到 trip_after 就上调了：%+v", d)
	}
	d = c.Step(quiet(now.Add(6*time.Second), 820))
	if !d.Raised || !near(d.Pressure, 0.2) || d.Cause != "conns" {
		t.Fatalf("持续到 trip_after 应上调一步：%+v", d)
	}
	d = c.Step(quiet(now.Add(10*time.Second), 820))
	if d.Raised {
		t.Fatalf("冷却期内不该连续上调：%+v", d)
	}
	d = c.Step(quiet(now.Add(16*time.Second), 820))
	if !d.Raised || !near(d.Pressure, 0.4) {
		t.Fatalf("冷却期过后仍然偏高，应再上调一步：%+v", d)
	}
	if got := c.State().CeilingMbps; got != 0 {
		t.Fatalf("只因为连接数多而上调时，不该把当时的流量记成带宽上限：%.1f", got)
	}
}

func TestConnsShedAllJumpsAtOnce(t *testing.T) {
	for _, valid := range []bool{true, false} {
		c := New(connParams())
		now := time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)
		in := quiet(now, 905)
		in.Valid = valid
		d := c.Step(in)
		if !d.Raised || d.Pressure != 1 || d.Cause != "conns" || d.Verdict != Congested {
			t.Fatalf("valid=%v：到了 shed_all 应立刻把压力值升到 1：%+v", valid, d)
		}
		if d.Flap {
			t.Fatalf("valid=%v：之前没有回切过，不该算作回切失败：%+v", valid, d)
		}
	}
}

func TestConnsBelowEnterWithoutProbeSamplesDoesNothing(t *testing.T) {
	c := New(connParams())
	in := quiet(time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC), 700)
	in.Valid = false
	if d := c.Step(in); d.Verdict != Unknown || d.Raised {
		t.Fatalf("探测样本不够、连接数也没到 enter 时不该动作：%+v", d)
	}
}

func TestConnsShedAllOverridesOtherCause(t *testing.T) {
	c := New(connParams())
	in := quiet(time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC), 950)
	in.RTTInflMs = 80
	d := c.Step(in)
	if !d.Raised || d.Pressure != 1 || d.Cause != "conns" {
		t.Fatalf("延迟也高时，连接数到了 shed_all 仍应立刻升到 1：%+v", d)
	}
}

func TestDownTakesPrecedenceOverConns(t *testing.T) {
	c := New(connParams())
	in := quiet(time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC), 950)
	in.Down = true
	if d := c.Step(in); d.Verdict != Down || d.Cause != "down" || d.Pressure != 1 {
		t.Fatalf("线路不通时应按不通处理：%+v", d)
	}
}

func TestConnsHysteresisHolds(t *testing.T) {
	c := New(connParams())
	c.SetPressure(0.4)
	now := time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)
	for i := 0; i < 300; i++ {
		d := c.Step(quiet(now.Add(time.Duration(i)*2*time.Second), 700))
		if d.Verdict != Hold || d.Raised || d.Lowered {
			t.Fatalf("连接数在 exit 和 enter 之间时应保持不动：第 %d 轮 %+v", i, d)
		}
	}
	if !near(c.Pressure(), 0.4) {
		t.Fatalf("压力值变了：%.2f", c.Pressure())
	}
}

func TestConnsLowerNeedsRoom(t *testing.T) {
	c := New(connParams())
	c.SetPressure(1)
	now := time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)
	ret := 200
	step := func(i int) Decision {
		in := quiet(now.Add(time.Duration(i)*2*time.Second), 600)
		in.ReturnConns = func(to float64) int { return ret }
		return c.Step(in)
	}
	var d Decision
	for i := 0; i <= 40; i++ {
		d = step(i)
		if d.Lowered {
			t.Fatalf("回切后连接数会到 800，超过 enter 留的余量，不该回切：第 %d 轮 %+v", i, d)
		}
	}
	if d.Blocked != "conns" {
		t.Fatalf("应注明是连接数余量不足拦下了回切：%+v", d)
	}
	// 预计回来的连接少了，回切后在余量以内。
	ret = 100
	if d = step(41); !d.Lowered || !near(d.Pressure, 0.9) || d.Blocked != "" {
		t.Fatalf("余量够了应回切一步：%+v", d)
	}
}

func TestConnsFlapAfterEarlyReturn(t *testing.T) {
	p := connParams()
	c := New(p)
	c.SetPressure(1)
	now := time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)
	i := 0
	next := func(conns int) Decision {
		d := c.Step(quiet(now.Add(time.Duration(i)*2*time.Second), conns))
		i++
		return d
	}
	var d Decision
	for !d.Lowered {
		if i > 100 {
			t.Fatal("连接数很低却一直没有回切")
		}
		d = next(500)
	}
	if !near(d.Pressure, 0.9) {
		t.Fatalf("回切一步应到 0.9：%+v", d)
	}
	// 刚回切，连接数就顶到了 shed_all。
	d = next(910)
	if !d.Raised || !d.Flap || d.Pressure != 1 {
		t.Fatalf("回切后立刻顶到上限应算回切失败并回到 1：%+v", d)
	}
	st := c.State()
	if !near(st.Floor, 1) || !st.FloorUntil.After(now) || st.BackoffSec != (2*p.BackoffInitial).Seconds() {
		t.Fatalf("应进入退避并把等待时间翻倍：%+v", st)
	}
	// 退避期内连接数再低也不回切。
	for j := 0; j < 50; j++ {
		if d = next(500); d.Lowered {
			t.Fatalf("退避期内不该回切：%+v", d)
		}
	}
	if d.Blocked != "backoff" {
		t.Fatalf("应注明是退避拦下了回切：%+v", d)
	}
}

// connPlant 是一条按连接数设限的主线线路：固定类占 pinned 条，弹性类在压力值为 0 时占
// elastic 条，按压力值线性让位。
type connPlant struct{ pinned, elastic int }

func (pl connPlant) conns(p float64) int { return pl.pinned + int(float64(pl.elastic)*(1-p)+0.5) }

func TestConnsClosedLoopSettlesBelowEnter(t *testing.T) {
	p := connParams()
	for _, pl := range []connPlant{
		{pinned: 500, elastic: 450}, // 开始就在 shed_all 以上
		{pinned: 500, elastic: 330}, // 开始在 enter 和 shed_all 之间
	} {
		c := New(p)
		now := time.Date(2026, 1, 1, 18, 0, 0, 0, time.UTC)
		raises, lowers, flaps := 0, 0, 0
		var last Decision
		for i := 0; i < 1800; i++ { // 一小时
			cur := c.Pressure()
			in := quiet(now.Add(time.Duration(i)*2*time.Second), pl.conns(cur))
			in.ReturnConns = func(to float64) int { return pl.conns(to) - pl.conns(cur) }
			last = c.Step(in)
			if last.Raised {
				raises++
			}
			if last.Lowered {
				lowers++
			}
			if last.Flap {
				flaps++
			}
		}
		end := pl.conns(c.Pressure())
		if float64(end) >= float64(p.ConnLimit)*p.ConnEnter {
			t.Fatalf("%+v：一小时后连接数仍在 enter 以上：%d（压力 %.2f）", pl, end, c.Pressure())
		}
		if c.Pressure() >= 1 {
			t.Fatalf("%+v：让位过头，压力值停在 1，而连接数只有 %d", pl, end)
		}
		if flaps != 0 {
			t.Fatalf("%+v：有回流估计时不该出现回切后立刻又顶上去：%d 次", pl, flaps)
		}
		if raises > 4 || lowers > 8 {
			t.Fatalf("%+v：来回调整太多：上调 %d 次，回切 %d 次", pl, raises, lowers)
		}
		if last.Verdict != Hold && last.Verdict != Clear {
			t.Fatalf("%+v：稳定后应处于保持或畅通：%+v", pl, last)
		}
	}
}
