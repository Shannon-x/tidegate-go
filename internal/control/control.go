// Package control 是分流器的决策核心：根据主线链路的拥塞信号升降“压力值”。
//
// 压力值 p 在 0 到 1 之间。0 表示主线空闲，可卸载流量全部留在主线；1 表示可卸载流量
// 全部改走备线。固定类不受压力值影响。
//
// 这个包是纯逻辑，不做任何网络操作，时间也由调用方传入，方便用模拟数据做单元测试。
package control

import (
	"math"
	"time"
)

// Params 是控制参数，含义与配置文件的 control 段一致。
type Params struct {
	CapacityMbps float64

	RTTEnterMs, RTTExitMs float64
	LossEnter, LossExit   float64
	UtilEnter, UtilExit   float64

	TripAfter     time.Duration
	RaiseStep     float64
	RaiseCooldown time.Duration

	ClearAfter    time.Duration
	LowerStep     float64
	LowerCooldown time.Duration

	FlapWindow     time.Duration
	BackoffInitial time.Duration
	BackoffMax     time.Duration
	BackoffReset   time.Duration

	CeilingTTL    time.Duration
	CeilingMargin float64

	// 主线线路的同时连接数上限，0 表示没有这种限制。三个比例都是“连接数 ÷ ConnLimit”：
	// 到 ConnEnter 算拥塞，降到 ConnExit 以下才算畅通，到 ConnShedAll 压力值直接升到 1。
	ConnLimit                        int
	ConnEnter, ConnExit, ConnShedAll float64
}

// Input 是一次决策的输入。
type Input struct {
	Now time.Time
	// Valid 为 false 表示探测样本还不够，本轮不做任何调整。
	Valid bool
	// Down 表示主线链路的探测已连续全部失败。
	Down bool
	// RTTInflMs 是当前延迟比基线高出的毫秒数。
	RTTInflMs float64
	// Loss 是探测窗口内的失败比例。
	Loss float64
	// Util 是主线流量占配置容量的比例；没有配置容量时为负数。
	Util float64
	// ResiMbps 是主线出口当前的总流量。
	ResiMbps float64
	// ReturnMbps 估算压力值降到 to 时会回到主线的流量，可以为 nil。
	ReturnMbps func(to float64) float64
	// Conns 是主线线路上当前的连接数。和探测无关，Valid 为 false 时也照样有效。
	Conns int
	// ReturnConns 估算压力值降到 to 时会回到主线的连接数，可以为 nil。
	ReturnConns func(to float64) int
}

type Verdict uint8

const (
	Unknown Verdict = iota
	Clear
	Hold
	Congested
	Down
)

func (v Verdict) String() string {
	switch v {
	case Clear:
		return "clear"
	case Hold:
		return "hold"
	case Congested:
		return "congested"
	case Down:
		return "down"
	default:
		return "unknown"
	}
}

// Decision 是一次决策的结果。
type Decision struct {
	Prev     float64
	Pressure float64
	Verdict  Verdict
	// Cause 说明判定为拥塞的原因：rtt / loss / util / conns / down，其余情况为空。
	Cause   string
	Raised  bool
	Lowered bool
	// Flap 表示这次上调发生在刚回切之后，属于“回切过早”，已触发退避。
	Flap bool
	// Blocked 说明本来可以回切但被拦下的原因：headroom（带宽余量不足）、conns（连接数余量不足）
	// 或 backoff（退避期内）。
	Blocked string
}

// Controller 保存控制状态。不是并发安全的，应由单个协程驱动。
type Controller struct {
	p Params

	pressure float64

	congestedSince time.Time
	clearSince     time.Time
	lastRaise      time.Time
	lastLower      time.Time
	// probing 为真表示最近一次动作是回切，且还没有被之后的上调“验收”。
	// 只有这种情况下的第一次上调才算回切失败；再往后的上调是普通上调。
	probing bool

	// 退避：回切后很快又拥塞时，记下“安全水位” floor，在 floorUntil 之前不再降到它以下。
	// 每发生一次，等待时间翻倍，直到 BackoffMax。
	backoff    time.Duration
	floor      float64
	floorUntil time.Time

	// 学到的容量上限：判定拥塞期间主线的实际流量，约等于它当时能承载的量。
	ceiling   float64
	ceilingAt time.Time
	congSum   float64
	congN     int
}

func New(p Params) *Controller {
	if p.BackoffInitial <= 0 {
		p.BackoffInitial = 2 * time.Minute
	}
	return &Controller{p: p, backoff: p.BackoffInitial}
}

// Pressure 返回当前压力值。
func (c *Controller) Pressure() float64 { return c.pressure }

// SetPressure 直接设定压力值，用于从状态文件恢复。
func (c *Controller) SetPressure(p float64) { c.pressure = clamp01(p) }

// State 是供状态页展示的内部状态。
type State struct {
	Pressure       float64   `json:"pressure"`
	Floor          float64   `json:"floor"`
	FloorUntil     time.Time `json:"floor_until"`
	BackoffSec     float64   `json:"backoff_sec"`
	CeilingMbps    float64   `json:"ceiling_mbps"`
	CeilingAt      time.Time `json:"ceiling_at"`
	LastRaise      time.Time `json:"last_raise"`
	LastLower      time.Time `json:"last_lower"`
	CongestedSince time.Time `json:"congested_since"`
	ClearSince     time.Time `json:"clear_since"`
}

func (c *Controller) State() State {
	return State{
		Pressure: c.pressure, Floor: c.floor, FloorUntil: c.floorUntil,
		BackoffSec: c.backoff.Seconds(), CeilingMbps: c.ceiling, CeilingAt: c.ceilingAt,
		LastRaise: c.lastRaise, LastLower: c.lastLower,
		CongestedSince: c.congestedSince, ClearSince: c.clearSince,
	}
}

func clamp01(x float64) float64 { return math.Max(0, math.Min(1, x)) }

// connUtil 返回连接数占上限的比例；没有配置上限时返回 -1。
func (c *Controller) connUtil(in Input) float64 {
	if c.p.ConnLimit <= 0 {
		return -1
	}
	return float64(in.Conns) / float64(c.p.ConnLimit)
}

func (c *Controller) verdict(in Input) (Verdict, string, bool) {
	p := c.p
	cu := c.connUtil(in)
	connHigh := cu >= 0 && cu >= p.ConnEnter
	if !in.Valid {
		// 探测样本还不够，延迟和丢包说不准；连接数是自己数出来的，不受影响。
		if connHigh {
			return Congested, "conns", false
		}
		return Unknown, "", false
	}
	if in.Down {
		return Down, "down", true
	}
	utilOn := p.CapacityMbps > 0 && in.Util >= 0
	severe := in.RTTInflMs >= 2*p.RTTEnterMs || in.Loss >= 2*p.LossEnter
	switch {
	case in.RTTInflMs >= p.RTTEnterMs:
		return Congested, "rtt", severe
	case in.Loss >= p.LossEnter:
		return Congested, "loss", severe
	case utilOn && in.Util >= p.UtilEnter:
		return Congested, "util", severe
	case connHigh:
		return Congested, "conns", severe
	}
	if in.RTTInflMs <= p.RTTExitMs && in.Loss <= p.LossExit && (!utilOn || in.Util <= p.UtilExit) &&
		(cu < 0 || cu <= p.ConnExit) {
		return Clear, "", false
	}
	// 进入阈值和退出阈值之间是滞回区间：既不上调也不回切。
	return Hold, "", false
}

// Step 处理一轮信号并返回决策。
func (c *Controller) Step(in Input) Decision {
	d := Decision{Prev: c.pressure}
	now := in.Now
	v, cause, severe := c.verdict(in)
	d.Verdict, d.Cause = v, cause

	switch v {
	case Unknown, Hold:
		// 拥塞和畅通都要求“连续”，中途落入滞回区间就重新计时。
		c.congestedSince, c.clearSince = time.Time{}, time.Time{}

	case Down:
		c.congestedSince, c.clearSince = time.Time{}, time.Time{}
		c.probing = false
		if c.pressure < 1 {
			c.pressure = 1
			c.lastRaise = now
			d.Raised = true
		}

	case Congested:
		c.clearSince = time.Time{}
		if c.congestedSince.IsZero() {
			c.congestedSince = now
			c.congSum, c.congN = 0, 0
		}
		if cu := c.connUtil(in); cu >= 0 && cu >= c.p.ConnShedAll {
			// 连接数快到上限了。它是数出来的，不像延迟那样会抖，不需要等“持续一段时间”，
			// 也等不起：再涨上去新连接就要被丢握手包。弹性类全部让位。
			d.Cause = "conns"
			if c.pressure < 1 {
				if c.probing && now.Sub(c.lastLower) <= c.p.FlapWindow {
					// 刚回切就顶到上限：回切早了，退避期内不再降到回切之前的水位以下。
					d.Flap = true
					c.floor = clamp01(c.pressure + c.p.LowerStep)
					c.floorUntil = now.Add(c.backoff)
					c.backoff = minDur(c.backoff*2, c.p.BackoffMax)
				}
				c.pressure = 1
				c.lastRaise = now
				d.Raised = true
			}
			c.probing = false
			break
		}
		if cause != "conns" {
			c.congSum += in.ResiMbps
			c.congN++
		}
		sustained := now.Sub(c.congestedSince) >= c.p.TripAfter
		cooled := c.lastRaise.IsZero() || now.Sub(c.lastRaise) >= c.p.RaiseCooldown
		if !sustained || !cooled {
			break
		}
		// 拥塞期间的平均流量就是主线此刻大致能承载的量，记为容量上限。只因为连接数多而判定的
		// 拥塞不算：那时带宽并没有用满。
		if c.congN > 0 {
			c.ceiling, c.ceilingAt = c.congSum/float64(c.congN), now
		}
		c.congSum, c.congN = 0, 0
		if c.pressure < 1 {
			step := c.p.RaiseStep
			if severe {
				step *= 2
			}
			if c.probing && now.Sub(c.lastLower) <= c.p.FlapWindow {
				// 刚回切就又拥塞：说明是这一步回切引起的。撤销这一步，回到之前的安全水位，
				// 并在退避期内不再降到它以下。仍然拥塞的话，下一轮会按正常步长继续上调。
				d.Flap = true
				c.floor = clamp01(c.pressure + c.p.LowerStep)
				c.floorUntil = now.Add(c.backoff)
				c.backoff = minDur(c.backoff*2, c.p.BackoffMax)
				c.pressure = c.floor
			} else {
				c.pressure = clamp01(c.pressure + step)
			}
			d.Raised = true
		}
		c.probing = false
		c.lastRaise = now

	case Clear:
		c.congestedSince = time.Time{}
		if c.clearSince.IsZero() {
			c.clearSince = now
		}
		if c.pressure <= 0 {
			// 长时间稳定在 0 之后，把退避时间恢复到初始值。
			if c.backoff > c.p.BackoffInitial && !c.lastRaise.IsZero() && now.Sub(c.lastRaise) >= c.p.BackoffReset {
				c.backoff = c.p.BackoffInitial
				c.floor, c.floorUntil = 0, time.Time{}
			}
			break
		}
		if now.Sub(c.clearSince) < c.p.ClearAfter {
			break
		}
		if !c.lastLower.IsZero() && now.Sub(c.lastLower) < c.p.LowerCooldown {
			break
		}
		next := c.pressure - c.p.LowerStep
		if next < 1e-9 {
			next = 0
		}
		if now.Before(c.floorUntil) && next < c.floor-1e-9 {
			d.Blocked = "backoff"
			break
		}
		if !c.headroomOK(in, next) {
			d.Blocked = "headroom"
			break
		}
		if !c.connRoomOK(in, next) {
			d.Blocked = "conns"
			break
		}
		c.pressure = next
		c.lastLower = now
		c.probing = true
		d.Lowered = true
	}

	d.Pressure = c.pressure
	return d
}

// headroomOK 判断回切一步之后主线是否装得下：现有流量加上预计回来的流量，
// 不能超过容量上限的 CeilingMargin 倍。上限取“配置容量 × 进入阈值”和“最近学到的上限”中较小者。
func (c *Controller) headroomOK(in Input, next float64) bool {
	limit := math.Inf(1)
	if c.p.CapacityMbps > 0 {
		limit = c.p.CapacityMbps * c.p.UtilEnter
	}
	if c.ceiling > 0 && in.Now.Sub(c.ceilingAt) <= c.p.CeilingTTL {
		limit = math.Min(limit, c.ceiling)
	}
	if math.IsInf(limit, 1) {
		return true
	}
	ret := 0.0
	if in.ReturnMbps != nil {
		ret = in.ReturnMbps(next)
	}
	return in.ResiMbps+ret <= limit*c.p.CeilingMargin
}

// connRoomOK 判断回切一步之后连接数是否还有余量：现有连接数加上预计回来的连接数，
// 不能超过“上限 × 进入阈值”的 CeilingMargin 倍，否则回切完马上又要让位。
func (c *Controller) connRoomOK(in Input, next float64) bool {
	if c.p.ConnLimit <= 0 {
		return true
	}
	ret := 0
	if in.ReturnConns != nil {
		ret = in.ReturnConns(next)
	}
	return float64(in.Conns+ret) <= float64(c.p.ConnLimit)*c.p.ConnEnter*c.p.CeilingMargin
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
