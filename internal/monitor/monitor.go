// Package monitor 负责测量主线链路的状态：经主线出口做 TCP 建连探测得到延迟和丢包，
// 并从网卡计数器算出实时流量。
package monitor

import (
	"context"
	"math"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// DialFunc 经主线出口建立一条到 target 的 TCP 连接。
type DialFunc func(ctx context.Context, host string, ip netip.Addr, port uint16) (*net.TCPConn, error)

// Target 是一个探测目标。
type Target struct {
	Host string
	IP   netip.Addr
	Port uint16
}

// Prober 周期性地探测并维护统计窗口。
type Prober struct {
	dial    DialFunc
	targets []Target
	timeout time.Duration

	window    int // 丢包统计窗口（轮数）
	smooth    int // 延迟取中位数的轮数
	downAfter int

	fixedBaseline float64
	baseWindow    time.Duration

	mu sync.Mutex
	// 最近 window 轮的探测结果
	rounds []round
	// 基线：按分钟记录每分钟内的最小延迟，取整个 baseWindow 内的最小值。
	minutes   []minuteMin
	failRun   int // 连续“全部失败”的轮数
	totalRuns int
}

type round struct {
	sent, failed int
	minRTT       float64 // 毫秒；本轮全部失败时为 NaN
}

type minuteMin struct {
	minute int64
	rtt    float64
}

type Options struct {
	Timeout        time.Duration
	Window         int
	Smooth         int
	DownAfter      int
	BaselineMs     float64
	BaselineWindow time.Duration
}

func NewProber(dial DialFunc, targets []Target, o Options) *Prober {
	return &Prober{
		dial: dial, targets: targets, timeout: o.Timeout,
		window: o.Window, smooth: o.Smooth, downAfter: o.DownAfter,
		fixedBaseline: o.BaselineMs, baseWindow: o.BaselineWindow,
	}
}

// Round 执行一轮探测：并发探测所有目标，等全部返回或超时后记入窗口。
func (p *Prober) Round(ctx context.Context, now time.Time) {
	type res struct {
		rtt float64
		ok  bool
	}
	results := make([]res, len(p.targets))
	var wg sync.WaitGroup
	for i, t := range p.targets {
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, p.timeout)
			defer cancel()
			start := time.Now()
			c, err := p.dial(cctx, t.Host, t.IP, t.Port)
			if err != nil {
				return
			}
			results[i] = res{rtt: float64(time.Since(start).Microseconds()) / 1000, ok: true}
			c.SetLinger(0) // 直接 RST 关闭，不占用对端和本机的连接状态
			c.Close()
		}(i, t)
	}
	wg.Wait()

	r := round{sent: len(results), minRTT: math.NaN()}
	for _, x := range results {
		if !x.ok {
			r.failed++
			continue
		}
		if math.IsNaN(r.minRTT) || x.rtt < r.minRTT {
			r.minRTT = x.rtt
		}
	}
	p.Record(now, r.sent, r.failed, r.minRTT)
}

// Record 把一轮结果记入窗口。单独导出是为了让测试可以直接喂数据。
func (p *Prober) Record(now time.Time, sent, failed int, minRTT float64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.totalRuns++
	p.rounds = append(p.rounds, round{sent: sent, failed: failed, minRTT: minRTT})
	if len(p.rounds) > p.window {
		p.rounds = p.rounds[len(p.rounds)-p.window:]
	}
	if failed >= sent {
		p.failRun++
	} else {
		p.failRun = 0
	}
	if !math.IsNaN(minRTT) {
		m := now.Unix() / 60
		if n := len(p.minutes); n > 0 && p.minutes[n-1].minute == m {
			if minRTT < p.minutes[n-1].rtt {
				p.minutes[n-1].rtt = minRTT
			}
		} else {
			p.minutes = append(p.minutes, minuteMin{minute: m, rtt: minRTT})
		}
		cutoff := m - int64(p.baseWindow/time.Minute)
		i := 0
		for i < len(p.minutes) && p.minutes[i].minute < cutoff {
			i++
		}
		p.minutes = p.minutes[i:]
	}
}

// Stats 是探测窗口的汇总。
type Stats struct {
	// Valid 表示样本够用（至少跑满 smooth 轮）。
	Valid bool `json:"valid"`
	// Down 表示最近 downAfter 轮全部失败。
	Down bool `json:"down"`
	// RTTMs 是最近 smooth 轮延迟的中位数；没有成功样本时为 0。
	RTTMs float64 `json:"rtt_ms"`
	// BaselineMs 是基线延迟。
	BaselineMs float64 `json:"baseline_ms"`
	// InflMs = RTTMs - BaselineMs，不小于 0。
	InflMs float64 `json:"infl_ms"`
	// Loss 是窗口内探测失败的比例。
	Loss float64 `json:"loss"`
}

func (p *Prober) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	var s Stats
	if p.totalRuns < p.smooth || len(p.rounds) == 0 {
		return s
	}
	s.Valid = true
	s.Down = p.failRun >= p.downAfter

	sent, failed := 0, 0
	for _, r := range p.rounds {
		sent += r.sent
		failed += r.failed
	}
	if sent > 0 {
		s.Loss = float64(failed) / float64(sent)
	}

	// 最近 smooth 轮里成功的样本取中位数，过滤单次抖动。
	var recent []float64
	for i := len(p.rounds) - 1; i >= 0 && len(p.rounds)-i <= p.smooth; i-- {
		if !math.IsNaN(p.rounds[i].minRTT) {
			recent = append(recent, p.rounds[i].minRTT)
		}
	}
	if len(recent) > 0 {
		sort.Float64s(recent)
		s.RTTMs = recent[len(recent)/2]
	}

	base := math.Inf(1)
	for _, m := range p.minutes {
		if m.rtt < base {
			base = m.rtt
		}
	}
	if p.fixedBaseline > 0 {
		base = p.fixedBaseline
	}
	if math.IsInf(base, 1) {
		base = 0
	}
	s.BaselineMs = base
	if len(recent) > 0 && s.RTTMs > base {
		s.InflMs = s.RTTMs - base
	}
	return s
}

// Baseline 返回当前测得的基线（毫秒），没有样本时为 0。用于写入状态文件。
func (p *Prober) Baseline() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	base := math.Inf(1)
	for _, m := range p.minutes {
		if m.rtt < base {
			base = m.rtt
		}
	}
	if math.IsInf(base, 1) {
		return 0
	}
	return base
}

// SeedBaseline 用状态文件里保存的基线做种子，避免重启后恰逢拥塞时把高延迟当成基线。
func (p *Prober) SeedBaseline(now time.Time, ms float64) {
	if ms <= 0 {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.minutes = append(p.minutes, minuteMin{minute: now.Unix() / 60, rtt: ms})
}

// RateMeter 把累计字节计数换算成平滑后的速率。
type RateMeter struct {
	last     uint64
	lastAt   time.Time
	mbps     float64
	halfLife time.Duration
}

func NewRateMeter(halfLife time.Duration) *RateMeter { return &RateMeter{halfLife: halfLife} }

// Update 传入最新的累计字节数，返回平滑后的 Mbps。
func (m *RateMeter) Update(now time.Time, total uint64) float64 {
	if m.lastAt.IsZero() || total < m.last {
		// 首次采样，或计数器被重置（例如网卡重建）。
		m.last, m.lastAt = total, now
		return m.mbps
	}
	dt := now.Sub(m.lastAt).Seconds()
	if dt <= 0 {
		return m.mbps
	}
	inst := float64(total-m.last) * 8 / 1e6 / dt
	alpha := 1 - math.Exp(-dt*math.Ln2/m.halfLife.Seconds())
	m.mbps += alpha * (inst - m.mbps)
	m.last, m.lastAt = total, now
	return m.mbps
}

// Mbps 返回当前平滑速率。
func (m *RateMeter) Mbps() float64 { return m.mbps }
