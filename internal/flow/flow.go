// Package flow 维护当前活跃连接的登记表，用于统计速率、挑选要驱逐的大流量连接，
// 以及估算压力回落时会有多少流量回到主线。
package flow

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"tidegate/internal/rules"
)

// Flow 是一条活跃的 TCP 连接或一条 UDP 流。
type Flow struct {
	ID     uint64
	UDP    bool
	Class  *rules.Class
	Bucket float64
	Site   string
	Dest   string
	OnResi bool
	Start  time.Time

	Up   atomic.Int64 // 客户端到远端的字节数
	Down atomic.Int64 // 远端到客户端的字节数

	// 以下字段只由采样协程读写。
	lastTotal int64
	rateBps   atomic.Int64

	// Kill 让这条流重新选路：TCP 是关闭连接（客户端重连后走新出口），UDP 是清除选路结果。
	Kill func()
}

// RateBps 返回最近一次采样得到的双向速率（比特每秒）。
func (f *Flow) RateBps() int64 { return f.rateBps.Load() }

const shardCount = 64

type shard struct {
	mu sync.Mutex
	m  map[uint64]*Flow
}

// Registry 是分片的并发登记表。
type Registry struct {
	shards [shardCount]shard
	nextID atomic.Uint64
	count  atomic.Int64
	// 主线出口上的 TCP 连接数和 UDP 流数。
	resiTCP atomic.Int64
	resiUDP atomic.Int64

	lastSample time.Time
}

func NewRegistry() *Registry {
	r := &Registry{}
	for i := range r.shards {
		r.shards[i].m = make(map[uint64]*Flow)
	}
	return r
}

// Add 登记一条流并分配 ID。
func (r *Registry) Add(f *Flow) {
	f.ID = r.nextID.Add(1)
	if f.Start.IsZero() {
		f.Start = time.Now()
	}
	s := &r.shards[f.ID%shardCount]
	s.mu.Lock()
	s.m[f.ID] = f
	s.mu.Unlock()
	r.count.Add(1)
	r.resiCounter(f).Add(1)
}

var discard atomic.Int64

// resiCounter 返回这条流该记在哪个计数器上；不在主线出口上的流不计。
func (r *Registry) resiCounter(f *Flow) *atomic.Int64 {
	switch {
	case !f.OnResi:
		return &discard
	case f.UDP:
		return &r.resiUDP
	default:
		return &r.resiTCP
	}
}

// ResiConns 返回主线出口上的 TCP 连接数和 UDP 流数。
func (r *Registry) ResiConns() (tcp, udp int64) { return r.resiTCP.Load(), r.resiUDP.Load() }

// Remove 注销一条流。
func (r *Registry) Remove(f *Flow) {
	s := &r.shards[f.ID%shardCount]
	s.mu.Lock()
	if _, ok := s.m[f.ID]; ok {
		delete(s.m, f.ID)
		r.count.Add(-1)
		r.resiCounter(f).Add(-1)
	}
	s.mu.Unlock()
}

// Count 返回活跃流数量。
func (r *Registry) Count() int64 { return r.count.Load() }

func (r *Registry) each(fn func(*Flow)) {
	for i := range r.shards {
		s := &r.shards[i]
		s.mu.Lock()
		for _, f := range s.m {
			fn(f)
		}
		s.mu.Unlock()
	}
}

// ClassStat 是某一类在某个出口上的汇总。
type ClassStat struct {
	ResiFlows int
	DCFlows   int
	ResiBps   int64
	DCBps     int64
}

// Sample 刷新每条流的速率，并返回按类汇总的统计。只应由一个协程周期性调用。
func (r *Registry) Sample(now time.Time, nClasses int) []ClassStat {
	stats := make([]ClassStat, nClasses)
	dt := now.Sub(r.lastSample).Seconds()
	first := r.lastSample.IsZero() || dt <= 0
	r.lastSample = now
	r.each(func(f *Flow) {
		total := f.Up.Load() + f.Down.Load()
		var bps int64
		if !first {
			inst := float64(total-f.lastTotal) * 8 / dt
			// 轻度平滑：转发按块计数，单次采样会有抖动。
			bps = int64(0.5*float64(f.rateBps.Load()) + 0.5*inst)
		}
		f.lastTotal = total
		f.rateBps.Store(bps)
		if i := f.Class.Index; i < nClasses {
			if f.OnResi {
				stats[i].ResiFlows++
				stats[i].ResiBps += bps
			} else {
				stats[i].DCFlows++
				stats[i].DCBps += bps
			}
		}
	})
	return stats
}

// ReturnBps 估算压力值降到 to 时，目前在备线出口上的弹性流量里有多少会回到主线。
// 已建立的连接不会被搬回来，但它们的当前速率是这些站点近期需求的最好估计。
func (r *Registry) ReturnBps(to float64) int64 {
	var sum int64
	r.each(func(f *Flow) {
		if !f.OnResi && f.Class.Policy == rules.Elastic && f.Bucket < f.Class.Fraction(to) {
			sum += f.rateBps.Load()
		}
	})
	return sum
}

// ReturnConns 估算压力值降到 to 时，会有多少条连接回到主线：目前在备线出口上、按新的
// 压力值属于主线的弹性连接数。已建立的连接不会被搬回来，但这些站点之后的新连接会。
func (r *Registry) ReturnConns(to float64, udp bool) int {
	n := 0
	r.each(func(f *Flow) {
		if !f.OnResi && (udp || !f.UDP) && f.Class.Policy == rules.Elastic && f.Bucket < f.Class.Fraction(to) {
			n++
		}
	})
	return n
}

// Evict 在压力值升到 p 之后，找出仍留在主线、但按新压力值应该走备线的弹性流，
// 按速率从高到低重新选路。只处理速率不低于 minBps、存活超过 minAge 的流，最多 max 条。
// 返回被驱逐的条数和它们的速率之和。
func (r *Registry) Evict(p float64, minBps int64, minAge time.Duration, max int, now time.Time) (int, int64) {
	var victims []*Flow
	r.each(func(f *Flow) {
		if !f.OnResi || f.Class.Policy != rules.Elastic || f.Class.NoEvict || f.Kill == nil {
			return
		}
		if f.Bucket < f.Class.Fraction(p) {
			return // 按新压力值仍然属于主线
		}
		if f.rateBps.Load() < minBps || now.Sub(f.Start) < minAge {
			return
		}
		victims = append(victims, f)
	})
	sort.Slice(victims, func(i, j int) bool { return victims[i].rateBps.Load() > victims[j].rateBps.Load() })
	if len(victims) > max {
		victims = victims[:max]
	}
	var sum int64
	for _, f := range victims {
		sum += f.rateBps.Load()
		f.Kill()
	}
	return len(victims), sum
}

// KillWhere 让所有满足条件的流重新选路，返回条数。
func (r *Registry) KillWhere(match func(*Flow) bool) int {
	var victims []*Flow
	r.each(func(f *Flow) {
		if f.Kill != nil && match(f) {
			victims = append(victims, f)
		}
	})
	// 在锁外调用：Kill 会关闭连接，连接的收尾流程要回来注销自己。
	for _, f := range victims {
		f.Kill()
	}
	return len(victims)
}

// Top 返回速率最高的 n 条流的快照，用于状态页。
type Snapshot struct {
	Dest   string  `json:"dest"`
	Site   string  `json:"site"`
	Class  string  `json:"class"`
	Exit   string  `json:"exit"`
	Proto  string  `json:"proto"`
	Mbps   float64 `json:"mbps"`
	Bucket float64 `json:"bucket"`
	AgeSec int     `json:"age_sec"`
	UpMB   float64 `json:"up_mb"`
	DownMB float64 `json:"down_mb"`
}

func (r *Registry) Top(n int, resiName, dcName string, now time.Time) []Snapshot {
	var all []*Flow
	r.each(func(f *Flow) {
		if f.rateBps.Load() > 0 {
			all = append(all, f)
		}
	})
	sort.Slice(all, func(i, j int) bool { return all[i].rateBps.Load() > all[j].rateBps.Load() })
	if len(all) > n {
		all = all[:n]
	}
	out := make([]Snapshot, 0, len(all))
	for _, f := range all {
		s := Snapshot{
			Dest: f.Dest, Site: f.Site, Class: f.Class.Name, Exit: dcName, Proto: "tcp",
			Mbps:   float64(f.rateBps.Load()) / 1e6,
			Bucket: f.Bucket, AgeSec: int(now.Sub(f.Start).Seconds()),
			UpMB: float64(f.Up.Load()) / 1e6, DownMB: float64(f.Down.Load()) / 1e6,
		}
		if f.OnResi {
			s.Exit = resiName
		}
		if f.UDP {
			s.Proto = "udp"
		}
		out = append(out, s)
	}
	return out
}
