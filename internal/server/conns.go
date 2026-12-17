package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"tidegate/internal/rules"
)

// 连接数上限。
//
// 有些主线线路限制的不是带宽，而是整台机器同时能有多少条连接：超过之后新连接的握手包被
// 丢弃，要等一两秒后的重传才连得上。带宽、延迟这些信号这时都还正常，所以单独数连接数，
// 按它占上限的比例分级让位：
//
//	enter     控制循环开始上调压力值，弹性类按优先级依次改走备线（和带宽拥塞时一样，按站点粘性）
//	shed_all  弹性类的新连接立刻全部改走备线，不等控制循环
//	overflow  标了 overflow 的固定类的新连接也改走备线
//
// 没有标 overflow 的固定类不受任何一级影响。只决定新连接的去向，已经建立的连接不动。
//
// 上限是按机器算的。同一台主线机器上接了几条线、每条线一个实例时，各实例互相查询对方的
// 连接数（connections.peers），加在一起和上限比。

// connLimiter 是连接数上限的运行状态。
type connLimiter struct {
	limit    int64 // 0 表示没有配置上限
	enter    int64 // 到这个条数，控制循环开始上调压力值（这里只用来标级别）
	shedAll  int64 // 到这个条数，弹性类的新连接改走备线
	overflow int64 // 到这个条数，允许溢出的固定类的新连接改走备线
	countUDP bool

	// 已经决定走主线、还没有登记进流表的 TCP 连接（正在拨号）。握手包一发出去就占了名额，
	// 所以拨号期间也要算；先占后查，同时到达的连接互相看得见，不会一起挤过线。
	dialing atomic.Int64
	// 其他实例上报的连接数之和。
	peers atomic.Int64

	shed       atomic.Int64 // 因为连接数到了 shed_all 而改走备线的弹性连接数
	overflowed atomic.Int64 // 因为连接数到了 overflow 而改走备线的固定类连接数

	level atomic.Int32 // 控制循环上一次看到的级别，用来在变化时记事件

	mu       sync.Mutex
	peerList []PeerStatus
}

// connLevel 是连接数所在的级别。
type connLevel int32

const (
	connOK connLevel = iota
	connEnter
	connShedAll
	connOverflow
)

func (l connLevel) String() string {
	switch l {
	case connEnter:
		return "enter"
	case connShedAll:
		return "shed_all"
	case connOverflow:
		return "overflow"
	default:
		return "ok"
	}
}

// routeWhy 说明一条连接为什么没有按常规去向走。
type routeWhy uint8

const (
	whyNormal       routeWhy = iota
	whyConnShed              // 连接数到了 shed_all，弹性类改走备线
	whyConnOverflow          // 连接数到了 overflow，允许溢出的固定类改走备线
)

// ConnStatus 是状态页上的连接数一栏。没有配置上限时也给出自己数到的连接数，方便先观察再定上限。
type ConnStatus struct {
	Limit int64 `json:"limit"`
	// TCP 是这个实例在主线出口上的 TCP 连接数（含正在拨号的），UDP 是 UDP 流数。
	TCP int64 `json:"tcp"`
	UDP int64 `json:"udp"`
	// Peers 是其他实例上报的连接数之和，Total 是拿去和上限比的总数。
	Peers int64   `json:"peers"`
	Total int64   `json:"total"`
	Util  float64 `json:"util"`
	// Level 是当前所在的级别：ok / enter / shed_all / overflow。
	Level    string       `json:"level"`
	CountUDP bool         `json:"count_udp"`
	PeerList []PeerStatus `json:"peer_list,omitempty"`
}

// PeerStatus 是一个同组实例的查询结果。
type PeerStatus struct {
	Addr  string `json:"addr"`
	Conns int64  `json:"conns"`
	OK    bool   `json:"ok"`
	// Stale 表示最近几次都没有查到，它的连接数已经不再计入。
	Stale bool   `json:"stale,omitempty"`
	Error string `json:"error,omitempty"`

	lastOK time.Time
}

func (s *Server) initConns() {
	n := s.cfg.Connections
	c := &s.conn
	c.limit = int64(n.Limit)
	c.countUDP = n.CountUDP
	if c.limit > 0 {
		c.enter = ConnCount(n.Limit, n.Enter)
		c.shedAll = ConnCount(n.Limit, n.ShedAll)
		c.overflow = ConnCount(n.Limit, n.Overflow)
	}
	for _, addr := range n.Peers {
		c.peerList = append(c.peerList, PeerStatus{Addr: addr})
	}
	if c.limit > 0 {
		s.log.Info("connection limit enabled", "limit", c.limit, "enter", c.enter, "shed_all", c.shedAll,
			"overflow", c.overflow, "count_udp", c.countUDP, "peers", len(n.Peers), "dry_run", s.cfg.DryRun)
		return
	}
	for _, cl := range s.cls.Load().Classes() {
		if cl.Overflow {
			s.log.Warn("有固定类标了 overflow，但没有设置 connections.limit，这一项不会起作用", "class", cl.Name)
		}
	}
}

// ConnCount 把“占上限的比例”换算成连接条数，不足一条的向上取整。先减去一个很小的数，
// 免得 1000 × 0.95 这样的乘积因为浮点误差略大于 950 而被取整成 951。
func ConnCount(limit int, ratio float64) int64 {
	return int64(math.Ceil(float64(limit)*ratio - 1e-6))
}

// ownConns 返回这个实例在主线出口上占用的连接数，按配置决定算不算 UDP 流。
func (s *Server) ownConns() int64 {
	tcp, udp := s.reg.ResiConns()
	n := tcp + s.conn.dialing.Load()
	if s.conn.countUDP {
		n += udp
	}
	return n
}

// totalConns 返回拿去和上限比较的连接数：自己的加上同组实例的。
func (s *Server) totalConns() int64 { return s.ownConns() + s.conn.peers.Load() }

// connOver 报告连接数是否已经到了 threshold。没有配置上限时恒为假。
func (s *Server) connOver(threshold int64) bool {
	return s.conn.limit > 0 && s.totalConns() >= threshold
}

// connThreshold 返回这一类的新连接在连接数到多少条时不再走主线；0 表示不受限。
func (s *Server) connThreshold(cl *rules.Class) int64 {
	switch {
	case s.conn.limit <= 0 || s.cfg.DryRun:
		return 0
	case cl.Policy == rules.Elastic:
		return s.conn.shedAll
	case cl.Policy == rules.Pinned && cl.Overflow:
		return s.conn.overflow
	default:
		return 0
	}
}

// reserveResi 给一条即将从主线出口拨出的 TCP 连接占一个名额。返回 false 表示名额在这一刻
// 已经被同时到达的连接占满，这条连接应当改走备线（名额没有占用，不需要释放）。
// 返回 true 时，调用方在连接登记进流表之后或者拨号失败时调用 releaseResi。
func (s *Server) reserveResi(cl *rules.Class) bool {
	s.conn.dialing.Add(1)
	if th := s.connThreshold(cl); th > 0 && s.totalConns() > th {
		s.conn.dialing.Add(-1)
		return false
	}
	return true
}

func (s *Server) releaseResi() { s.conn.dialing.Add(-1) }

// noteConn 记录一次因为连接数而改道的决定。
func (s *Server) noteConn(why routeWhy) {
	switch why {
	case whyConnShed:
		s.conn.shed.Add(1)
	case whyConnOverflow:
		s.conn.overflowed.Add(1)
	}
}

// connLevelOf 返回连接数 total 所在的级别。
func (s *Server) connLevelOf(total int64) connLevel {
	c := &s.conn
	switch {
	case c.limit <= 0:
		return connOK
	case total >= c.overflow:
		return connOverflow
	case total >= c.shedAll:
		return connShedAll
	case total >= c.enter:
		return connEnter
	default:
		return connOK
	}
}

// connStatus 生成状态页上的连接数一栏。
func (s *Server) connStatus() ConnStatus {
	c := &s.conn
	tcp, udp := s.reg.ResiConns()
	st := ConnStatus{
		Limit: c.limit, TCP: tcp + c.dialing.Load(), UDP: udp,
		Peers: c.peers.Load(), CountUDP: c.countUDP,
	}
	st.Total = st.TCP + st.Peers
	if c.countUDP {
		st.Total += st.UDP
	}
	if c.limit > 0 {
		st.Util = float64(st.Total) / float64(c.limit)
	}
	st.Level = s.connLevelOf(st.Total).String()
	c.mu.Lock()
	st.PeerList = append([]PeerStatus(nil), c.peerList...)
	c.mu.Unlock()
	return st
}

// noteConnLevel 在连接数的级别变化时记一条事件。由控制循环每轮调用。
func (s *Server) noteConnLevel(now time.Time, total int64) {
	c := &s.conn
	if c.limit <= 0 {
		return
	}
	lvl := s.connLevelOf(total)
	prev := connLevel(c.level.Swap(int32(lvl)))
	if lvl == prev {
		return
	}
	detail := fmt.Sprintf("%d / %d", total, c.limit)
	s.addEvent(Event{Time: now, Kind: "conn-level", Cause: lvl.String(), Detail: detail})
	s.log.Warn("connection count level changed", "from", prev.String(), "to", lvl.String(),
		"conns", total, "limit", c.limit, "peers", c.peers.Load(), "dry_run", s.cfg.DryRun)
}

// peerStaleAfter 是查不到一个同组实例多久之后，不再把它上一次的连接数算进来。
const peerStaleAfter = 15 * time.Second

// pollPeers 定期查询同组实例的连接数。
func (s *Server) pollPeers(ctx context.Context) {
	c := &s.conn
	if c.limit <= 0 || len(c.peerList) == 0 {
		return
	}
	interval := s.cfg.Probe.Interval.D()
	timeout := interval / 2
	if timeout > time.Second {
		timeout = time.Second
	}
	client := &http.Client{Timeout: timeout}
	token := s.peerToken()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		s.pollPeersOnce(ctx, client, token, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// peerToken 返回查询同组实例时带的令牌：没有单独配置就用自己的管理令牌（同一台机器上的
// 几个实例通常用同一个）。
func (s *Server) peerToken() string {
	if t := s.cfg.Connections.PeerToken; t != "" {
		return t
	}
	return s.cfg.AdminToken
}

func (s *Server) pollPeersOnce(ctx context.Context, client *http.Client, token string, now time.Time) {
	c := &s.conn
	c.mu.Lock()
	list := append([]PeerStatus(nil), c.peerList...)
	c.mu.Unlock()

	var wg sync.WaitGroup
	for i := range list {
		wg.Add(1)
		go func(p *PeerStatus) {
			defer wg.Done()
			n, err := fetchPeerConns(ctx, client, p.Addr, token, c.countUDP)
			if err != nil {
				wasOK := p.OK
				p.OK, p.Error = false, err.Error()
				// 短暂查不到时沿用上一次的数，免得总数忽高忽低；太久查不到就不再算它。
				if p.lastOK.IsZero() || now.Sub(p.lastOK) > peerStaleAfter {
					if !p.Stale {
						s.log.Warn("同组实例的连接数查不到，暂时不计入", "peer", p.Addr, "err", err)
					}
					p.Stale, p.Conns = true, 0
				} else if wasOK {
					s.log.Debug("peer connection count query failed, keeping the last value", "peer", p.Addr, "err", err)
				}
				return
			}
			if p.Stale {
				s.log.Warn("同组实例的连接数恢复了", "peer", p.Addr, "conns", n)
			}
			p.OK, p.Stale, p.Error, p.Conns, p.lastOK = true, false, "", n, now
		}(&list[i])
	}
	wg.Wait()

	var sum int64
	for i := range list {
		sum += list[i].Conns
	}
	c.peers.Store(sum)
	c.mu.Lock()
	c.peerList = list
	c.mu.Unlock()
}

// connsReply 是 /conns 的应答：这个实例自己在主线出口上的连接数。
type connsReply struct {
	TCP int64 `json:"tcp"`
	UDP int64 `json:"udp"`
}

func fetchPeerConns(ctx context.Context, client *http.Client, addr, token string, countUDP bool) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/conns", nil)
	if err != nil {
		return 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var r connsReply
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&r); err != nil {
		return 0, fmt.Errorf("应答无法解析：%w", err)
	}
	if r.TCP < 0 || r.UDP < 0 {
		return 0, fmt.Errorf("应答里的连接数为负")
	}
	n := r.TCP
	if countUDP {
		n += r.UDP
	}
	return n, nil
}
