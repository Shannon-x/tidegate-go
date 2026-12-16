package monitor

import (
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"testing"
	"time"
)

func newTestProber() *Prober {
	return NewProber(nil, make([]Target, 3), Options{
		Timeout: time.Second, Window: 15, Smooth: 5, DownAfter: 5, BaselineWindow: 6 * time.Hour,
	})
}

func TestStatsBaselineAndInflation(t *testing.T) {
	p := newTestProber()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if p.Stats().Valid {
		t.Fatal("没有样本时不应有效")
	}
	for i := 0; i < 30; i++ {
		p.Record(now, 3, 0, 20+float64(i%3)) // 20~22ms
		now = now.Add(2 * time.Second)
	}
	s := p.Stats()
	if !s.Valid || s.Down || s.Loss != 0 || s.BaselineMs != 20 || s.InflMs > 2 {
		t.Fatalf("空闲时的统计不对：%+v", s)
	}
	// 拥塞：延迟升到 150ms 左右，基线应保持在 20。
	for i := 0; i < 10; i++ {
		p.Record(now, 3, 0, 150)
		now = now.Add(2 * time.Second)
	}
	s = p.Stats()
	if s.BaselineMs != 20 || math.Abs(s.InflMs-130) > 1 {
		t.Fatalf("拥塞时的统计不对：%+v", s)
	}
}

func TestMedianIgnoresSingleSpike(t *testing.T) {
	p := newTestProber()
	now := time.Now()
	for _, rtt := range []float64{20, 21, 20, 900, 20} {
		p.Record(now, 3, 0, rtt)
		now = now.Add(2 * time.Second)
	}
	if s := p.Stats(); s.RTTMs > 25 {
		t.Fatalf("单次毛刺不应抬高中位数：%+v", s)
	}
}

func TestLossAndDown(t *testing.T) {
	p := newTestProber()
	now := time.Now()
	for i := 0; i < 15; i++ {
		failed := 0
		if i%5 == 0 {
			failed = 1 // 15 轮 45 次探测里失败 3 次
		}
		p.Record(now, 3, failed, 20)
		now = now.Add(2 * time.Second)
	}
	if s := p.Stats(); math.Abs(s.Loss-3.0/45) > 1e-9 || s.Down {
		t.Fatalf("丢包统计不对：%+v", s)
	}
	for i := 0; i < 4; i++ {
		p.Record(now, 3, 3, math.NaN())
	}
	if p.Stats().Down {
		t.Fatal("连续失败 4 轮还不应判定为断开")
	}
	p.Record(now, 3, 3, math.NaN())
	if !p.Stats().Down {
		t.Fatal("连续失败 5 轮应判定为断开")
	}
	p.Record(now, 3, 2, 30) // 有一个成功就算恢复
	if p.Stats().Down {
		t.Fatal("探测恢复后应解除断开状态")
	}
}

func TestBaselineWindowExpires(t *testing.T) {
	p := NewProber(nil, make([]Target, 1), Options{Window: 15, Smooth: 1, DownAfter: 5, BaselineWindow: 10 * time.Minute})
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	p.Record(now, 1, 0, 10)
	for i := 0; i < 20; i++ {
		now = now.Add(time.Minute)
		p.Record(now, 1, 0, 30)
	}
	if s := p.Stats(); s.BaselineMs != 30 {
		t.Fatalf("超出基线窗口的旧样本应被丢弃：%+v", s)
	}
}

func TestFixedBaselineAndSeed(t *testing.T) {
	p := NewProber(nil, make([]Target, 1), Options{Window: 15, Smooth: 1, DownAfter: 5, BaselineWindow: time.Hour, BaselineMs: 15})
	now := time.Now()
	p.Record(now, 1, 0, 100)
	if s := p.Stats(); s.BaselineMs != 15 || s.InflMs != 85 {
		t.Fatalf("固定基线未生效：%+v", s)
	}
	q := NewProber(nil, make([]Target, 1), Options{Window: 15, Smooth: 1, DownAfter: 5, BaselineWindow: time.Hour})
	q.SeedBaseline(now, 18)
	q.Record(now, 1, 0, 200) // 重启后恰逢拥塞
	if s := q.Stats(); s.BaselineMs != 18 {
		t.Fatalf("状态文件里的基线应作为种子：%+v", s)
	}
}

func TestRoundAgainstRealSockets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	good := ln.Addr().(*net.TCPAddr).AddrPort()
	dial := func(ctx context.Context, _ string, ip netip.Addr, port uint16) (*net.TCPConn, error) {
		if port == 1 {
			return nil, errors.New("模拟失败")
		}
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(ip, port).String())
		if err != nil {
			return nil, err
		}
		return c.(*net.TCPConn), nil
	}
	p := NewProber(dial, []Target{
		{IP: good.Addr(), Port: good.Port()},
		{IP: good.Addr(), Port: 1},
	}, Options{Timeout: time.Second, Window: 15, Smooth: 1, DownAfter: 5, BaselineWindow: time.Hour})
	p.Round(context.Background(), time.Now())
	s := p.Stats()
	if !s.Valid || s.Loss != 0.5 || s.RTTMs <= 0 || s.RTTMs > 100 {
		t.Fatalf("真实探测的结果不对：%+v", s)
	}
}

func TestRateMeter(t *testing.T) {
	m := NewRateMeter(4 * time.Second)
	now := time.Now()
	var total uint64
	m.Update(now, total)
	for i := 0; i < 30; i++ { // 持续 50 Mbps
		now = now.Add(2 * time.Second)
		total += 50e6 / 8 * 2
		m.Update(now, total)
	}
	if math.Abs(m.Mbps()-50) > 0.5 {
		t.Fatalf("稳定 50 Mbps 时读数为 %.2f", m.Mbps())
	}
	// 计数器回绕或网卡重建：不应算出天文数字
	m.Update(now.Add(2*time.Second), 10)
	if m.Mbps() > 51 || m.Mbps() < 0 {
		t.Fatalf("计数器重置后读数异常：%.2f", m.Mbps())
	}
}
