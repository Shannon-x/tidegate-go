package flow

import (
	"testing"

	"tidegate/internal/rules"
)

func TestResiConnsAndReturnConns(t *testing.T) {
	r := NewRegistry()
	pinned := &rules.Class{Name: "pinned", Policy: rules.Pinned}
	bulk := &rules.Class{Name: "bulk", Policy: rules.Elastic, ShedStart: 0, ShedEnd: 0.5}
	general := &rules.Class{Name: "general", Policy: rules.Elastic, ShedStart: 0.5, ShedEnd: 1}
	dc := &rules.Class{Name: "dc", Policy: rules.Datacenter}

	flows := []*Flow{
		{Class: pinned, OnResi: true},
		{Class: pinned, OnResi: true, UDP: true},
		{Class: pinned}, // 溢出到备线的固定类连接：不占主线名额，也不会因为压力值回落而回来
		{Class: general, Bucket: 0.2, OnResi: true},
		{Class: general, Bucket: 0.9},            // 压力值降到 0.55 以下才回来
		{Class: general, Bucket: 0.6, UDP: true}, // 压力值降到 0.7 以下才回来
		{Class: bulk, Bucket: 0.5},               // 压力值降到 0.25 以下才回来
		{Class: dc},
	}
	for _, f := range flows {
		r.Add(f)
	}
	if tcp, udp := r.ResiConns(); tcp != 2 || udp != 1 {
		t.Fatalf("主线上应有 2 条 TCP 连接和 1 条 UDP 流：%d、%d", tcp, udp)
	}
	for _, x := range []struct {
		to       float64
		udp      bool
		want     int
		describe string
	}{
		{1, true, 0, "压力值不变，谁也不回来"},
		{0.6, false, 0, "只数 TCP 时那条 UDP 流不算"},
		{0.6, true, 1, "普通类里桶为 0.6 的 UDP 流回来"},
		{0.5, true, 2, "普通类全部回来"},
		{0.2, false, 2, "再加上下载类，UDP 不算"},
		{0, true, 3, "弹性类全部回来；固定类和固定走备线的类不动"},
	} {
		if got := r.ReturnConns(x.to, x.udp); got != x.want {
			t.Errorf("ReturnConns(%g, %v) = %d，应为 %d（%s）", x.to, x.udp, got, x.want, x.describe)
		}
	}

	// 注销两次只减一次；备线上的流不影响主线的计数。
	r.Remove(flows[0])
	r.Remove(flows[0])
	r.Remove(flows[2])
	r.Remove(flows[4])
	if tcp, udp := r.ResiConns(); tcp != 1 || udp != 1 {
		t.Fatalf("注销后主线上应剩 1 条 TCP 连接和 1 条 UDP 流：%d、%d", tcp, udp)
	}
	for _, f := range flows {
		r.Remove(f)
	}
	if tcp, udp := r.ResiConns(); tcp != 0 || udp != 0 || r.Count() != 0 {
		t.Fatalf("全部注销后计数应归零：%d、%d、%d", tcp, udp, r.Count())
	}
}
