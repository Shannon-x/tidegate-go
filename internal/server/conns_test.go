package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tidegate/internal/config"
	"tidegate/internal/rules"
	"tidegate/internal/socks5"
)

// connEnv 是带连接数上限的测试环境：上限 20 条，按默认比例 enter 是 16 条、shed_all 是
// 18 条、overflow 是 19 条。ai.test 是允许溢出的固定类，check.test 是不允许溢出的固定类。
func connEnv(t *testing.T, mutate func(*config.Config)) *env {
	t.Helper()
	return newEnv(t, func(cfg *config.Config) {
		cfg.Classes[1].Overflow = true
		cfg.Classes = append(cfg.Classes, &config.Class{Name: "strict", Policy: "pinned", Rules: []string{"check.test"}})
		cfg.Connections = config.Connections{Limit: 20}
		if mutate != nil {
			mutate(cfg)
		}
	})
}

// hold 连到 host 并让连接一直开着，返回连接和服务端看到的来源 IP。
func (e *env) hold(host string) (net.Conn, string) {
	e.t.Helper()
	c, rep := e.connect(host, e.tcpPort)
	if rep != socks5.RepSuccess {
		e.t.Fatalf("连接 %s 被拒绝：rep=%d", host, rep)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		e.t.Fatalf("连接 %s 后没有读到来源地址：%v", host, err)
	}
	c.SetDeadline(time.Time{})
	e.t.Cleanup(func() { c.Close() })
	return c, strings.TrimSpace(line)
}

// waitConns 等这个实例在主线出口上的连接数变成 n（连接关闭后流表的注销是异步的）。
func (e *env) waitConns(n int) {
	e.t.Helper()
	var got int64
	for i := 0; i < 600; i++ {
		if got = e.srv.ownConns(); got == int64(n) && e.srv.conn.dialing.Load() == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatalf("主线出口上的连接数应为 %d，实际 %d", n, got)
}

// filler 用不允许溢出的固定类连接把主线出口占到指定的条数。
type filler struct {
	e    *env
	held []net.Conn
}

func (f *filler) to(n int) {
	f.e.t.Helper()
	for len(f.held) < n {
		c, via := f.e.hold("check.test")
		if via != resiIP {
			f.e.t.Fatalf("不允许溢出的固定类任何时候都应走主线，第 %d 条的来源是 %s", len(f.held)+1, via)
		}
		f.held = append(f.held, c)
	}
	for len(f.held) > n {
		f.held[len(f.held)-1].Close()
		f.held = f.held[:len(f.held)-1]
	}
	f.e.waitConns(n)
}

// probe 依次试四类站点各一条新连接，每条试完等它从计数里退出再试下一条。
func (f *filler) probe() [4]string {
	f.e.t.Helper()
	var got [4]string
	for i, host := range []string{"check.test", "chat.ai.test", "www.general.test", "video.test"} {
		got[i] = f.e.via(host)
		f.e.waitConns(len(f.held))
	}
	return got
}

func TestConnLimitTiers(t *testing.T) {
	e := connEnv(t, nil)
	f := &filler{e: e}
	steps := []struct {
		held  int
		level string
		want  [4]string // 不可溢出的固定类、可溢出的固定类、普通站点、下载类
	}{
		{15, "ok", [4]string{resiIP, resiIP, resiIP, resiIP}},
		{17, "enter", [4]string{resiIP, resiIP, resiIP, resiIP}}, // 这一级靠控制循环慢慢让位，数据面还不动
		{18, "shed_all", [4]string{resiIP, resiIP, dcIP, dcIP}},
		{19, "overflow", [4]string{resiIP, dcIP, dcIP, dcIP}},
		{24, "overflow", [4]string{resiIP, dcIP, dcIP, dcIP}}, // 超过上限也一样：不可溢出的仍走主线
		{17, "enter", [4]string{resiIP, resiIP, resiIP, resiIP}},
	}
	for _, st := range steps {
		f.to(st.held)
		cs := e.srv.Snapshot().Conns
		if cs.Limit != 20 || cs.TCP != int64(st.held) || cs.Total != int64(st.held) || cs.Level != st.level {
			t.Errorf("占用 %d 条时状态页应显示级别 %s：%+v", st.held, st.level, cs)
		}
		if got := f.probe(); got != st.want {
			t.Errorf("占用 %d 条：得到 %v，期望 %v", st.held, got, st.want)
		}
	}
	c := e.srv.counters()
	if c.ConnShed != 6 || c.ConnOverflow != 2 {
		t.Errorf("应记下 6 条让位的弹性连接和 2 条溢出的固定类连接：%+v", c)
	}

	// 排查命令给出的去向和实际一致。
	f.to(19)
	for _, x := range []struct {
		spec, exit string
		limited    bool
	}{
		{"check.test", "resi", false},
		{"chat.ai.test", "dc", true},
		{"www.general.test", "dc", true},
	} {
		if r := mustExplain(t, e.srv, x.spec); r.Exit != x.exit || r.ConnLimited != x.limited {
			t.Errorf("classify %s：出口 %s（conn_limited=%v），期望 %s（%v）", x.spec, r.Exit, r.ConnLimited, x.exit, x.limited)
		}
	}
	f.to(10)
	if r := mustExplain(t, e.srv, "chat.ai.test"); r.Exit != "resi" || r.ConnLimited {
		t.Errorf("连接数降下来后可溢出的固定类应回到主线：%+v", r)
	}
}

// 压力值已经把弹性类全部卸载时，连接数再高也不重复计数；备线上的连接不占主线的名额。
func TestConnLimitCountsOnlyPrimaryConnections(t *testing.T) {
	e := connEnv(t, nil)
	e.srv.setPressure(1)
	for i := 0; i < 30; i++ {
		if _, via := e.hold(fmt.Sprintf("www.s%d.test", i)); via != dcIP {
			t.Fatalf("压力为 1 时普通站点应走备线，实际 %s", via)
		}
	}
	e.waitConns(0)
	if got := e.via("chat.ai.test"); got != resiIP {
		t.Fatalf("备线上开着 30 条连接不该让固定类溢出，实际来源 %s", got)
	}
	if c := e.srv.counters(); c.ConnShed != 0 || c.ConnOverflow != 0 {
		t.Fatalf("没有连接是因为连接数改道的：%+v", c)
	}
}

func TestConnLimitDryRunOnlyObserves(t *testing.T) {
	e := connEnv(t, func(cfg *config.Config) { cfg.DryRun = true })
	f := &filler{e: e}
	f.to(19)
	if got, want := f.probe(), [4]string{resiIP, resiIP, resiIP, resiIP}; got != want {
		t.Fatalf("观察模式下不该改变任何去向：%v", got)
	}
	e.srv.tick(context.Background(), time.Now())
	st := e.srv.Snapshot()
	if st.Conns.Level != "overflow" || st.Pressure != 0 || st.ControllerPressure != 1 {
		t.Fatalf("观察模式下应照常算出级别和压力值，但不生效：级别 %s，生效 %.2f，算出 %.2f",
			st.Conns.Level, st.Pressure, st.ControllerPressure)
	}
	if c := st.Counters; c.ConnShed != 0 || c.ConnOverflow != 0 {
		t.Fatalf("观察模式下不该有改道计数：%+v", c)
	}
	if !hasEvent(e.srv, "conn-level", "overflow") {
		t.Fatalf("级别变化应记进事件：%+v", e.srv.Events())
	}
}

func hasEvent(s *Server, kind, cause string) bool {
	for _, ev := range s.Events() {
		if ev.Kind == kind && ev.Cause == cause {
			return true
		}
	}
	return false
}

// 控制循环看到连接数到了 shed_all，立刻把压力值升到 1；已经建立的大流量连接不受影响。
func TestConnLimitRaisesPressureWithoutEvicting(t *testing.T) {
	e := connEnv(t, func(cfg *config.Config) {
		cfg.Evict.MinAge = config.Duration(time.Millisecond)
		cfg.Evict.MinRateMbps = 1
	})
	c, via := e.hold("video.test")
	if via != resiIP {
		t.Fatalf("空闲时下载类应走主线，实际 %s", via)
	}
	c.Write([]byte("STREAM\n"))
	readErr := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, c)
		readErr <- err
	}()

	ctx := context.Background()
	e.srv.tick(ctx, time.Now())
	time.Sleep(300 * time.Millisecond)
	e.srv.tick(ctx, time.Now())
	if p := e.srv.Pressure(); p != 0 {
		t.Fatalf("连接数很低时压力值应为 0，实际 %.2f", p)
	}

	// 加上那条大流量连接正好 18 条。
	for i := 0; i < 17; i++ {
		if _, via := e.hold("check.test"); via != resiIP {
			t.Fatalf("固定类应走主线，实际 %s", via)
		}
	}
	e.waitConns(18)
	e.srv.tick(ctx, time.Now())
	st := e.srv.Snapshot()
	if st.Pressure != 1 || st.Cause != "conns" || st.Verdict != "congested" {
		t.Fatalf("连接数到了 shed_all，控制循环应立刻把压力值升到 1：压力 %.2f，判定 %s，原因 %s", st.Pressure, st.Verdict, st.Cause)
	}
	if !hasEvent(e.srv, "conn-level", "shed_all") || !hasEvent(e.srv, "raise", "conns") {
		t.Fatalf("应记下级别变化和上调两条事件：%+v", e.srv.Events())
	}
	time.Sleep(200 * time.Millisecond)
	e.srv.tick(ctx, time.Now())
	select {
	case err := <-readErr:
		t.Fatalf("只因为连接数多而上调时不该断开已有连接：%v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if n := e.srv.evicted.Load(); n != 0 {
		t.Fatalf("驱逐了 %d 条连接", n)
	}
	// 这条连接按速率和压力值本来是会被驱逐的，可见上面没被驱逐是因为原因是连接数。
	if n, _ := e.srv.reg.Evict(1, 1e6, 0, 100, time.Now()); n != 1 {
		t.Fatalf("对照：按带宽拥塞处理时这条连接应被驱逐，实际驱逐 %d 条", n)
	}
}

// 很多连接同时到达时，走主线的条数不能越过 shed_all：名额是先占后查的。
func TestConnLimitConcurrentArrivals(t *testing.T) {
	e := connEnv(t, nil)
	f := &filler{e: e}
	f.to(10)

	const n = 40
	vias := make([]string, n)
	conns := make([]net.Conn, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			c, err := net.DialTimeout("tcp", e.addr, 2*time.Second)
			if err != nil {
				vias[i] = "err=" + err.Error()
				return
			}
			conns[i] = c
			c.SetDeadline(time.Now().Add(5 * time.Second))
			host := fmt.Sprintf("www.c%d.test", i)
			req := append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}, host...)
			req = append(req, byte(e.tcpPort>>8), byte(e.tcpPort))
			c.Write(req)
			br := bufio.NewReader(c)
			resp := make([]byte, 12)
			if _, err := io.ReadFull(br, resp); err != nil || resp[3] != socks5.RepSuccess {
				vias[i] = fmt.Sprintf("rep=%v err=%v", resp, err)
				return
			}
			line, err := br.ReadString('\n')
			if err != nil {
				vias[i] = "err=" + err.Error()
				return
			}
			vias[i] = strings.TrimSpace(line)
		}(i)
	}
	close(start)
	wg.Wait()
	t.Cleanup(func() {
		for _, c := range conns {
			if c != nil {
				c.Close()
			}
		}
	})
	onResi, onDC := 0, 0
	for i, v := range vias {
		switch v {
		case resiIP:
			onResi++
		case dcIP:
			onDC++
		default:
			t.Fatalf("第 %d 条连接失败：%s", i, v)
		}
	}
	// 主线上已有 10 条，shed_all 是 18 条，所以最多还能进 8 条。
	if onResi > 8 || onResi == 0 || onResi+onDC != n {
		t.Fatalf("同时到达 %d 条：主线 %d 条，备线 %d 条；主线最多该进 8 条", n, onResi, onDC)
	}
	e.waitConns(10 + onResi)
	if got := e.srv.counters().ConnShed; got != int64(onDC) {
		t.Fatalf("改走备线 %d 条，计数是 %d", onDC, got)
	}
}

// 名额是先占后查的：不管多少条连接同时来抢，占到名额的不会比剩下的名额多。
func TestReserveResiNeverOvershoots(t *testing.T) {
	e := connEnv(t, nil)
	general, _ := e.srv.cls.Load().LookupTarget(rules.Target{Domain: "www.general.test", Net: rules.TCP})
	strict, _ := e.srv.cls.Load().LookupTarget(rules.Target{Domain: "check.test", Net: rules.TCP})
	if general.Name != "general" || strict.Name != "strict" {
		t.Fatalf("分类不对：%s、%s", general.Name, strict.Name)
	}
	d := &e.srv.conn.dialing
	defer d.Store(0)

	// 离 shed_all（18 条）还差 3 条，一条一条来时正好进 3 条。
	d.Store(15)
	got := 0
	for i := 0; i < 6; i++ {
		if e.srv.reserveResi(general) {
			got++
		}
	}
	if got != 3 || d.Load() != 18 {
		t.Fatalf("应正好占到 3 个名额：占到 %d 个，计数 %d", got, d.Load())
	}
	// 不可溢出的固定类不受名额限制。
	if !e.srv.reserveResi(strict) || d.Load() != 19 {
		t.Fatalf("不可溢出的固定类应总能占到名额：计数 %d", d.Load())
	}

	for round := 0; round < 300; round++ {
		d.Store(15)
		var ok atomic.Int64
		var wg sync.WaitGroup
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if e.srv.reserveResi(general) {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		if n := ok.Load(); n > 3 || d.Load() != 15+n {
			t.Fatalf("第 %d 轮：32 条同时来抢 3 个名额，占到 %d 个，计数 %d", round, n, d.Load())
		}
	}
}

func TestConnLimitUDPNotCountedByDefault(t *testing.T) {
	e := connEnv(t, nil)
	f := &filler{e: e}
	u := e.udpAssociate()
	for _, host := range []string{"check.test", "chat.ai.test", "www.general.test"} {
		if got := u.ask(host, e.udpPort, "a"); got != resiIP+"|a" {
			t.Fatalf("空闲时 %s 的 UDP 应走主线，得到 %q", host, got)
		}
	}
	if cs := e.srv.Snapshot().Conns; cs.UDP != 3 || cs.Total != 0 || cs.CountUDP {
		t.Fatalf("默认只数 TCP：UDP 流只显示、不计入总数：%+v", cs)
	}
	// TCP 连接数顶到最高一级，UDP 的新流不受影响。
	f.to(19)
	u = e.udpAssociate()
	for _, host := range []string{"chat.ai.test", "www.general.test"} {
		if got := u.ask(host, e.udpPort, "b"); got != resiIP+"|b" {
			t.Fatalf("默认不数 UDP，%s 的 UDP 新流应照常走主线，得到 %q", host, got)
		}
	}
}

func TestConnLimitCountUDP(t *testing.T) {
	e := connEnv(t, func(cfg *config.Config) { cfg.Connections.CountUDP = true })
	f := &filler{e: e}
	f.to(17)
	u := e.udpAssociate()
	if got := u.ask("check.test", e.udpPort, "a"); got != resiIP+"|a" {
		t.Fatalf("固定类的 UDP 应走主线，得到 %q", got)
	}
	// 17 条 TCP 加 1 条 UDP 流，到了 shed_all。
	if cs := e.srv.Snapshot().Conns; cs.Total != 18 || cs.UDP != 1 || cs.Level != "shed_all" {
		t.Fatalf("count_udp 打开后 UDP 流应计入总数：%+v", cs)
	}
	if got := e.via("www.general.test"); got != dcIP {
		t.Fatalf("到了 shed_all，普通站点的 TCP 新连接应走备线，实际 %s", got)
	}
	if got := u.ask("www.general.test", e.udpPort, "b"); got != dcIP+"|b" {
		t.Fatalf("到了 shed_all，普通站点的 UDP 新流也应走备线，得到 %q", got)
	}
	// 可溢出的固定类还有一个名额：第一条 UDP 流走主线，之后到了 overflow。
	if got := u.ask("chat.ai.test", e.udpPort, "c"); got != resiIP+"|c" {
		t.Fatalf("还没到 overflow，可溢出的固定类应走主线，得到 %q", got)
	}
	u2 := e.udpAssociate()
	if got := u2.ask("chat.ai.test", e.udpPort, "d"); got != dcIP+"|d" {
		t.Fatalf("到了 overflow，可溢出的固定类的 UDP 新流应走备线，得到 %q", got)
	}
	if got := u2.ask("check.test", e.udpPort, "e"); got != resiIP+"|e" {
		t.Fatalf("不可溢出的固定类任何时候都走主线，得到 %q", got)
	}
	if c := e.srv.counters(); c.ConnShed != 2 || c.ConnOverflow != 1 {
		t.Fatalf("改道计数不对：%+v", c)
	}
}

// freeAddr 找一个空闲的回环地址给管理接口用。
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// 同一台主线机器上的两个实例互相报数，合起来和上限比。
func TestConnLimitPeers(t *testing.T) {
	const token = "shared-token-0123456789"
	addrA, addrB := freeAddr(t), freeAddr(t)
	mk := func(admin, peer string) *env {
		return connEnv(t, func(cfg *config.Config) {
			cfg.Admin, cfg.AdminToken = admin, token
			cfg.Connections.Peers = []string{peer}
		})
	}
	a, b := mk(addrA, addrB), mk(addrB, addrA)
	ctx := context.Background()
	if err := a.srv.ServeAdmin(ctx, nil); err != nil {
		t.Fatal(err)
	}
	bctx, stopB := context.WithCancel(ctx)
	defer stopB()
	if err := b.srv.ServeAdmin(bctx, nil); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Second}
	now := time.Now()
	poll := func(e *env, at time.Time) { e.srv.pollPeersOnce(ctx, client, e.srv.peerToken(), at) }

	fa, fb := &filler{e: a}, &filler{e: b}
	fa.to(10)
	fb.to(7)
	poll(a, now)
	poll(b, now)
	if cs := a.srv.Snapshot().Conns; cs.TCP != 10 || cs.Peers != 7 || cs.Total != 17 || cs.Level != "enter" ||
		len(cs.PeerList) != 1 || !cs.PeerList[0].OK || cs.PeerList[0].Conns != 7 {
		t.Fatalf("A 应把 B 的 7 条算进来：%+v", cs)
	}
	if got := a.via("www.general.test"); got != resiIP {
		t.Fatalf("合计 17 条还没到 shed_all，实际来源 %s", got)
	}
	a.waitConns(10)

	// B 再多两条，合计 19 条：两边各自只有十条左右，但都该按最高一级处理。
	fb.to(9)
	poll(a, now)
	poll(b, now)
	for name, e := range map[string]*env{"A": a, "B": b} {
		if cs := e.srv.Snapshot().Conns; cs.Total != 19 || cs.Level != "overflow" {
			t.Fatalf("%s 看到的合计应为 19 条：%+v", name, cs)
		}
		if got := e.via("www.general.test"); got != dcIP {
			t.Fatalf("%s：合计到了 shed_all，普通站点应走备线，实际 %s", name, got)
		}
		if got := e.via("chat.ai.test"); got != dcIP {
			t.Fatalf("%s：合计到了 overflow，可溢出的固定类应走备线，实际 %s", name, got)
		}
		if got := e.via("check.test"); got != resiIP {
			t.Fatalf("%s：不可溢出的固定类应走主线，实际 %s", name, got)
		}
	}
	a.waitConns(10)

	// 令牌不对时查不到，也不把它算进来。
	if _, err := fetchPeerConns(ctx, client, addrB, "wrong-token-0123456789", false); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("令牌不对应得到 401：%v", err)
	}

	// B 的管理接口停了：短时间内沿用上一次的数，超过 15 秒就不再算它。
	stopB()
	for i := 0; ; i++ {
		if _, err := fetchPeerConns(ctx, client, addrB, token, false); err != nil {
			break
		}
		if i > 200 {
			t.Fatal("B 的管理接口没有停下来")
		}
		time.Sleep(5 * time.Millisecond)
	}
	poll(a, now.Add(5*time.Second))
	if cs := a.srv.Snapshot().Conns; cs.Peers != 9 || cs.PeerList[0].OK || cs.PeerList[0].Stale || cs.PeerList[0].Error == "" {
		t.Fatalf("刚查不到时应沿用上一次的 9 条：%+v", cs)
	}
	poll(a, now.Add(20*time.Second))
	if cs := a.srv.Snapshot().Conns; cs.Peers != 0 || cs.Total != 10 || !cs.PeerList[0].Stale {
		t.Fatalf("查不到超过 15 秒后不该再把它算进来：%+v", cs)
	}
	if got := a.via("www.general.test"); got != resiIP {
		t.Fatalf("不再计入 B 之后只有 10 条，普通站点应回到主线，实际 %s", got)
	}
}

// /conns 报的是这个实例自己的数，不含同组实例的，否则两个实例互相查询会越加越多。
func TestConnsEndpointReportsOwnOnly(t *testing.T) {
	admin := freeAddr(t)
	e := connEnv(t, func(cfg *config.Config) { cfg.Admin = admin })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := e.srv.ServeAdmin(ctx, nil); err != nil {
		t.Fatal(err)
	}
	(&filler{e: e}).to(5)
	e.srv.conn.peers.Store(100)
	u := e.udpAssociate()
	if got := u.ask("check.test", e.udpPort, "a"); got != resiIP+"|a" {
		t.Fatalf("得到 %q", got)
	}
	client := &http.Client{Timeout: time.Second}
	if n, err := fetchPeerConns(ctx, client, admin, "", false); err != nil || n != 5 {
		t.Fatalf("应只报自己的 5 条 TCP：%d，%v", n, err)
	}
	if n, err := fetchPeerConns(ctx, client, admin, "", true); err != nil || n != 6 {
		t.Fatalf("对方要数 UDP 时应是 5 条 TCP 加 1 条 UDP 流：%d，%v", n, err)
	}
	resp, err := client.Get("http://" + admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{"tidegate_conns 105\n", "tidegate_conns_own_tcp 5\n", "tidegate_conns_own_udp 1\n",
		"tidegate_conns_peers 100\n", "tidegate_conn_limit 20\n", "tidegate_conn_shed_total 0\n", "tidegate_conn_overflow_total 0\n"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("指标里缺少 %q", strings.TrimSpace(want))
		}
	}
}

func TestConnCountRounding(t *testing.T) {
	for _, x := range []struct {
		limit int
		ratio float64
		want  int64
	}{
		{1000, 0.95, 950}, {1000, 0.9, 900}, {1000, 0.8, 800}, {20, 0.9, 18}, {20, 0.95, 19},
		{10, 0.85, 9}, {3, 0.9, 3}, {100, 0.07, 7}, {970, 0.95, 922},
	} {
		if got := ConnCount(x.limit, x.ratio); got != x.want {
			t.Errorf("ConnCount(%d, %g) = %d，期望 %d", x.limit, x.ratio, got, x.want)
		}
	}
}
