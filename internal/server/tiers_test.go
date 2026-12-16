package server

import (
	"bufio"
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"tidegate/internal/config"
	"tidegate/internal/socks5"
)

// 五档：固定类、重要（80，不驱逐）、默认（50）、影音（30）、下载（10）。
func tierConfig(cfg *config.Config) {
	no := false
	cfg.Classes = []*config.Class{
		{Name: "pinned", Policy: "pinned", Rules: []string{"ai.test"}},
		{Name: "work", Policy: "elastic", Priority: 80, Evict: &no, Rules: []string{"work.test"}},
		{Name: "media", Policy: "elastic", Priority: 30, Rules: []string{"media.test"}},
		{Name: "bulk", Policy: "elastic", Priority: 10, Rules: []string{"bulk.test"}},
	}
	cfg.Default = &config.Class{Name: "general", Policy: "elastic"}
}

func TestPriorityTiersShedLowestFirst(t *testing.T) {
	e := newEnv(t, tierConfig)
	type row struct{ pinned, work, general, media, bulk string }
	get := func() row {
		return row{e.via("chat.ai.test"), e.via("git.work.test"), e.via("www.other.test"), e.via("tv.media.test"), e.via("dl.bulk.test")}
	}
	R, D := resiIP, dcIP
	// 每一档占压力轴的四分之一。压力到达一档的终点时，这一档全部走备线，更重要的各档还没动。
	up := []struct {
		p float64
		w row
	}{
		{0, row{R, R, R, R, R}},
		{0.25, row{R, R, R, R, D}}, // 只有最低档（下载）被卸载
		{0.5, row{R, R, R, D, D}},  // 影音跟着走
		{0.75, row{R, R, D, D, D}}, // 然后是普通浏览
		{1, row{R, D, D, D, D}},    // 最后才轮到重要类；固定类始终不动
	}
	for _, st := range up {
		e.srv.setPressure(st.p)
		if got := get(); got != st.w {
			t.Errorf("压力升到 %.2f：得到 %+v，期望 %+v", st.p, got, st.w)
		}
	}
	// 回落时顺序相反：最重要的最先回到主线。
	for i := len(up) - 1; i >= 0; i-- {
		e.srv.setPressure(up[i].p)
		if got := get(); got != up[i].w {
			t.Errorf("压力回落到 %.2f：得到 %+v，期望 %+v", up[i].p, got, up[i].w)
		}
	}

	// 状态页和 classify 里能看到优先级和卸载区间。
	e.srv.tick(context.Background(), time.Now())
	st := e.srv.Snapshot()
	byName := map[string]ClassStatus{}
	for _, c := range st.Classes {
		byName[c.Name] = c
	}
	if c := byName["work"]; c.Priority != 80 || c.Shed == nil || *c.Shed != [2]float64{0.75, 1} || c.Evict == nil || *c.Evict {
		t.Errorf("work 的状态不对：%+v", c)
	}
	if c := byName["bulk"]; c.Priority != 10 || c.Shed == nil || *c.Shed != [2]float64{0, 0.25} || c.Evict == nil || !*c.Evict {
		t.Errorf("bulk 的状态不对：%+v", c)
	}
	if c := byName["pinned"]; c.Priority != 0 || c.Shed != nil || c.Evict != nil {
		t.Errorf("固定类不应带优先级和卸载区间：%+v", c)
	}
	if r := mustExplain(t, e.srv, "git.work.test"); r.Class != "work" || r.Priority != 80 || r.ShedAt < 0.75 {
		t.Errorf("classify 结果不对：%+v", r)
	}
}

// 标了 evict: false 的类：压力升高后新连接改走备线，已经建立的大流量连接不被打断。
func TestNoEvictKeepsEstablishedConnections(t *testing.T) {
	e := newEnv(t, tierConfig)
	stream := func(host string) (*bufio.Reader, chan error, func()) {
		c, rep := e.connect(host, e.tcpPort)
		if rep != socks5.RepSuccess {
			t.Fatalf("rep=%d", rep)
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != resiIP {
			t.Fatalf("%s 空闲时应走主线，实际来源 %q", host, line)
		}
		c.Write([]byte("STREAM\n"))
		done := make(chan error, 1)
		go func() {
			_, err := io.Copy(io.Discard, br)
			done <- err
		}()
		return br, done, func() { c.Close() }
	}
	_, workDone, closeWork := stream("git.work.test")
	defer closeWork()
	_, mediaDone, closeMedia := stream("tv.media.test")
	defer closeMedia()

	classes := len(e.srv.cls.Load().Classes())
	e.srv.reg.Sample(time.Now(), classes)
	time.Sleep(300 * time.Millisecond)
	e.srv.reg.Sample(time.Now(), classes)

	e.srv.setPressure(1)
	n, _ := e.srv.reg.Evict(1, 1e6, 0, 100, time.Now())
	if n != 1 {
		t.Fatalf("应只驱逐影音类的 1 条连接，实际 %d 条", n)
	}
	select {
	case <-mediaDone:
	case <-time.After(3 * time.Second):
		t.Fatal("影音类的连接没有被断开")
	}
	select {
	case err := <-workDone:
		t.Fatalf("重要类的连接不应被断开：%v", err)
	case <-time.After(300 * time.Millisecond):
	}
	// 重要类的新连接在压力为 1 时走备线。
	if got := e.via("git.work.test"); got != dcIP {
		t.Errorf("重要类的新连接应走备线，实际 %s", got)
	}
}

// 主线出口按属组创建套接字时，TCP、域名解析、UDP 都照常工作。
func TestGIDExitEndToEnd(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("需要 root（CAP_SETGID）")
	}
	e := newEnv(t, func(cfg *config.Config) {
		cfg.Exits["resi"].GID = "54321"
	})
	if got := e.via("chat.ai.test"); got != resiIP {
		t.Fatalf("固定类应走主线，得到 %s", got)
	}
	if got := e.via("127.0.0.1"); got != resiIP {
		t.Fatalf("IP 目标应走主线，得到 %s", got)
	}
	e.srv.setPressure(1)
	if got := e.via("www.other.test"); got != dcIP {
		t.Fatalf("压力为 1 时普通类应走备线，得到 %s", got)
	}
	u := e.udpAssociate()
	if got := u.ask("chat.ai.test", e.udpPort, "a"); got != resiIP+"|a" {
		t.Errorf("固定类 UDP 应走主线，得到 %q", got)
	}
	// 回显 1 MB，确认转发路径在这种套接字上也完整。
	c, rep := e.connect("chat.ai.test", e.tcpPort)
	if rep != socks5.RepSuccess {
		t.Fatalf("rep=%d", rep)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	br.ReadString('\n')
	c.Write([]byte("ECHO\n"))
	payload := []byte(strings.Repeat("0123456789abcdef", 65536))
	go c.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil || string(got) != string(payload) {
		t.Fatalf("回显不一致：%v", err)
	}
}
