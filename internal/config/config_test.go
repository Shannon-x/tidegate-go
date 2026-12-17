package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func load(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

const base = `
exits:
  resi: {gid: tunnel1, stats_interface: wgt1}
  dc: {local_addr: 10.90.0.1}
`

func sheds(c *Config) map[string][]float64 {
	out := map[string][]float64{}
	for _, cl := range append(append([]*Class{}, c.Classes...), c.Default) {
		if cl.Policy == PolicyElastic {
			out[cl.Name] = cl.Shed
		}
	}
	return out
}

func TestPriorityTiers(t *testing.T) {
	c, err := load(t, base+`
classes:
  - {name: ai, policy: pinned, rules: [openai.com]}
  - {name: work, policy: elastic, priority: 80, evict: false, rules: [github.com]}
  - {name: media, policy: elastic, priority: 30, rules: [netflix.com]}
  - {name: video, policy: elastic, priority: 30, rules: [youtube.com]}
  - {name: bulk, policy: elastic, priority: 10, rules: [steam.example]}
`)
	if err != nil {
		t.Fatal(err)
	}
	// 四档：10、30、50（默认类）、80，各占压力轴的四分之一；同一档共用一段。
	want := map[string][]float64{
		"bulk": {0, 0.25}, "media": {0.25, 0.5}, "video": {0.25, 0.5}, "general": {0.5, 0.75}, "work": {0.75, 1},
	}
	if got := sheds(c); !reflect.DeepEqual(got, want) {
		t.Fatalf("sheds = %v，应为 %v", got, want)
	}
	if c.Default.Priority != DefaultPriority {
		t.Errorf("默认类的优先级 = %d", c.Default.Priority)
	}
	if Bool(c.Classes[1].Evict, true) || !Bool(c.Classes[2].Evict, true) {
		t.Error("evict 没有按配置读取")
	}
	if c.Exits["resi"].GID != "tunnel1" || c.Exits["resi"].StatsInterface != "wgt1" {
		t.Errorf("出口配置读取有误：%+v", c.Exits["resi"])
	}
}

func TestShedCompat(t *testing.T) {
	// 没写 priority 也没写 shed：和以前一样，整个 [0, 1]。
	c, err := load(t, base+`
classes:
  - {name: bulk, policy: elastic, rules: [netflix.com]}
`)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sheds(c), map[string][]float64{"bulk": {0, 1}, "general": {0, 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("sheds = %v，应为 %v", got, want)
	}

	// 写了 shed 的以 shed 为准，其余的按优先级分。
	c, err = load(t, base+`
classes:
  - {name: bulk, policy: elastic, shed: [0, 0.4], rules: [netflix.com]}
  - {name: work, policy: elastic, priority: 90, rules: [github.com]}
default: {name: general, policy: elastic}
`)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]float64{"bulk": {0, 0.4}, "general": {0, 0.5}, "work": {0.5, 1}}
	if got := sheds(c); !reflect.DeepEqual(got, want) {
		t.Fatalf("sheds = %v，应为 %v", got, want)
	}
	if c.Classes[0].ShedAuto || !c.Classes[1].ShedAuto {
		t.Error("ShedAuto 标记有误")
	}
}

func TestValidateNew(t *testing.T) {
	for name, tc := range map[string]struct{ body, wants string }{
		"优先级越界":  {base + "classes:\n  - {name: a, policy: elastic, priority: 101, rules: [a.com]}\n", "priority"},
		"优先级为负":  {base + "classes:\n  - {name: a, policy: elastic, priority: -1, rules: [a.com]}\n", "priority"},
		"网卡名过长":  {"exits:\n  resi: {stats_interface: averyveryverylongname}\n  dc: {}\n", "网卡名"},
		"网卡名带路径": {"exits:\n  resi: {stats_interface: ../../etc}\n  dc: {}\n", "网卡名"},
		"未知字段":   {base + "geodata: {geosit: /x}\n", "geosit"},
	} {
		_, err := load(t, tc.body)
		if err == nil || !strings.Contains(err.Error(), tc.wants) {
			t.Errorf("%s：err = %v，应包含 %q", name, err, tc.wants)
		}
	}
	// geodata 的相对路径相对于配置文件所在目录。
	c, err := load(t, base+"geodata: {geosite: geosite.dat, geoip: /abs/geoip.dat}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(c.GeoData.GeoSite) || filepath.Base(c.GeoData.GeoSite) != "geosite.dat" || c.GeoData.GeoIP != "/abs/geoip.dat" {
		t.Errorf("geodata = %+v", c.GeoData)
	}
}

// 0.4.0 新增的校验：会让流量悄悄走错出口的配置直接拒绝。
func TestValidateLeakGuards(t *testing.T) {
	bad := map[string]struct{ body, wants string }{
		"源地址引流又开着 IPv6": {
			"exits:\n  resi: {local_addr: 10.60.0.25, ipv6: true}\n  dc: {}\n", "local_addr6"},
		"只有 IPv6 源地址": {
			"exits:\n  resi: {local_addr6: '2001:db8::25', ipv6: true}\n  dc: {}\n", "local_addr"},
		"local_addr 写成了 IPv6": {
			"exits:\n  resi: {local_addr: '2001:db8::25'}\n  dc: {}\n", "IPv4"},
		"local_addr6 写成了 IPv4": {
			"exits:\n  resi: {local_addr: 10.60.0.25, local_addr6: 10.60.0.26, ipv6: true}\n  dc: {}\n", "IPv6"},
		"写了 local_addr6 没开 ipv6": {
			"exits:\n  resi: {local_addr: 10.60.0.25, local_addr6: '2001:db8::25'}\n  dc: {}\n", "ipv6"},
		"route_mark 没有 expect_interface": {
			"exits:\n  resi: {gid: tunnel1, route_mark: 0x101}\n  dc: {}\n", "expect_interface"},
		"按属组引流核对去向缺标记": {
			"exits:\n  resi: {gid: tunnel1, expect_interface: wgt1}\n  dc: {}\n", "route_mark"},
		"核对的网卡和绑定的网卡不同": {
			"exits:\n  resi: {bind_interface: wgt1, expect_interface: wgt2}\n  dc: {}\n", "expect_interface"},
		"核对的网卡名不合法": {
			"exits:\n  resi: {local_addr: 10.60.0.25, expect_interface: ../x}\n  dc: {}\n", "网卡名"},
		"管理接口对外又没有令牌": {
			base + "admin: 0.0.0.0:9090\n", "admin_token"},
		"管理接口监听内网地址又没有令牌": {
			base + "admin: 10.90.0.1:9090\n", "admin_token"},
		"令牌太短": {
			base + "admin: 127.0.0.1:9090\nadmin_token: short\n", "admin_token"},
		"令牌带空白": {
			base + "admin: 127.0.0.1:9090\nadmin_token: 'abcdefgh ijklmnopq'\n", "admin_token"},
	}
	for name, tc := range bad {
		_, err := load(t, tc.body)
		if err == nil || !strings.Contains(err.Error(), tc.wants) {
			t.Errorf("%s：err = %v，应包含 %q", name, err, tc.wants)
		}
	}
	good := map[string]string{
		"源地址引流不开 IPv6":   "exits:\n  resi: {local_addr: 10.60.0.25, expect_interface: wgt3}\n  dc: {}\n",
		"两个地址族都有源地址":     "exits:\n  resi: {local_addr: 10.60.0.25, local_addr6: '2001:db8::25', ipv6: true}\n  dc: {}\n",
		"另有引流方式时可以只写一个":  "exits:\n  resi: {local_addr: 10.60.0.25, fwmark: 0x101, ipv6: true}\n  dc: {}\n",
		"按属组引流带标记核对":     "exits:\n  resi: {gid: tunnel1, expect_interface: wgt1, route_mark: 0x101}\n  dc: {}\n",
		"绑定网卡同时写同一块核对网卡": "exits:\n  resi: {bind_interface: wgt1, expect_interface: wgt1}\n  dc: {}\n",
		"备线出口也可以核对":      "exits:\n  resi: {bind_interface: wgt1}\n  dc: {expect_interface: eth0}\n",
		"管理接口在回环上可以不设令牌": base + "admin: 127.0.0.1:9090\n",
		"管理接口在 IPv6 回环上": base + "admin: '[::1]:9090'\n",
		"管理接口对外并设了令牌":    base + "admin: 0.0.0.0:9090\nadmin_token: 0123456789abcdef\n",
	}
	for name, body := range good {
		if _, err := load(t, body); err != nil {
			t.Errorf("%s：不应报错：%v", name, err)
		}
	}
}

// 连接数上限的配置：默认比例、各项校验。
func TestConnections(t *testing.T) {
	c, err := load(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if n := c.Connections; n.Limit != 0 || n.Enter != 0.80 || n.Exit != 0.65 || n.ShedAll != 0.90 || n.Overflow != 0.95 || n.CountUDP {
		t.Errorf("没写 connections 时应是不设上限加默认比例：%+v", n)
	}
	c, err = load(t, base+`
admin: 127.0.0.1:9090
connections:
  limit: 1000
  enter: 0.7
  exit: 0.5
  count_udp: true
  peers: ["127.0.0.1:9091", "[::1]:9092"]
  peer_token: 0123456789abcdef
classes:
  - {name: ai, policy: pinned, overflow: true, rules: [openai.com]}
  - {name: verify, policy: pinned, rules: [example.com]}
`)
	if err != nil {
		t.Fatal(err)
	}
	if n := c.Connections; n.Limit != 1000 || n.Enter != 0.7 || n.Exit != 0.5 || n.ShedAll != 0.90 || n.Overflow != 0.95 ||
		!n.CountUDP || len(n.Peers) != 2 || n.PeerToken != "0123456789abcdef" {
		t.Errorf("connections = %+v", n)
	}
	if !c.Classes[0].Overflow || c.Classes[1].Overflow {
		t.Error("overflow 没有按配置读取")
	}

	bad := map[string]struct{ body, wants string }{
		"上限为负":                 {base + "connections: {limit: -1}\n", "limit"},
		"exit 不低于 enter":       {base + "connections: {limit: 100, enter: 0.6, exit: 0.6}\n", "exit < enter"},
		"shed_all 低于 enter":    {base + "connections: {limit: 100, enter: 0.95}\n", "enter <= shed_all"},
		"overflow 低于 shed_all": {base + "connections: {limit: 100, shed_all: 0.97}\n", "shed_all <= overflow"},
		"比例超过 1":               {base + "connections: {limit: 100, overflow: 1.2}\n", "overflow <= 1"},
		"比例为负":                 {base + "connections: {limit: 100, exit: -0.1}\n", "0 < exit"},
		"没设上限却写了比例也要合理":        {base + "connections: {enter: 0.5, exit: 0.9}\n", "exit < enter"},
		"peers 缺端口":            {base + "connections: {limit: 100, peers: [127.0.0.1]}\n", "host:port"},
		"peers 写了自己": {
			base + "admin: 127.0.0.1:9090\nconnections: {limit: 100, peers: ['127.0.0.1:9090']}\n", "自己"},
		"写了 peers 没设上限":  {base + "connections: {peers: ['127.0.0.1:9091']}\n", "connections.limit"},
		"peer_token 带空白": {base + "connections: {limit: 100, peer_token: 'abc def'}\n", "peer_token"},
		"弹性类写了 overflow": {
			base + "classes:\n  - {name: a, policy: elastic, overflow: true, rules: [a.com]}\n", "overflow"},
		"固定走备线的类写了 overflow": {
			base + "classes:\n  - {name: a, policy: datacenter, overflow: true, rules: [a.com]}\n", "overflow"},
		"字段写错": {base + "connections: {limt: 100}\n", "limt"},
	}
	for name, tc := range bad {
		_, err := load(t, tc.body)
		if err == nil || !strings.Contains(err.Error(), tc.wants) {
			t.Errorf("%s：err = %v，应包含 %q", name, err, tc.wants)
		}
	}
	good := map[string]string{
		"只设上限":                   base + "connections: {limit: 1000}\n",
		"三级合成一级":                 base + "connections: {limit: 1000, enter: 0.9, shed_all: 0.9, overflow: 0.9}\n",
		"overflow 设为 1 等于不留余量":   base + "connections: {limit: 1000, overflow: 1}\n",
		"没设上限时固定类可以先写上 overflow": base + "classes:\n  - {name: ai, policy: pinned, overflow: true, rules: [openai.com]}\n",
	}
	for name, body := range good {
		if _, err := load(t, body); err != nil {
			t.Errorf("%s：不应报错：%v", name, err)
		}
	}
}
