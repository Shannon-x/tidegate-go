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
