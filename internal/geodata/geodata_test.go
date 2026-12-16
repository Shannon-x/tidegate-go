package geodata

import (
	"net/netip"
	"reflect"
	"testing"

	"tidegate/internal/testutil"
)

func sampleSites() []byte {
	return testutil.BuildGeoSite([]testutil.GeoCategory{
		{Name: "NETFLIX", Domains: []testutil.GeoDomain{
			{Type: 2, Value: "netflix.com"},
			{Type: 3, Value: "fast.com"},
			{Type: 0, Value: "nflx"},
			{Type: 1, Value: `^nf[0-9]+\.example$`},
		}},
		{Name: "google", Domains: []testutil.GeoDomain{
			{Type: 2, Value: "google.com"},
			{Type: 2, Value: "google.cn", Attrs: []string{"cn"}},
			{Type: 2, Value: "doubleclick.net", Attrs: []string{"ads", "CN"}},
		}},
	})
}

func collect(t *testing.T, s *Sites, name string) []Domain {
	t.Helper()
	var out []Domain
	err := s.Each(name, func(d *Domain) error {
		out = append(out, Domain{d.Type, d.Value, append([]string(nil), d.Attrs...)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSites(t *testing.T) {
	s, err := ParseSites(sampleSites())
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Names(); !reflect.DeepEqual(got, []string{"google", "netflix"}) {
		t.Fatalf("names = %v", got)
	}
	// 分类名不区分大小写。
	if n, ok := s.Count("Netflix"); !ok || n != 4 {
		t.Fatalf("count = %d, %v", n, ok)
	}
	if _, ok := s.Count("nope"); ok {
		t.Fatal("不存在的分类不应该命中")
	}
	got := collect(t, s, "netflix")
	want := []Domain{
		{Suffix, "netflix.com", nil},
		{Full, "fast.com", nil},
		{Keyword, "nflx", nil}, // 类型 0 在文件里没有 type 字段
		{Regexp, `^nf[0-9]+\.example$`, nil},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("netflix = %#v", got)
	}
	g := collect(t, s, "google")
	if len(g) != 3 || g[0].Attrs != nil || !g[1].HasAttr("cn") || !g[2].HasAttr("ads") || !g[2].HasAttr("cn") || g[2].HasAttr("x") {
		t.Fatalf("google = %#v", g)
	}
	if err := s.Each("nope", func(*Domain) error { return nil }); err == nil {
		t.Fatal("不存在的分类应该报错")
	}
}

func TestIPs(t *testing.T) {
	data := testutil.BuildGeoIP([]testutil.GeoIPCategory{
		{Name: "TELEGRAM", CIDRs: []string{"91.108.4.0/22", "2001:67c:4e8::/48", "149.154.167.99/32"}},
		{Name: "private", CIDRs: []string{"10.0.0.0/8"}},
	})
	g, err := ParseIPs(data)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := g.Count("telegram"); !ok || n != 3 {
		t.Fatalf("count = %d, %v", n, ok)
	}
	var got []string
	if err := g.Each("Telegram", func(p netip.Prefix) error { got = append(got, p.String()); return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"91.108.4.0/22", "2001:67c:4e8::/48", "149.154.167.99/32"}) {
		t.Fatalf("prefixes = %v", got)
	}
}

func TestCorrupt(t *testing.T) {
	good := sampleSites()
	// 任意位置截断都只能报错或得到部分结果，不能越界。
	for n := 0; n < len(good); n++ {
		s, err := ParseSites(good[:n])
		if err != nil {
			continue
		}
		for _, name := range s.Names() {
			s.Each(name, func(*Domain) error { return nil })
		}
	}
	if _, err := ParseSites(nil); err == nil {
		t.Fatal("空文件应该报错")
	}
	if _, err := ParseSites([]byte("this is not a geosite file at all")); err == nil {
		t.Fatal("随便一段文本不应该被当成数据文件")
	}
	// 长度字段声称的内容比实际多。
	if _, err := ParseSites([]byte{0x0a, 0xff, 0xff, 0xff, 0x7f, 0x01}); err == nil {
		t.Fatal("超长的长度字段应该报错")
	}
	// 地址长度不对的 CIDR。
	bad := []byte{0x0a, 0x0b, 0x0a, 0x01, 'x', 0x12, 0x06, 0x0a, 0x02, 1, 2, 0x10, 0x08}
	g, err := ParseIPs(bad)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Each("x", func(netip.Prefix) error { return nil }); err == nil {
		t.Fatal("两个字节的地址应该报错")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(sampleSites())
	f.Add(testutil.BuildGeoIP([]testutil.GeoIPCategory{{Name: "a", CIDRs: []string{"1.2.3.0/24", "::1/128"}}}))
	f.Add([]byte{0x0a, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		if s, err := ParseSites(data); err == nil {
			for _, name := range s.Names() {
				s.Each(name, func(*Domain) error { return nil })
			}
		}
		if g, err := ParseIPs(data); err == nil {
			for _, name := range g.Names() {
				g.Each(name, func(netip.Prefix) error { return nil })
			}
		}
	})
}
