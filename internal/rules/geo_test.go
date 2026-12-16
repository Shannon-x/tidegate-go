package rules

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"tidegate/internal/config"
	"tidegate/internal/testutil"
)

// geoFixture 写出一份小的 geosite.dat 和 geoip.dat，结构仿照真实数据：
// 服务分类（netflix、youtube）被大类（category-entertainment、geolocation-!cn）整份包含。
func geoFixture(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	netflix := []testutil.GeoDomain{
		{Type: 2, Value: "netflix.com"},
		{Type: 2, Value: "nflxvideo.net"},
		{Type: 3, Value: "fast.com"},
		{Type: 0, Value: "nflxso"},
	}
	youtube := []testutil.GeoDomain{
		{Type: 2, Value: "youtube.com"},
		{Type: 2, Value: "googlevideo.com"},
		{Type: 1, Value: `^yt[0-9]+\.ggpht\.example$`},
	}
	google := append([]testutil.GeoDomain{
		{Type: 2, Value: "google.com"},
		{Type: 2, Value: "gstatic.com"},
		{Type: 2, Value: "google.cn", Attrs: []string{"cn"}},
		{Type: 2, Value: "doubleclick.net", Attrs: []string{"ads"}},
	}, youtube...)
	loose := []testutil.GeoDomain{
		{Type: 2, Value: "some-video-site.example"},
		{Type: 1, Value: `(unclosed`}, // Go 编译不了的正则：跳过并提示，不影响其他规则
	}
	entertainment := append(append(append([]testutil.GeoDomain{}, netflix...), youtube...), loose...)
	all := append(append([]testutil.GeoDomain{}, google...), entertainment...)
	site := testutil.BuildGeoSite([]testutil.GeoCategory{
		{Name: "netflix", Domains: netflix},
		{Name: "youtube", Domains: youtube},
		{Name: "google", Domains: google},
		{Name: "category-entertainment", Domains: entertainment},
		{Name: "geolocation-!cn", Domains: all},
	})
	ip := testutil.BuildGeoIP([]testutil.GeoIPCategory{
		{Name: "telegram", CIDRs: []string{"91.108.4.0/22", "2001:67c:4e8::/48"}},
		{Name: "netflix", CIDRs: []string{"45.57.0.0/17"}},
	})
	write(t, dir, "geosite.dat", string(site))
	write(t, dir, "geoip.dat", string(ip))
	return dir
}

func geoConfig(dir string, classes ...*config.Class) *config.Config {
	cfg := &config.Config{
		RulesDir: dir,
		GeoData:  config.GeoData{GeoSite: filepath.Join(dir, "geosite.dat"), GeoIP: filepath.Join(dir, "geoip.dat")},
		Exits:    map[string]*config.Exit{"resi": {}, "dc": {}},
		Classes:  classes,
	}
	cfg.ApplyDefaults()
	return cfg
}

func TestGeoSiteRules(t *testing.T) {
	dir := geoFixture(t)
	write(t, dir, "my-list", "# tidegate:curated\ngeosite:netflix\nexample-extra.com\n")
	cfg := geoConfig(dir,
		&config.Class{Name: "social", Policy: "pinned", Rules: []string{"geoip:telegram"}},
		&config.Class{Name: "stream", Policy: "elastic", Priority: 20, Lists: []string{"my-list"}},
		&config.Class{Name: "video", Policy: "elastic", Priority: 20, Rules: []string{"GeoSite:YouTube"}},
		&config.Class{Name: "search", Policy: "elastic", Priority: 80, Rules: []string{"geosite:google@!cn@!ads"}},
		&config.Class{Name: "cn", Policy: "datacenter", Rules: []string{"geosite:google@cn"}},
		&config.Class{Name: "media", Policy: "elastic", Priority: 20, Rules: []string{"geosite:category-entertainment"}},
	)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cf, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		domain, ip  string
		class, site string
	}{
		// 列表文件里的 geosite: 与内联规则里的效果一样，分组是包含该规则的最小分类。
		{"www.netflix.com", "", "stream", "list:netflix"},
		{"fast.com", "", "stream", "list:netflix"},
		{"x.fast.com", "", "general", "fast.com"}, // full 规则不含子域名
		{"assets.nflxso.net", "", "stream", "list:netflix"},
		{"example-extra.com", "", "stream", "example-extra.com"},
		// youtube 既在 youtube 里也在 google 里：最小的是 youtube，页面和视频同组。
		{"www.youtube.com", "", "video", "list:youtube"},
		{"r3.googlevideo.com", "", "video", "list:youtube"},
		{"yt3.ggpht.example", "", "video", "list:youtube"},
		// 属性筛选。
		{"mail.google.com", "", "search", "list:google"},
		{"www.google.cn", "", "cn", "list:google"},
		{"ad.doubleclick.net", "", "general", "doubleclick.net"},
		// 只出现在大类里的域名没有分组，按可注册域名处理。
		{"cdn.some-video-site.example", "", "media", "some-video-site.example"},
		// geoip 只看目标 IP。
		{"", "91.108.5.9", "social", "91.108.5.9"},
		{"", "2001:67c:4e8::1", "social", "2001:67c:4e8::1"},
		{"", "45.57.1.1", "general", "45.57.1.1"},
		{"unknown.example", "91.108.5.9", "social", "example"},
	}
	for _, c := range cases {
		var ip netip.Addr
		if c.ip != "" {
			ip = netip.MustParseAddr(c.ip)
		}
		cl, site := cf.Lookup(c.domain, ip)
		wantSite := c.site
		if c.domain == "unknown.example" {
			wantSite = SiteKey(c.domain, ip)
		}
		if cl.Name != c.class || site != wantSite {
			t.Errorf("Lookup(%q, %q) = %s, %s；应为 %s, %s", c.domain, c.ip, cl.Name, site, c.class, wantSite)
		}
	}
	// 无法编译的正则被跳过并给出提示。
	if w := cf.Warnings(); len(w) != 1 || !strings.Contains(w[0], "1 条正则") {
		t.Errorf("warnings = %v", w)
	}
}

func TestGeoExclude(t *testing.T) {
	dir := geoFixture(t)
	cfg := geoConfig(dir,
		// 整个 google 都重要，但其中的 youtube 不算；45.57.0.0/17 里排除一小段。
		&config.Class{Name: "important", Policy: "elastic", Priority: 90,
			Rules: []string{"geosite:google", "exclude:geosite:youtube", "geoip:netflix", "exclude:ip:45.57.3.0/24"}},
	)
	cf, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for d, want := range map[string]string{
		"www.google.com": "important", "www.youtube.com": "general", "r1.googlevideo.com": "general",
	} {
		if cl, _ := cf.Lookup(d, netip.Addr{}); cl.Name != want {
			t.Errorf("%s -> %s，应为 %s", d, cl.Name, want)
		}
	}
	for ip, want := range map[string]string{"45.57.1.1": "important", "45.57.3.9": "general"} {
		if cl, _ := cf.Lookup("", netip.MustParseAddr(ip)); cl.Name != want {
			t.Errorf("%s -> %s，应为 %s", ip, cl.Name, want)
		}
	}
}

func TestGeoErrors(t *testing.T) {
	dir := geoFixture(t)
	build := func(mod func(*config.Config), rules ...string) error {
		cfg := geoConfig(dir, &config.Class{Name: "x", Policy: "elastic", Rules: rules})
		if mod != nil {
			mod(cfg)
		}
		_, err := Build(cfg)
		return err
	}
	for name, tc := range map[string]struct {
		mod   func(*config.Config)
		rule  string
		wants string
	}{
		"未知分类":       {nil, "geosite:no-such-category", "没有分类"},
		"未知 geoip":   {nil, "geoip:nowhere", "没有分类"},
		"属性筛空":       {nil, "geosite:netflix@cn", "没有任何规则"},
		"属性写法":       {nil, "geosite:google@", "属性写法"},
		"缺分类名":       {nil, "geosite:", "缺少"},
		"没配 geosite": {func(c *config.Config) { c.GeoData.GeoSite = "" }, "geosite:netflix", "geodata.geosite"},
		"没配 geoip":   {func(c *config.Config) { c.GeoData.GeoIP = "" }, "geoip:telegram", "geodata.geoip"},
		"文件不存在":      {func(c *config.Config) { c.GeoData.GeoSite = filepath.Join(dir, "missing.dat") }, "geosite:netflix", "missing.dat"},
		"前缀拼错":       {nil, "geosit:netflix", "无法识别"},
	} {
		err := build(tc.mod, tc.rule)
		if err == nil || !strings.Contains(err.Error(), tc.wants) {
			t.Errorf("%s：err = %v，应包含 %q", name, err, tc.wants)
		}
	}
	// 损坏的数据文件：报错而不是崩溃。
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), []byte{0x0a, 0x7f, 0x01}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := build(nil, "geosite:netflix"); err == nil {
		t.Error("损坏的 geosite.dat 应该报错")
	}
	// 不引用 geo 数据的配置不需要这两个文件。
	if err := build(func(c *config.Config) { c.GeoData = config.GeoData{} }, "example.com"); err != nil {
		t.Errorf("不用 geo 数据时不应该读取文件：%v", err)
	}
}

// 用真实的 geosite.dat 检查示例里用到的分类都存在、分组合理。没有文件时跳过。
func TestGeoRealData(t *testing.T) {
	path := os.Getenv("TIDEGATE_GEOSITE")
	if path == "" {
		t.Skip("设置 TIDEGATE_GEOSITE=/path/geosite.dat 后运行")
	}
	cfg := &config.Config{
		GeoData: config.GeoData{GeoSite: path},
		Exits:   map[string]*config.Exit{"resi": {}, "dc": {}},
		Classes: []*config.Class{
			{Name: "ai", Policy: "pinned", Rules: []string{"geosite:category-ai-!cn"}},
			{Name: "media", Policy: "elastic", Rules: []string{"geosite:category-entertainment", "geosite:youtube"}},
			{Name: "big", Policy: "elastic", Rules: []string{"geosite:geolocation-!cn"}},
		},
	}
	cfg.ApplyDefaults()
	cf, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for d, want := range map[string][2]string{
		"chatgpt.com":          {"ai", "list:openai"},
		"claude.ai":            {"ai", "list:anthropic"},
		"www.netflix.com":      {"media", "list:netflix"},
		"www.youtube.com":      {"media", "list:youtube"},
		"r1.googlevideo.com":   {"media", "list:youtube"},
		"mail.google.com":      {"big", "list:google"},
		"github.com":           {"big", "list:github"},
		"web.whatsapp.com":     {"big", "list:whatsapp"},
		"unknown-site.example": {"general", "unknown-site.example"},
	} {
		cl, site := cf.Lookup(d, netip.Addr{})
		if cl.Name != want[0] || site != want[1] {
			t.Errorf("%s -> %s, %s；应为 %s, %s", d, cl.Name, site, want[0], want[1])
		}
	}
	t.Logf("warnings: %v", cf.Warnings())
}

func BenchmarkGeoBuild(b *testing.B) {
	path := os.Getenv("TIDEGATE_GEOSITE")
	if path == "" {
		b.Skip("设置 TIDEGATE_GEOSITE=/path/geosite.dat 后运行")
	}
	cfg := &config.Config{
		GeoData: config.GeoData{GeoSite: path},
		Exits:   map[string]*config.Exit{"resi": {}, "dc": {}},
		Classes: []*config.Class{
			{Name: "ai", Policy: "pinned", Rules: []string{"geosite:category-ai-!cn"}},
			{Name: "media", Policy: "elastic", Rules: []string{"geosite:category-entertainment", "geosite:youtube"}},
		},
	}
	cfg.ApplyDefaults()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := Build(cfg); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRequiredLiterals(t *testing.T) {
	for pattern, want := range map[string][2]string{
		`(^|\.)18j[efg]\.life$`:                               {".life", ""},
		`(^|\.)18jmttios[0-9]{2}\.com$`:                       {".com", "18jmttios"},
		`(^|\.)apiproxy-website-nlb-prod-.+\.amazonaws\.com$`: {".amazonaws.com", "apiproxy-website-nlb-prod-"},
		`^[0-9]+vod-adaptive\.akamaized\.net$`:                {"vod-adaptive.akamaized.net", ""},
		`^api\d+\.example\.org$`:                              {".example.org", ""},
		`^hses[1-7]?\.akamaized\.net$`:                        {".akamaized.net", ""},
		`^x\.com\z`:                                           {"x.com", ""},
		`\.googlevideo\.com`:                                  {"", ""}, // 整个正则只是一段字面量，不是连接
		`^cdn\d-epicgames-\d+\.file`:                          {"", "-epicgames-"},
		// 以下情况不能预筛。
		`foo|bar\.com$`:         {"", ""}, // 顶层有“或”，字面量只属于其中一支
		`^(a\.com|b\.net)$`:     {"", ""},
		`^x\.co[a-z]$`:          {"", "x.co"},
		`^x\.com?$`:             {"", "x.co"}, // 结尾的 m 是可选的
		`(?i)^x\.Example\.COM$`: {"", ""},     // 不区分大小写
		`(unclosed`:             {"", ""},
	} {
		suffix, need := requiredLiterals(pattern)
		if suffix != want[0] || need != want[1] {
			t.Errorf("requiredLiterals(%q) = %q, %q；应为 %q, %q", pattern, suffix, need, want[0], want[1])
		}
	}
	// 预筛不能改变匹配结果：带预筛和直接跑正则的结论必须一致。
	patterns := []string{
		`(^|\.)18j[efg]\.life$`, `^[0-9]+vod-adaptive\.akamaized\.net$`, `foo|bar\.com$`,
		`^x\.com?$`, `(?i)^x\.Example\.COM$`, `^hses[1-7]?\.akamaized\.net$`, `\.cn$`, `^a.*z$`,
		`(^|\.)18jmttios[0-9]{2}\.com$`, `^cdn\d-epicgames-\d+\.file`, `^x\.co[a-z]$`, `\.googlevideo\.com`,
	}
	domains := []string{
		"18je.life", "a.18jg.life", "18jx.life", "x18je.life", "12vod-adaptive.akamaized.net",
		"vod-adaptive.akamaized.net", "foo.example", "x.bar.com", "bar.com.cn", "x.com", "x.co", "x.example.com",
		"hses.akamaized.net", "hses3.akamaized.net", "hses9.akamaized.net", "abcz", "a.z", "life", "",
		"18jmttios07.com", "a.18jmttios99.com", "18jmttios7.com", "18jmttiosxx.net", "cdn1-epicgames-22.file.myqcloud.com",
		"cdn-epicgames-22.file", "x.cob", "x.co1", "r1.googlevideo.com", "googlevideo.com", "x.googlevideo.com.evil",
	}
	for _, p := range patterns {
		set := NewSet()
		if err := set.AddRule("regexp:" + p); err != nil {
			t.Fatal(err)
		}
		re := regexp.MustCompile(p)
		for _, d := range domains {
			if d == "" {
				continue
			}
			if got, want := set.MatchDomain(d), re.MatchString(d); got != want {
				t.Errorf("正则 %q 域名 %q：预筛后 %v，直接匹配 %v", p, d, got, want)
			}
		}
	}
}
