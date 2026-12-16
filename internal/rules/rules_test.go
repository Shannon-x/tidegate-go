package rules

import (
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"tidegate/internal/config"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSetMatching(t *testing.T) {
	s := NewSet()
	for _, r := range []string{
		"openai.com", "domain:Anthropic.com", "full:gemini.google.com",
		"keyword:chatgpt", `regexp:^api\d+\.example\.org$`,
		"ip:91.108.4.0/22", "149.154.160.0/20", "2001:b28:f23d::/48", "8.8.4.4",
	} {
		if err := s.AddRule(r); err != nil {
			t.Fatalf("AddRule(%q): %v", r, err)
		}
	}
	domains := map[string]bool{
		"openai.com": true, "api.openai.com": true, "a.b.openai.com": true,
		"notopenai.com": false, "openai.com.evil.net": false,
		"anthropic.com": true, "console.anthropic.com": true,
		"gemini.google.com": true, "x.gemini.google.com": false, "google.com": false,
		"cdn.chatgpt-static.net": true,
		"api12.example.org":      true, "api.example.org": false,
		"": false,
	}
	for d, want := range domains {
		if got := s.MatchDomain(NormalizeDomain(d)); got != want {
			t.Errorf("MatchDomain(%q) = %v, want %v", d, got, want)
		}
	}
	ips := map[string]bool{
		"91.108.5.1": true, "91.108.8.1": false, "149.154.175.50": true, "149.154.176.1": false,
		"2001:b28:f23d:1::a": true, "2001:b28:f23e::1": false, "8.8.4.4": true, "8.8.8.8": false,
		"::ffff:91.108.5.1": true,
	}
	for ip, want := range ips {
		if got := s.MatchIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("MatchIP(%s) = %v, want %v", ip, got, want)
		}
	}
	if !s.MatchDomain(NormalizeDomain("API.OpenAI.com.")) {
		t.Error("大小写和末尾的点应当被规范化")
	}
}

func TestLoaderIncludeAndAttrs(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "ai", "# 注释\ninclude:openai\ninclude:loop\nclaude.ai @attr\n\nfull:ai.google.dev # 行尾注释\n")
	write(t, dir, "openai", "openai.com\nchatgpt.com @cn\nregexp:^chat\\d\\.oai\\.net$\n")
	write(t, dir, "loop", "include:ai\nloop.example\n") // 循环引用不能死循环
	s := NewSet()
	if err := (&Loader{Dir: dir}).LoadInto(s, "ai"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"api.openai.com", "chatgpt.com", "claude.ai", "ai.google.dev", "chat7.oai.net", "loop.example"} {
		if !s.MatchDomain(d) {
			t.Errorf("%s 应当命中", d)
		}
	}
	if s.MatchDomain("x.ai.google.dev") {
		t.Error("full: 规则不应匹配子域名")
	}
	if err := (&Loader{Dir: dir}).LoadInto(NewSet(), "missing"); err == nil {
		t.Error("引用不存在的文件应当报错")
	}
	if err := (&Loader{Dir: dir}).LoadInto(NewSet(), "../etc/passwd"); err == nil {
		t.Error("带路径的文件名应当被拒绝")
	}
}

func testConfig(dir string) *config.Config {
	c := &config.Config{
		RulesDir: dir,
		Exits:    map[string]*config.Exit{"resi": {}, "dc": {}},
		Classes: []*config.Class{
			{Name: "blocked", Policy: "reject", Rules: []string{"bad.example"}},
			{Name: "pinned", Policy: "pinned", Rules: []string{"openai.com", "full:gemini.google.com", "91.108.4.0/22"}},
			{Name: "bulk", Policy: "elastic", Shed: []float64{0, 0.4}, Rules: []string{"youtube.com", "googlevideo.com", "google.com"}},
			{Name: "dconly", Policy: "datacenter", Rules: []string{"speedtest.net"}},
		},
		Default: &config.Class{Name: "general", Policy: "elastic", Shed: []float64{0.4, 1}},
	}
	c.ApplyDefaults()
	return c
}

func TestClassifierOrderAndFractions(t *testing.T) {
	cfg := testConfig("")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cf, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		domain, ip, class string
	}{
		{"chat.openai.com", "", "pinned"},
		{"gemini.google.com", "", "pinned"}, // 排在前面的类优先于 bulk 里的 google.com
		{"www.google.com", "", "bulk"},
		{"r3.googlevideo.com", "", "bulk"},
		{"www.speedtest.net", "", "dconly"},
		{"bad.example", "", "blocked"},
		{"news.example.org", "", "general"},
		{"", "91.108.5.9", "pinned"},
		{"", "1.2.3.4", "general"},
	}
	for _, c := range cases {
		var ip netip.Addr
		if c.ip != "" {
			ip = netip.MustParseAddr(c.ip)
		}
		if got := cf.Classify(c.domain, ip).Name; got != c.class {
			t.Errorf("Classify(%q, %q) = %s, want %s", c.domain, c.ip, got, c.class)
		}
	}

	var bulk, general, pinned *Class
	for _, cl := range cf.Classes() {
		switch cl.Name {
		case "bulk":
			bulk = cl
		case "general":
			general = cl
		case "pinned":
			pinned = cl
		}
	}
	type fr struct{ p, bulk, general float64 }
	for _, c := range []fr{{0, 1, 1}, {0.2, 0.5, 1}, {0.4, 0, 1}, {0.7, 0, 0.5}, {1, 0, 0}} {
		if got := bulk.Fraction(c.p); math.Abs(got-c.bulk) > 1e-9 {
			t.Errorf("bulk.Fraction(%.1f) = %.3f, want %.3f", c.p, got, c.bulk)
		}
		if got := general.Fraction(c.p); math.Abs(got-c.general) > 1e-9 {
			t.Errorf("general.Fraction(%.1f) = %.3f, want %.3f", c.p, got, c.general)
		}
		if pinned.Fraction(c.p) != 1 {
			t.Error("固定类在任何压力下都应留在主线")
		}
	}
}

func TestSiteKey(t *testing.T) {
	cases := map[string]string{
		"example.com":              "example.com",
		"a.b.example.com":          "example.com",
		"rr1.sn-x.googlevideo.com": "googlevideo.com",
		"www.bbc.co.uk":            "bbc.co.uk",
		"shop.example.com.au":      "example.com.au",
		"co.uk":                    "co.uk",
		"localhost":                "localhost",
		"x.t.me":                   "t.me",
	}
	for in, want := range cases {
		if got := SiteKey(in, netip.Addr{}); got != want {
			t.Errorf("SiteKey(%q) = %q, want %q", in, got, want)
		}
	}
	if got := SiteKey("", netip.MustParseAddr("1.2.3.4")); got != "1.2.3.4" {
		t.Errorf("IP 目标的站点标识应为 IP 本身，得到 %q", got)
	}
}

// 分桶必须足够均匀：压力值对应的卸载比例才有意义。
func TestBucketUniform(t *testing.T) {
	const n, bins = 100000, 20
	var hist [bins]int
	for i := 0; i < n; i++ {
		b := Bucket(fmt.Sprintf("site%d.example.com", i))
		if b < 0 || b >= 1 {
			t.Fatalf("Bucket 超出 [0,1)：%v", b)
		}
		hist[int(b*bins)]++
	}
	want := float64(n) / bins
	for i, c := range hist {
		if math.Abs(float64(c)-want)/want > 0.05 {
			t.Errorf("第 %d 个区间有 %d 个，偏离均值 %.0f 超过 5%%", i, c, want)
		}
	}
	if Bucket("example.com") != Bucket("example.com") {
		t.Error("同一站点的桶必须稳定")
	}
}

// 压力升高时被卸载的站点集合只增不减（单调），这样每次调整只影响边缘站点。
func TestShedMonotonic(t *testing.T) {
	cl := &Class{Policy: Elastic, ShedStart: 0.4, ShedEnd: 1}
	onResi := func(site string, p float64) bool { return Bucket(site) < cl.Fraction(p) }
	for i := 0; i < 2000; i++ {
		site := fmt.Sprintf("s%d.test", i)
		was := true
		for p := 0.0; p <= 1.0001; p += 0.05 {
			now := onResi(site, p)
			if now && !was {
				t.Fatalf("%s 在压力升到 %.2f 时反而回到了主线", site, p)
			}
			was = now
		}
		if onResi(site, 1) {
			t.Fatalf("%s 在压力为 1 时仍在主线", site)
		}
		if !onResi(site, 0.4) {
			t.Fatalf("%s 在压力未超过卸载起点时不应被卸载", site)
		}
	}
}

// 同一个上游服务列表里的域名必须落在同一个桶里，一起留在主线或一起切走。
func TestServiceListsMoveTogether(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "bulk-media", CuratedMarker+"\ninclude:youtube\ninclude:category-video\nmega.nz\n")
	write(t, dir, "youtube", "youtube.com\ngooglevideo.com\nfull:i.ytimg.com\nkeyword:youtubei\n")
	write(t, dir, "category-video", "include:netflix\nvimeo.com\ndailymotion.com\n")
	write(t, dir, "netflix", "netflix.com\nnflxvideo.net\n")
	cfg := &config.Config{
		RulesDir: dir,
		Exits:    map[string]*config.Exit{"resi": {}, "dc": {}},
		Classes:  []*config.Class{{Name: "bulk", Policy: "elastic", Shed: []float64{0, 0.4}, Lists: []string{"bulk-media"}}},
	}
	cfg.ApplyDefaults()
	cf, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	site := func(d string) string {
		cl, s := cf.Lookup(d, netip.Addr{})
		if cl.Name != "bulk" {
			t.Fatalf("%s 应属于 bulk，实际 %s", d, cl.Name)
		}
		return s
	}
	yt := site("www.youtube.com")
	for _, d := range []string{"rr3---sn-a5m.googlevideo.com", "i.ytimg.com", "youtubei.googleapis.com"} {
		if got := site(d); got != yt {
			t.Errorf("%s 的站点标识是 %q，应与 youtube.com 的 %q 相同", d, got, yt)
		}
	}
	if a, b := site("www.netflix.com"), site("ipv4-c001.oca.nflxvideo.net"); a != b || a == yt {
		t.Errorf("Netflix 的两个域名应同组且不同于 YouTube：%q %q", a, b)
	}
	// category- 大类文件和自己维护的文件里直接写的域名，各自独立。
	if a, b := site("vimeo.com"), site("dailymotion.com"); a == b {
		t.Errorf("大类文件里的不相关站点不应同组：%q", a)
	}
	if got := site("mega.nz"); got != "mega.nz" {
		t.Errorf("自己维护的文件里的域名应按可注册域名分组，得到 %q", got)
	}
}

func TestExclude(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "pinned-ai", CuratedMarker+"\ninclude:category-ai\nexclude:include:huggingface\nexclude:full:status.openai.com\nexclude:ip:10.1.0.0/16\nip:10.0.0.0/8\n")
	write(t, dir, "category-ai", "include:openai\ninclude:huggingface\nmistral.ai\n")
	write(t, dir, "openai", "openai.com\n")
	write(t, dir, "huggingface", "huggingface.co\nhf.co\n")
	write(t, dir, "bulk", CuratedMarker+"\ninclude:huggingface\n")
	cfg := &config.Config{
		RulesDir: dir,
		Exits:    map[string]*config.Exit{"resi": {}, "dc": {}},
		Classes: []*config.Class{
			{Name: "pinned", Policy: "pinned", Lists: []string{"pinned-ai"}},
			{Name: "bulk", Policy: "elastic", Shed: []float64{0, 0.4}, Lists: []string{"bulk"}},
		},
	}
	cfg.ApplyDefaults()
	cf, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"api.openai.com":         "pinned",
		"mistral.ai":             "pinned",
		"status.openai.com":      "general", // 被单独排除，后面没有别的类接住
		"cdn-lfs.huggingface.co": "bulk",    // 从固定类排除后落到 bulk
		"hf.co":                  "bulk",
	}
	for d, want := range cases {
		if got := cf.Classify(d, netip.Addr{}).Name; got != want {
			t.Errorf("Classify(%s) = %s, want %s", d, got, want)
		}
	}
	if got := cf.Classify("", netip.MustParseAddr("10.2.3.4")).Name; got != "pinned" {
		t.Errorf("10.2.3.4 应属于 pinned，得到 %s", got)
	}
	if got := cf.Classify("", netip.MustParseAddr("10.1.3.4")).Name; got != "general" {
		t.Errorf("被排除的 IP 段不应属于 pinned，得到 %s", got)
	}
	// fetch-rules 也要能看到 exclude:include 引用的列表。
	incs, _, err := Scan([]byte("include:a\nexclude:include:b\nexclude:c.com\n"))
	if err != nil || len(incs) != 2 || incs[0] != "a" || incs[1] != "b" {
		t.Errorf("Scan 的 include 结果不对：%v %v", incs, err)
	}
}

func TestPortRuleParsing(t *testing.T) {
	good := map[string]int{
		"port:53":                1,
		"port:3478-3479,5349":    2,
		"tcp:25, 465 ,587":       3,
		"udp:1-65535":            1,
		"PORT:853":               1,
		"protocol:stun":          1,
		"protocol:TURN":          1,
		"exclude:udp:443":        0, // 进排除集合，不算在本集合里
		"exclude:protocol:stun":  0,
		"exclude:port:8000-9000": 0,
	}
	for r, want := range good {
		s := NewSet()
		if err := s.AddRule(r); err != nil {
			t.Errorf("AddRule(%q): %v", r, err)
			continue
		}
		if got := s.Size(); got != want {
			t.Errorf("AddRule(%q) 之后 Size() = %d，应为 %d", r, got, want)
		}
	}
	for _, r := range []string{
		"port:", "port:0", "port:65536", "port:80-", "port:-80", "port:90-80", "port:53,,54",
		"port:http", "tcp:1e3", "udp:53/udp", "protocol:", "protocol:quic", "protocol:stun,dns",
	} {
		if err := NewSet().AddRule(r); err == nil {
			t.Errorf("AddRule(%q) 应当报错", r)
		}
	}
	// stun 写两遍只算一条。
	s := NewSet()
	_ = s.AddRule("protocol:stun")
	_ = s.AddRule("protocol:turn")
	if s.Size() != 1 {
		t.Errorf("同一个协议重复写不应重复计数，得到 %d", s.Size())
	}
}

func TestMatchService(t *testing.T) {
	s := NewSet()
	for _, r := range []string{"port:53", "tcp:25,465", "udp:3478-3479", "protocol:stun"} {
		if err := s.AddRule(r); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		t    Target
		want bool
	}{
		{Target{Port: 53, Net: TCP}, true},
		{Target{Port: 53, Net: UDP}, true},
		{Target{Port: 54, Net: UDP}, false},
		{Target{Port: 25, Net: TCP}, true},
		{Target{Port: 25, Net: UDP}, false},
		{Target{Port: 465, Net: TCP}, true},
		{Target{Port: 3478, Net: UDP}, true},
		{Target{Port: 3479, Net: UDP}, true},
		{Target{Port: 3480, Net: UDP}, false},
		{Target{Port: 3478, Net: TCP}, false},
		{Target{Port: 40000, Net: UDP, Proto: STUN}, true}, // 协议规则不看端口
		{Target{Port: 40000, Net: UDP}, false},
		{Target{}, false},
		// 不知道是 TCP 还是 UDP（比如只问“53 端口归哪一类”）时，两种都算。
		{Target{Port: 25}, true},
		{Target{Port: 3478}, true},
	}
	for _, c := range cases {
		if got := s.MatchService(c.t); got != c.want {
			t.Errorf("MatchService(%+v) = %v，应为 %v", c.t, got, c.want)
		}
	}
	if NewSet().MatchService(Target{Port: 53, Net: UDP, Proto: STUN}) {
		t.Error("空集合不应命中任何端口或协议")
	}
}

// 类与类之间只看先后：排在前面的类先命中，不管它是用域名、IP 还是端口命中的。
func TestLookupTargetOrder(t *testing.T) {
	cfg := &config.Config{
		Exits: map[string]*config.Exit{"resi": {}, "dc": {}},
		Classes: []*config.Class{
			{Name: "blocked", Policy: "reject", Rules: []string{"tcp:25", "bad.example"}},
			{Name: "ai", Policy: "pinned", Rules: []string{"openai.com", "91.108.4.0/22"}},
			{Name: "signal", Policy: "pinned", Rules: []string{
				"protocol:stun", "port:3478-3479", "port:53", "udp:5349",
				"exclude:udp:53535", "exclude:full:stun.skip.example", "exclude:ip:192.0.2.0/24",
			}},
			{Name: "bulk", Policy: "elastic", Shed: []float64{0, 0.4}, Rules: []string{
				"youtube.com", "udp:443", "port:50000-50010", "exclude:protocol:stun",
			}},
			{Name: "late", Policy: "datacenter", Rules: []string{"udp:53", "port:50005", "stun.skip.example"}},
		},
		Default: &config.Class{Name: "general", Policy: "elastic", Shed: []float64{0.4, 1}},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cf, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr
	cases := []struct {
		name string
		t    Target
		want string
	}{
		{"域名规则", Target{Domain: "api.openai.com", Port: 443, Net: TCP}, "ai"},
		{"域名规则先于后面的端口规则", Target{Domain: "api.openai.com", Port: 443, Net: UDP}, "ai"},
		{"前面的端口规则先于后面的域名规则", Target{Domain: "api.openai.com", Port: 25, Net: TCP}, "blocked"},
		{"tcp: 规则不管 UDP", Target{Domain: "api.openai.com", Port: 25, Net: UDP}, "ai"},
		{"IP 规则先于后面的端口规则", Target{IP: ip("91.108.5.1"), Port: 53, Net: UDP}, "ai"},
		{"DNS", Target{IP: ip("8.8.8.8"), Port: 53, Net: UDP}, "signal"},
		{"DNS over TCP", Target{IP: ip("8.8.8.8"), Port: 53, Net: TCP}, "signal"},
		{"后面的类写了同一个端口也轮不到", Target{IP: ip("1.1.1.1"), Port: 53, Net: UDP}, "signal"},
		{"STUN 标准端口", Target{Domain: "stun.l.example.net", Port: 3478, Net: UDP}, "signal"},
		{"STUN 非标准端口，靠协议识别", Target{IP: ip("203.0.113.9"), Port: 19302, Net: UDP, Proto: STUN}, "signal"},
		{"同一端口没识别出协议", Target{IP: ip("203.0.113.9"), Port: 19302, Net: UDP}, "general"},
		{"前面的域名规则先于后面的协议规则", Target{Domain: "x.bad.example", Port: 3478, Net: UDP, Proto: STUN}, "blocked"},
		{"QUIC 落到 bulk 的端口规则", Target{Domain: "news.example.org", Port: 443, Net: UDP}, "bulk"},
		{"udp: 规则不管 TCP", Target{Domain: "news.example.org", Port: 443, Net: TCP}, "general"},
		{"域名规则先于同一类的端口规则，结果一样", Target{Domain: "www.youtube.com", Port: 443, Net: UDP}, "bulk"},
		{"端口范围", Target{IP: ip("198.51.100.7"), Port: 50005, Net: TCP}, "bulk"},
		{"范围之外", Target{IP: ip("198.51.100.7"), Port: 50011, Net: TCP}, "general"},
		// exclude：按域名排除后不归 signal，哪怕端口和协议都对得上；后面有类接住就归后面的类。
		{"按域名排除", Target{Domain: "stun.skip.example", Port: 3478, Net: UDP, Proto: STUN}, "late"},
		{"按 IP 排除", Target{IP: ip("192.0.2.5"), Port: 53, Net: UDP}, "late"},
		{"按 IP 排除后没有类接住", Target{IP: ip("192.0.2.5"), Port: 3478, Net: UDP}, "general"},
		{"按端口排除", Target{IP: ip("203.0.113.9"), Port: 53535, Net: UDP, Proto: STUN}, "general"},
		// bulk 写了 exclude:protocol:stun：STUN 报文即使目标端口是 443 也不归 bulk。前面的
		// signal 已经接住了它；这里用被 signal 排除的地址来看 bulk 的排除是否生效。
		{"按协议排除", Target{IP: ip("192.0.2.5"), Port: 443, Net: UDP, Proto: STUN}, "general"},
		{"同一地址不是 STUN 时归 bulk", Target{IP: ip("192.0.2.5"), Port: 443, Net: UDP}, "bulk"},
		{"什么都没命中", Target{Domain: "news.example.org", Port: 8443, Net: TCP}, "general"},
	}
	for _, c := range cases {
		cl, _ := cf.LookupTarget(c.t)
		if cl.Name != c.want {
			t.Errorf("%s：%+v 归到 %s，应为 %s", c.name, c.t, cl.Name, c.want)
		}
	}
	// 不带端口和协议的旧接口结果不变。
	if cl, _ := cf.Lookup("api.openai.com", netip.Addr{}); cl.Name != "ai" {
		t.Errorf("Lookup 应当只按域名和 IP 分类，得到 %s", cl.Name)
	}
	if cl, _ := cf.Lookup("", ip("8.8.8.8")); cl.Name != "general" {
		t.Errorf("不给端口时端口规则不应命中，得到 %s", cl.Name)
	}
}

func TestPortRulesInListFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "signal", CuratedMarker+"\n# 探测出口地址用的协议\nprotocol:stun\nport:3478-3479,5349\nudp:53 # 行尾注释\nexclude:tcp:5349\n")
	cfg := &config.Config{
		RulesDir: dir,
		Exits:    map[string]*config.Exit{"resi": {}, "dc": {}},
		Classes:  []*config.Class{{Name: "signal", Policy: "pinned", Lists: []string{"signal"}}},
	}
	cfg.ApplyDefaults()
	cf, err := Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for tg, want := range map[Target]string{
		{Port: 3478, Net: UDP}:               "signal",
		{Port: 5349, Net: UDP}:               "signal",
		{Port: 5349, Net: TCP}:               "general",
		{Port: 53, Net: UDP}:                 "signal",
		{Port: 53, Net: TCP}:                 "general",
		{Port: 9, Net: UDP, Proto: STUN}:     "signal",
		{Port: 5349, Net: TCP, Proto: STUN}:  "general",
		{Domain: "example.org", Port: 12345}: "general",
	} {
		if cl, _ := cf.LookupTarget(tg); cl.Name != want {
			t.Errorf("%+v 归到 %s，应为 %s", tg, cl.Name, want)
		}
	}
	// fetch-rules 检查文件时也要认得这几种规则。
	incs, n, err := Scan([]byte("port:53\ntcp:25,465\nudp:3478-3479\nprotocol:stun\nexclude:udp:443\ninclude:other\n"))
	if err != nil || n != 5 || len(incs) != 1 {
		t.Errorf("Scan：includes=%v count=%d err=%v", incs, n, err)
	}
	if _, _, err := Scan([]byte("example.com\nport:99999\n")); err == nil {
		t.Error("Scan 应当指出写错的端口")
	}
}
