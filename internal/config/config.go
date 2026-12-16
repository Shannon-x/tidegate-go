// Package config 负责读取、补全默认值并校验 tidegate 的 YAML 配置。
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration 让 YAML 里可以直接写 "2s"、"5m" 这样的时长。
type Duration time.Duration

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("第 %d 行：无效的时长 %q", n.Line, s)
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// D 返回标准库的 time.Duration。
func (d Duration) D() time.Duration { return time.Duration(d) }

type Config struct {
	Listen    string `yaml:"listen"`
	Admin     string `yaml:"admin"`
	LogLevel  string `yaml:"log_level"`
	DryRun    bool   `yaml:"dry_run"`
	RulesDir  string `yaml:"rules_dir"`
	StateFile string `yaml:"state_file"`
	// geosite.dat / geoip.dat 的路径，规则里写了 geosite: 或 geoip: 时需要。
	GeoData GeoData `yaml:"geodata"`

	// SOCKS5 入口的可选用户名密码；只监听 127.0.0.1 时可以留空。
	Username string `yaml:"username"`
	Password string `yaml:"password"`

	Exits       map[string]*Exit `yaml:"exits"`
	Residential string           `yaml:"residential"`
	Datacenter  string           `yaml:"datacenter"`

	Classes []*Class `yaml:"classes"`
	Default *Class   `yaml:"default"`

	// 主线链路被判定为断开时，固定类流量怎么办：hold（仍走主线）或 fallback（改走备线）。
	PinnedWhenDown string `yaml:"pinned_when_down"`
	// 目标是本机、内网、链路本地等地址时：reject 拒绝（默认），allow 放行。
	PrivateTargets string `yaml:"private_targets"`

	Sniff   Sniff   `yaml:"sniff"`
	UDP     UDP     `yaml:"udp"`
	Probe   Probe   `yaml:"probe"`
	Control Control `yaml:"control"`
	Evict   Evict   `yaml:"evict"`
	Limits  Limits  `yaml:"limits"`
}

type GeoData struct {
	GeoSite string `yaml:"geosite"`
	GeoIP   string `yaml:"geoip"`
}

// Exit 描述一个出口怎样把连接送上对应的线路。四种引流方式可以单独用，也可以组合：
//
//	bind_interface  套接字绑定到网卡（SO_BINDTODEVICE）
//	fwmark          给套接字打标（SO_MARK），配合 ip rule fwmark
//	local_addr      绑定源地址，配合 ip rule from，或者配合按源地址放行/NAT 的防火墙规则
//	gid             以指定属组创建套接字，配合按属组打标的防火墙规则（nft meta skgid、iptables owner）
//
// 四项都不写时，连接按本机默认路由走。
type Exit struct {
	BindInterface string `yaml:"bind_interface"`
	LocalAddr     string `yaml:"local_addr"`
	FwMark        uint32 `yaml:"fwmark"`
	// 属组名或数字 gid。
	GID string `yaml:"gid"`
	// 统计这条线路流量用的网卡；不写时用 bind_interface。按 fwmark、源地址或属组引流时
	// 没有绑定网卡，在这里写上隧道网卡名，才能按网卡计数器算占用率。
	StatsInterface string   `yaml:"stats_interface"`
	DNS            []string `yaml:"dns"`
	IPv6           bool     `yaml:"ipv6"`
	ConnectTimeout Duration `yaml:"connect_timeout"`
}

// Class 是一类流量。policy 取值：
//
//	pinned      永远走主线
//	elastic     随压力值在主线和备线之间按比例分流
//	datacenter  永远走备线
//	reject      直接拒绝
//
// 弹性类之间用 priority 排先后：数字越大越重要（1 到 100，不写按 50）。拥塞时从 priority
// 最低的一档开始卸载到备线，最高的一档最后才动；压力回落时顺序相反，最重要的最先回到主线。
// 也可以直接写 shed: [起点, 终点] 指定这一类在压力轴上的卸载区间，写了 shed 就以它为准。
type Class struct {
	Name     string    `yaml:"name"`
	Policy   string    `yaml:"policy"`
	Priority int       `yaml:"priority"`
	Shed     []float64 `yaml:"shed"`
	// 压力升高时是否断开这一类里已经建立、按新压力值该走备线的大流量连接（默认 true）。
	// 设为 false 时只有新连接改走备线，已有连接不受打扰。
	Evict *bool    `yaml:"evict"`
	Lists []string `yaml:"lists"`
	Rules []string `yaml:"rules"`

	// ShedAuto 表示 shed 是按 priority 自动分配的（不是配置里写的）。
	ShedAuto bool `yaml:"-"`
}

type Sniff struct {
	Enabled *bool    `yaml:"enabled"`
	Timeout Duration `yaml:"timeout"`
	Ports   []uint16 `yaml:"ports"`
}

type UDP struct {
	Enabled     *bool    `yaml:"enabled"`
	IdleTimeout Duration `yaml:"idle_timeout"`
	// 目标是纯 IP、端口 443 的 UDP（基本就是 QUIC）拿不到域名时怎么处理：
	// reject 丢弃，让客户端回落到 TCP（TCP 可以嗅探 SNI，分类更准）；route 按 IP 规则和默认类处理。
	QUICWithoutDomain string `yaml:"quic_without_domain"`
}

type Probe struct {
	Targets        []string `yaml:"targets"`
	Interval       Duration `yaml:"interval"`
	Timeout        Duration `yaml:"timeout"`
	Window         int      `yaml:"window"`
	Smooth         int      `yaml:"smooth"`
	BaselineWindow Duration `yaml:"baseline_window"`
	BaselineMs     float64  `yaml:"baseline_ms"`
	DownAfter      int      `yaml:"down_after"`
}

type Control struct {
	CapacityMbps float64 `yaml:"capacity_mbps"`

	RTTEnterMs float64 `yaml:"rtt_enter_ms"`
	RTTExitMs  float64 `yaml:"rtt_exit_ms"`
	LossEnter  float64 `yaml:"loss_enter"`
	LossExit   float64 `yaml:"loss_exit"`
	UtilEnter  float64 `yaml:"util_enter"`
	UtilExit   float64 `yaml:"util_exit"`

	TripAfter     Duration `yaml:"trip_after"`
	RaiseStep     float64  `yaml:"raise_step"`
	RaiseCooldown Duration `yaml:"raise_cooldown"`

	ClearAfter    Duration `yaml:"clear_after"`
	LowerStep     float64  `yaml:"lower_step"`
	LowerCooldown Duration `yaml:"lower_cooldown"`

	FlapWindow     Duration `yaml:"flap_window"`
	BackoffInitial Duration `yaml:"backoff_initial"`
	BackoffMax     Duration `yaml:"backoff_max"`
	BackoffReset   Duration `yaml:"backoff_reset"`

	CeilingTTL    Duration `yaml:"ceiling_ttl"`
	CeilingMargin float64  `yaml:"ceiling_margin"`
}

type Evict struct {
	Enabled     *bool    `yaml:"enabled"`
	MinRateMbps float64  `yaml:"min_rate_mbps"`
	MinAge      Duration `yaml:"min_age"`
	MaxPerStep  int      `yaml:"max_per_step"`
}

type Limits struct {
	MaxConns         int      `yaml:"max_conns"`
	HandshakeTimeout Duration `yaml:"handshake_timeout"`
	HalfCloseTimeout Duration `yaml:"half_close_timeout"`
	DNSCacheTTL      Duration `yaml:"dns_cache_ttl"`
}

const (
	PolicyPinned     = "pinned"
	PolicyElastic    = "elastic"
	PolicyDatacenter = "datacenter"
	PolicyReject     = "reject"
)

func boolPtr(b bool) *bool { return &b }

// Bool 读取可选布尔项，未填时用默认值。
func Bool(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// Load 读取配置文件，补默认值并校验。
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	dec := yaml.NewDecoder(bytesReader(raw))
	dec.KnownFields(true) // 写错的字段名直接报错，避免配置悄悄不生效
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("解析 %s 失败：%w", path, err)
	}
	for _, p := range []*string{&c.RulesDir, &c.GeoData.GeoSite, &c.GeoData.GeoIP} {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.Dir(path), *p)
		}
	}
	c.ApplyDefaults()
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("配置 %s 有误：%w", path, err)
	}
	return c, nil
}

// ApplyDefaults 把没有填写的项补成默认值。
func (c *Config) ApplyDefaults() {
	def := func(d *Duration, v time.Duration) {
		if *d == 0 {
			*d = Duration(v)
		}
	}
	deff := func(f *float64, v float64) {
		if *f == 0 {
			*f = v
		}
	}
	defi := func(i *int, v int) {
		if *i == 0 {
			*i = v
		}
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:1080"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.Residential == "" {
		c.Residential = "resi"
	}
	if c.Datacenter == "" {
		c.Datacenter = "dc"
	}
	if c.PinnedWhenDown == "" {
		c.PinnedWhenDown = "hold"
	}
	if c.PrivateTargets == "" {
		c.PrivateTargets = "reject"
	}
	for _, e := range c.Exits {
		if e == nil {
			continue
		}
		def(&e.ConnectTimeout, 6*time.Second)
		if len(e.DNS) == 0 {
			e.DNS = []string{"1.1.1.1:53", "8.8.8.8:53"}
		}
	}
	if c.Default == nil {
		c.Default = &Class{}
	}
	if c.Default.Name == "" {
		c.Default.Name = "general"
	}
	if c.Default.Policy == "" {
		c.Default.Policy = PolicyElastic
	}
	c.assignShed()

	if c.Sniff.Enabled == nil {
		c.Sniff.Enabled = boolPtr(true)
	}
	def(&c.Sniff.Timeout, 300*time.Millisecond)
	if len(c.Sniff.Ports) == 0 {
		c.Sniff.Ports = []uint16{80, 443, 8080, 8443}
	}

	if c.UDP.Enabled == nil {
		c.UDP.Enabled = boolPtr(true)
	}
	def(&c.UDP.IdleTimeout, 2*time.Minute)
	if c.UDP.QUICWithoutDomain == "" {
		c.UDP.QUICWithoutDomain = "reject"
	}

	if len(c.Probe.Targets) == 0 {
		c.Probe.Targets = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}
	}
	def(&c.Probe.Interval, 2*time.Second)
	def(&c.Probe.Timeout, 900*time.Millisecond)
	defi(&c.Probe.Window, 15)
	defi(&c.Probe.Smooth, 5)
	def(&c.Probe.BaselineWindow, 6*time.Hour)
	defi(&c.Probe.DownAfter, 5)

	k := &c.Control
	deff(&k.RTTEnterMs, 60)
	deff(&k.RTTExitMs, 25)
	deff(&k.LossEnter, 0.08)
	deff(&k.LossExit, 0.03)
	deff(&k.UtilEnter, 0.85)
	deff(&k.UtilExit, 0.65)
	def(&k.TripAfter, 6*time.Second)
	deff(&k.RaiseStep, 0.2)
	def(&k.RaiseCooldown, 10*time.Second)
	def(&k.ClearAfter, 60*time.Second)
	deff(&k.LowerStep, 0.1)
	def(&k.LowerCooldown, 30*time.Second)
	def(&k.FlapWindow, 3*time.Minute)
	def(&k.BackoffInitial, 2*time.Minute)
	def(&k.BackoffMax, 30*time.Minute)
	def(&k.BackoffReset, 30*time.Minute)
	def(&k.CeilingTTL, 10*time.Minute)
	deff(&k.CeilingMargin, 0.9)

	if c.Evict.Enabled == nil {
		c.Evict.Enabled = boolPtr(true)
	}
	deff(&c.Evict.MinRateMbps, 1)
	def(&c.Evict.MinAge, 3*time.Second)
	defi(&c.Evict.MaxPerStep, 200)

	defi(&c.Limits.MaxConns, 60000)
	def(&c.Limits.HandshakeTimeout, 10*time.Second)
	def(&c.Limits.HalfCloseTimeout, 30*time.Second)
	def(&c.Limits.DNSCacheTTL, 2*time.Minute)
}

// DefaultPriority 是没有写 priority 的弹性类的优先级。
const DefaultPriority = 50

// assignShed 给没有写 shed 的弹性类分配卸载区间：按 priority 从低到高分档，
// 把压力轴 [0, 1] 平分给各档，同一档的类共用一段。只有一档时就是整个 [0, 1]。
func (c *Config) assignShed() {
	var auto []*Class
	seen := map[int]bool{}
	var levels []int
	for _, cl := range append(append([]*Class{}, c.Classes...), c.Default) {
		if cl == nil || cl.Policy != PolicyElastic {
			continue
		}
		if cl.Priority == 0 {
			cl.Priority = DefaultPriority
		}
		if len(cl.Shed) != 0 {
			continue
		}
		auto = append(auto, cl)
		if !seen[cl.Priority] {
			seen[cl.Priority] = true
			levels = append(levels, cl.Priority)
		}
	}
	sort.Ints(levels)
	n := float64(len(levels))
	for _, cl := range auto {
		i := sort.SearchInts(levels, cl.Priority)
		cl.Shed = []float64{float64(i) / n, float64(i+1) / n}
		cl.ShedAuto = true
	}
}

// Validate 检查配置是否自洽。
func (c *Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		bad("listen %q 不是合法的 host:port", c.Listen)
	}
	if c.Admin != "" {
		if _, _, err := net.SplitHostPort(c.Admin); err != nil {
			bad("admin %q 不是合法的 host:port", c.Admin)
		}
	}
	if (c.Username == "") != (c.Password == "") {
		bad("username 和 password 必须同时填写或同时留空")
	}
	if c.Exits[c.Residential] == nil {
		bad("exits 里找不到主线出口 %q", c.Residential)
	}
	if c.Exits[c.Datacenter] == nil {
		bad("exits 里找不到备线出口 %q", c.Datacenter)
	}
	if c.Residential == c.Datacenter {
		bad("residential 和 datacenter 不能是同一个出口")
	}
	for name, e := range c.Exits {
		if e == nil {
			bad("出口 %q 为空", name)
			continue
		}
		if e.LocalAddr != "" && net.ParseIP(e.LocalAddr) == nil {
			bad("出口 %q 的 local_addr %q 不是合法 IP", name, e.LocalAddr)
		}
		for _, ifn := range []string{e.BindInterface, e.StatsInterface} {
			// 内核的网卡名最长 15 个字节；这个名字还会拼进 /sys 路径。
			if len(ifn) > 15 || strings.ContainsAny(ifn, "/ \t") || ifn == "." || ifn == ".." {
				bad("出口 %q 的网卡名 %q 不合法", name, ifn)
			}
		}
		for _, d := range e.DNS {
			if _, _, err := net.SplitHostPort(d); err != nil {
				bad("出口 %q 的 dns %q 需要写成 ip:port", name, d)
			}
		}
	}
	if c.PinnedWhenDown != "hold" && c.PinnedWhenDown != "fallback" {
		bad("pinned_when_down 只能是 hold 或 fallback")
	}
	if c.PrivateTargets != "reject" && c.PrivateTargets != "allow" {
		bad("private_targets 只能是 reject 或 allow")
	}
	if q := c.UDP.QUICWithoutDomain; q != "reject" && q != "route" {
		bad("udp.quic_without_domain 只能是 reject 或 route")
	}

	seen := map[string]bool{}
	checkClass := func(cl *Class, isDefault bool) {
		if cl == nil {
			bad("classes 里有空项")
			return
		}
		if cl.Name == "" {
			bad("每个 class 都需要 name")
		}
		if seen[cl.Name] {
			bad("class 名称重复：%q", cl.Name)
		}
		seen[cl.Name] = true
		if cl.Priority < 0 || cl.Priority > 100 {
			bad("class %q 的 priority 需要在 1 到 100 之间（数字越大越重要）", cl.Name)
		}
		switch cl.Policy {
		case PolicyPinned, PolicyDatacenter, PolicyReject:
		case PolicyElastic:
			if len(cl.Shed) != 2 || cl.Shed[0] < 0 || cl.Shed[1] > 1 || cl.Shed[0] >= cl.Shed[1] {
				bad("class %q 的 shed 需要是 [起点, 终点]，且 0 <= 起点 < 终点 <= 1", cl.Name)
			}
		default:
			bad("class %q 的 policy %q 无效（可选 pinned / elastic / datacenter / reject）", cl.Name, cl.Policy)
		}
		if !isDefault && len(cl.Lists) == 0 && len(cl.Rules) == 0 {
			bad("class %q 没有任何规则（lists 和 rules 都为空）", cl.Name)
		}
		if isDefault && (len(cl.Lists) > 0 || len(cl.Rules) > 0) {
			bad("default 类不需要规则，它接收所有未命中的流量")
		}
	}
	for _, cl := range c.Classes {
		checkClass(cl, false)
	}
	checkClass(c.Default, true)

	p, k := c.Probe, c.Control
	if len(p.Targets) == 0 {
		bad("probe.targets 不能为空")
	}
	for _, t := range p.Targets {
		if _, _, err := net.SplitHostPort(t); err != nil {
			bad("probe.targets 里的 %q 需要写成 host:port", t)
		}
	}
	if p.Timeout.D() >= p.Interval.D() {
		bad("probe.timeout 必须小于 probe.interval")
	}
	if p.Window < 3 || p.Smooth < 1 || p.DownAfter < 2 {
		bad("probe.window 至少 3，probe.smooth 至少 1，probe.down_after 至少 2")
	}
	if k.RTTExitMs >= k.RTTEnterMs {
		bad("control.rtt_exit_ms 必须小于 rtt_enter_ms（两者之间是滞回区间）")
	}
	if k.LossExit >= k.LossEnter {
		bad("control.loss_exit 必须小于 loss_enter")
	}
	if k.UtilExit >= k.UtilEnter {
		bad("control.util_exit 必须小于 util_enter")
	}
	if k.RaiseStep <= 0 || k.RaiseStep > 1 || k.LowerStep <= 0 || k.LowerStep > 1 {
		bad("control.raise_step 和 lower_step 需要在 (0, 1] 之间")
	}
	if k.CapacityMbps < 0 {
		bad("control.capacity_mbps 不能为负数")
	}
	if k.CeilingMargin <= 0 || k.CeilingMargin > 1 {
		bad("control.ceiling_margin 需要在 (0, 1] 之间")
	}
	return errors.Join(errs...)
}
