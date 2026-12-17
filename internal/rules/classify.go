package rules

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"strings"

	"tidegate/internal/config"
)

type Policy uint8

const (
	Pinned Policy = iota
	Elastic
	Datacenter
	Reject
)

func (p Policy) String() string {
	switch p {
	case Pinned:
		return config.PolicyPinned
	case Elastic:
		return config.PolicyElastic
	case Datacenter:
		return config.PolicyDatacenter
	default:
		return config.PolicyReject
	}
}

// Class 是分类结果，构建后只读。
type Class struct {
	Index     int
	Name      string
	Policy    Policy
	ShedStart float64
	ShedEnd   float64
	// Priority 是弹性类的优先级（越大越重要），其他策略为 0。
	Priority int
	// NoEvict 为真时，这一类已经建立的连接不会因为压力升高被断开重选。
	NoEvict bool
	// Overflow 只对固定类有意义：主线的连接数顶到上限时，新连接允许改走备线。
	Overflow bool
	set      *Set
}

// Fraction 返回在压力值 p 下，这一类流量留在主线的比例（0 到 1）。
//
// 弹性类在压力轴上有一段卸载区间 [ShedStart, ShedEnd]：压力低于起点时全部留在主线，
// 高于终点时全部卸载，中间线性过渡。把不同类的区间前后错开，就得到“先卸载视频下载，
// 再卸载普通浏览”的顺序。
func (c *Class) Fraction(p float64) float64 {
	switch c.Policy {
	case Pinned:
		return 1
	case Elastic:
		switch {
		case p <= c.ShedStart:
			return 1
		case p >= c.ShedEnd:
			return 0
		default:
			return 1 - (p-c.ShedStart)/(c.ShedEnd-c.ShedStart)
		}
	default:
		return 0
	}
}

// RuleCount 返回这一类的规则条数。
func (c *Class) RuleCount() int {
	if c.set == nil {
		return 0
	}
	return c.set.Size()
}

// Classifier 按配置顺序匹配，第一个命中的类生效，都没命中则归入默认类。
type Classifier struct {
	classes []*Class
	def     *Class
	// groups[i] 是编号为 i 的分组名；groups[0] 为空，表示没有分组。
	groups []string
	// warnings 是构建时发现的、不影响运行但值得告诉用户的情况。
	warnings []string
}

// Warnings 返回构建分类器时产生的提示。
func (cf *Classifier) Warnings() []string { return cf.warnings }

func parsePolicy(s string) Policy {
	switch s {
	case config.PolicyPinned:
		return Pinned
	case config.PolicyElastic:
		return Elastic
	case config.PolicyDatacenter:
		return Datacenter
	default:
		return Reject
	}
}

// Build 根据配置加载规则文件并构建分类器。
func Build(cfg *config.Config) (*Classifier, error) {
	cf := &Classifier{groups: []string{""}}
	ids := map[string]uint16{}
	groupID := func(name string) uint16 {
		if id, ok := ids[name]; ok {
			return id
		}
		if len(cf.groups) >= 65535 {
			return 0
		}
		id := uint16(len(cf.groups))
		ids[name] = id
		cf.groups = append(cf.groups, name)
		return id
	}
	// geo 数据只在构建期间占内存，函数返回后随 loader 一起释放。
	geo := &Geo{SitePath: cfg.GeoData.GeoSite, IPPath: cfg.GeoData.GeoIP, GroupID: groupID}
	loader := &Loader{Dir: cfg.RulesDir, GroupID: groupID, Geo: geo}
	mk := func(i int, cc *config.Class) *Class {
		cl := &Class{Index: i, Name: cc.Name, Policy: parsePolicy(cc.Policy)}
		if cl.Policy == Elastic {
			cl.ShedStart, cl.ShedEnd = cc.Shed[0], cc.Shed[1]
			cl.Priority = cc.Priority
			cl.NoEvict = !config.Bool(cc.Evict, true)
		}
		cl.Overflow = cl.Policy == Pinned && cc.Overflow
		return cl
	}
	for i, cc := range cfg.Classes {
		cl := mk(i, cc)
		cl.set = NewSet()
		for _, name := range cc.Lists {
			if cfg.RulesDir == "" {
				return nil, fmt.Errorf("class %q 引用了规则文件，但没有配置 rules_dir", cc.Name)
			}
			if err := loader.LoadInto(cl.set, name); err != nil {
				return nil, fmt.Errorf("class %q：%w", cc.Name, err)
			}
		}
		for _, r := range cc.Rules {
			if strings.Contains(strings.ToLower(r), "include:") {
				return nil, fmt.Errorf("class %q：内联规则不支持 include，请改用 lists", cc.Name)
			}
			if err := loader.AddRule(cl.set, r); err != nil {
				return nil, fmt.Errorf("class %q：%w", cc.Name, err)
			}
		}
		cf.classes = append(cf.classes, cl)
	}
	cf.def = mk(len(cfg.Classes), cfg.Default)
	if geo.BadRegexps > 0 {
		cf.warnings = append(cf.warnings, fmt.Sprintf("geosite 数据里有 %d 条正则无法编译，已跳过", geo.BadRegexps))
	}
	return cf, nil
}

// Classes 返回全部类（含默认类，排在最后）。
func (cf *Classifier) Classes() []*Class {
	out := make([]*Class, 0, len(cf.classes)+1)
	out = append(out, cf.classes...)
	return append(out, cf.def)
}

// Default 返回默认类。
func (cf *Classifier) Default() *Class { return cf.def }

// Classify 给出目标所属的类。domain 需要已经规范化；没有域名时传空串，只按 IP 匹配。
func (cf *Classifier) Classify(domain string, ip netip.Addr) *Class {
	cl, _ := cf.Lookup(domain, ip)
	return cl
}

// Lookup 只按域名和 IP 分类，不看端口和协议。
func (cf *Classifier) Lookup(domain string, ip netip.Addr) (*Class, string) {
	return cf.LookupTarget(Target{Domain: domain, IP: ip})
}

// LookupTarget 给出目标所属的类，以及用于粘性分桶的站点标识。
//
// 站点标识决定哪些连接必须从同一个出口出去。命中上游服务列表的域名用列表名做标识，
// 所以 youtube.com、googlevideo.com、ytimg.com 会一起留在主线或一起切到备线，
// 不会出现页面走一个出口、视频走另一个出口的情况。其余域名用可注册域名做标识。
//
// 一个类里的规则是“或”的关系：域名、IP、端口、协议，任何一条命中就归这个类。类与类之间
// 按配置里的先后，先命中的生效。类里的 exclude: 规则命中时，这个目标不归这个类。
func (cf *Classifier) LookupTarget(t Target) (*Class, string) {
	domain, ip := t.Domain, t.IP
	for _, cl := range cf.classes {
		if cl.set.exclude != nil && cl.set.exclude.MatchService(t) {
			continue
		}
		if domain != "" {
			if g, ok := cl.set.LookupDomain(domain); ok {
				if g != 0 {
					return cl, "list:" + cf.groups[g]
				}
				return cl, SiteKey(domain, ip)
			}
		}
		if ip.IsValid() && cl.set.MatchIP(ip) {
			return cl, SiteKey(domain, ip)
		}
		if cl.set.MatchService(t) && !cl.set.excludes(t) {
			return cl, SiteKey(domain, ip)
		}
	}
	return cf.def, SiteKey(domain, ip)
}

// 常见的二级公共后缀标签，用于近似计算“可注册域名”。
var secondLevel = map[string]bool{
	"com": true, "co": true, "net": true, "org": true, "gov": true,
	"edu": true, "ac": true, "or": true, "ne": true, "go": true, "mil": true,
}

// SiteKey 返回用于粘性分桶的站点标识：同一个站点的所有连接得到同一个桶，
// 因此同一时刻一个站点只会从一个出口出去，不会一半主线 IP 一半备线 IP。
//
// 域名取近似的可注册域名（a.b.example.com 和 example.com 归为一组，
// x.example.co.uk 取三段）；没有域名时用 IP 本身。
func SiteKey(domain string, ip netip.Addr) string {
	if domain == "" {
		if ip.IsValid() {
			return ip.Unmap().String()
		}
		return ""
	}
	last := strings.LastIndexByte(domain, '.')
	if last < 0 {
		return domain
	}
	second := strings.LastIndexByte(domain[:last], '.')
	if second < 0 {
		return domain
	}
	tld, sld := domain[last+1:], domain[second+1:last]
	if len(tld) == 2 && secondLevel[sld] {
		third := strings.LastIndexByte(domain[:second], '.')
		if third < 0 {
			return domain
		}
		return domain[third+1:]
	}
	return domain[second+1:]
}

// Bucket 把站点标识映射到 [0, 1) 上的固定位置。
//
// 某一类在当前压力下留在主线的比例为 f 时，Bucket < f 的站点走主线，其余走备线。
// 压力升高时 f 变小，站点按固定顺序依次被卸载；压力回落时按相反顺序回来，
// 所以每次调整只影响边缘上的少量站点。
func Bucket(site string) float64 {
	h := fnv.New64a()
	h.Write([]byte(site))
	// FNV 对相似的短字符串高位混合不够均匀，再过一遍 64 位终混函数。
	x := h.Sum64()
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	x ^= x >> 33
	// 取高 53 位，保证能精确表示成 float64。
	return float64(x>>11) / float64(1<<53)
}
