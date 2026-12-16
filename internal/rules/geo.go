package rules

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"tidegate/internal/geodata"
)

// geoGroupCap 是能当作“站点分组”的 geosite 分类的规则数上限。
//
// geosite.dat 里的引用关系已经展开：netflix.com 既在 netflix 里，也在
// category-entertainment、geolocation-!cn 里。给一条规则找分组时取包含它的最小分类，
// 这样得到的是具体服务（netflix、youtube），同一服务的域名一起进退。
// 太大的分类是许多无关站点的合集，不能当分组。
const geoGroupCap = 2000

// Geo 按需加载 geosite.dat 和 geoip.dat，供规则里的 geosite: 和 geoip: 引用。
// 只在构建分类器期间使用，构建完成后可以丢弃（数据文件随之释放）。
type Geo struct {
	SitePath string
	IPPath   string
	// GroupID 把分组名映射成编号，与规则文件的分组共用一套编号。
	GroupID func(name string) uint16

	sites  *geodata.Sites
	ips    *geodata.IPs
	groups map[string]uint16 // 规则（类型+值）到分组编号
	// BadRegexps 是因为无法编译而跳过的正则条数（上游数据偶尔带 Go 不支持的语法）。
	BadRegexps int
}

// isGeoRule 判断一条规则是否引用了 geo 数据。
func isGeoRule(rule string) bool {
	if _, ok := cutPrefixFold(rule, "geosite:"); ok {
		return true
	}
	_, ok := cutPrefixFold(rule, "geoip:")
	return ok
}

// GeoGroupEligible 判断一个 geosite 分类能不能当站点分组：不是大类，规则数也不超过上限。
func GeoGroupEligible(name string, count int) bool {
	return count > 0 && count <= geoGroupCap && !isAggregate(strings.ToLower(name))
}

// isAggregate 判断一个 geosite 分类名是不是“大类”（许多服务的合集）。
func isAggregate(name string) bool {
	for _, p := range []string{"category-", "geolocation-", "tld-"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func ruleKey(d *geodata.Domain) string {
	return string(rune('0'+d.Type)) + strings.ToLower(d.Value)
}

func (g *Geo) loadSites() error {
	if g.sites != nil {
		return nil
	}
	if g.SitePath == "" {
		return fmt.Errorf("规则里用了 geosite:，但没有配置 geodata.geosite（geosite.dat 的路径）")
	}
	s, err := geodata.LoadSites(g.SitePath)
	if err != nil {
		return err
	}
	g.sites = s
	return g.buildGroups()
}

// buildGroups 为每条规则找出包含它的最小分类。按分类大小从小到大扫一遍，
// 每条规则第一次出现的地方就是它的分组。
func (g *Geo) buildGroups() error {
	g.groups = map[string]uint16{}
	if g.GroupID == nil {
		return nil
	}
	type cat struct {
		name string
		n    int
	}
	var cats []cat
	for _, name := range g.sites.Names() {
		n, _ := g.sites.Count(name)
		if !GeoGroupEligible(name, n) {
			continue
		}
		cats = append(cats, cat{name, n})
	}
	sort.Slice(cats, func(i, j int) bool {
		if cats[i].n != cats[j].n {
			return cats[i].n < cats[j].n
		}
		return cats[i].name < cats[j].name
	})
	for _, c := range cats {
		id := uint16(0)
		err := g.sites.Each(c.name, func(d *geodata.Domain) error {
			k := ruleKey(d)
			if _, ok := g.groups[k]; ok {
				return nil
			}
			if id == 0 {
				id = g.GroupID(c.name)
			}
			g.groups[k] = id
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// parseSiteSpec 拆开 "google@cn@!ads" 这样的写法。
func parseSiteSpec(spec string) (name string, want, deny []string, err error) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(spec)), "@")
	name = strings.TrimSpace(parts[0])
	if name == "" {
		return "", nil, nil, fmt.Errorf("geosite: 后面缺少分类名")
	}
	for _, a := range parts[1:] {
		a = strings.TrimSpace(a)
		switch {
		case a == "" || a == "!":
			return "", nil, nil, fmt.Errorf("geosite:%s 的属性写法有误", spec)
		case a[0] == '!':
			deny = append(deny, a[1:])
		default:
			want = append(want, a)
		}
	}
	return name, want, deny, nil
}

// addSite 把一个 geosite 分类（可带属性筛选）加入 set。
func (g *Geo) addSite(set *Set, spec string, grouped bool) error {
	name, want, deny, err := parseSiteSpec(spec)
	if err != nil {
		return err
	}
	if err := g.loadSites(); err != nil {
		return err
	}
	if _, ok := g.sites.Count(name); !ok {
		return fmt.Errorf("%s 里没有分类 %q（用 tidegate geo 可以列出全部分类）", g.SitePath, name)
	}
	matched := 0
	err = g.sites.Each(name, func(d *geodata.Domain) error {
		for _, a := range want {
			if !d.HasAttr(a) {
				return nil
			}
		}
		for _, a := range deny {
			if d.HasAttr(a) {
				return nil
			}
		}
		matched++
		group := uint16(0)
		if grouped {
			group = g.groups[ruleKey(d)]
		}
		switch d.Type {
		case geodata.Suffix:
			set.addSuffix(d.Value, group)
		case geodata.Full:
			set.addFull(d.Value, group)
		case geodata.Keyword:
			set.addKeyword(d.Value, group)
		case geodata.Regexp:
			if set.addRegexp(d.Value, group) != nil {
				g.BadRegexps++
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if matched == 0 && len(want)+len(deny) > 0 {
		return fmt.Errorf("geosite:%s 按属性筛选后没有任何规则", spec)
	}
	return nil
}

// addIP 把一个 geoip 分类加入 set。
func (g *Geo) addIP(set *Set, name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return fmt.Errorf("geoip: 后面缺少分类名")
	}
	if g.ips == nil {
		if g.IPPath == "" {
			return fmt.Errorf("规则里用了 geoip:，但没有配置 geodata.geoip（geoip.dat 的路径）")
		}
		ips, err := geodata.LoadIPs(g.IPPath)
		if err != nil {
			return err
		}
		g.ips = ips
	}
	if _, ok := g.ips.Count(name); !ok {
		return fmt.Errorf("%s 里没有分类 %q（用 tidegate geo -ip 可以列出全部分类）", g.IPPath, name)
	}
	return g.ips.Each(name, func(p netip.Prefix) error {
		set.addPrefix(p)
		return nil
	})
}
