// Package rules 实现域名与 IP 规则的加载、匹配，以及流量分类。
//
// 规则文件每行一条，格式兼容 v2fly/domain-list-community 的 data 文件：
//
//	example.com            域名及其所有子域名
//	domain:example.com     同上
//	full:www.example.com   只匹配这一个域名
//	keyword:openai         域名里包含该字符串
//	regexp:^api\d+\.x\.com$ 正则
//	include:other-list     引入同目录下的另一个规则文件
//	ip:91.108.4.0/22       IP 段（也可以直接写 CIDR 或单个 IP）
//	geosite:netflix        geosite.dat 里的一个分类；可以带属性筛选，如 geosite:google@cn、geosite:google@!cn
//	geoip:telegram         geoip.dat 里的一个分类（只对目标是 IP 的连接生效）
//	port:53                目标端口，TCP 和 UDP 都算；可以写范围和逗号分隔的多项，如 port:3478-3479,5349
//	tcp:25                 只算 TCP 的目标端口，写法同上
//	udp:443                只算 UDP 的目标端口，写法同上
//	protocol:stun          按首个数据报识别出的协议。目前只有 stun（STUN / TURN，WebRTC 用它探测出口地址），只对 UDP 生效
//	exclude:example.com    从这一类里排除（后面可以跟上面任意一种规则，包括 include:、geosite:、geoip:）
//	# 注释
//
// 行尾的 @属性（如 @cn）会被忽略。
//
// 每条域名规则还带一个“分组”：来自上游某个服务列表（如 youtube、netflix）的规则，
// 分组就是那个列表。同一分组的域名在分流时作为一个整体进退，见 Classifier.Lookup。
package rules

import (
	"bufio"
	"fmt"
	"math/bits"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
)

// Set 是一组规则。构建完成后只读，可以并发匹配。
type Set struct {
	full     map[string]uint16 // 值是分组编号，0 表示没有分组
	suffix   map[string]uint16
	keywords []keywordRule
	regexps  []regexpRule
	// 关键字和正则在匹配时要逐条扫描，同一条只保留一份（geosite 的大类里重复很多）。
	kwSeen map[string]struct{}
	reSeen map[string]struct{}
	// exclude 里命中的域名或 IP 视为不属于这个集合。
	exclude *Set
	// 按前缀长度分桶的 CIDR 表：匹配时对出现过的每种前缀长度查一次哈希表。
	v4     map[netip.Prefix]struct{}
	v6     map[netip.Prefix]struct{}
	v4bits []int
	v6bits []int
	// 端口规则和协议规则。条数很少，顺序扫描。
	ports  []portRule
	protos Proto
}

// Network 是传输层协议。
type Network uint8

const (
	TCP Network = 1 << iota
	UDP
)

func (n Network) String() string {
	switch n {
	case TCP:
		return "tcp"
	case UDP:
		return "udp"
	default:
		return ""
	}
}

// Proto 是从流量内容里识别出的应用层协议（位掩码）。
type Proto uint8

const (
	// STUN 包括 TURN：两者的报文格式相同。
	STUN Proto = 1 << iota
)

// ParseProto 解析 protocol: 规则里的协议名。
func ParseProto(s string) (Proto, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "stun", "turn":
		return STUN, true
	}
	return 0, false
}

func (p Proto) String() string {
	if p&STUN != 0 {
		return "stun"
	}
	return ""
}

type portRule struct {
	lo, hi uint16
	nets   Network // 适用的传输层协议，TCP|UDP 表示都算
}

// Target 是待分类的一个目标。Domain 需要已经规范化；没有的项留零值。
type Target struct {
	Domain string
	IP     netip.Addr
	Port   uint16
	Net    Network
	Proto  Proto
}

// MatchService 判断目标是否命中端口规则或协议规则。
func (s *Set) MatchService(t Target) bool {
	if s.protos&t.Proto != 0 {
		return true
	}
	if t.Port == 0 {
		return false
	}
	for _, r := range s.ports {
		if t.Port >= r.lo && t.Port <= r.hi && (t.Net == 0 || r.nets&t.Net != 0) {
			return true
		}
	}
	return false
}

// excludes 判断目标是否被这一类的 exclude: 规则排除。
func (s *Set) excludes(t Target) bool {
	ex := s.exclude
	if ex == nil {
		return false
	}
	return ex.MatchService(t) || (t.Domain != "" && ex.MatchDomain(t.Domain)) || ex.MatchIP(t.IP)
}

// parsePorts 解析 "53"、"3478-3479"、"53,853,3478-3479" 这样的端口写法。
func parsePorts(val string, nets Network) ([]portRule, error) {
	var out []portRule
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
		b, err2 := strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
		if err1 != nil || err2 != nil || a == 0 || a > b {
			return nil, fmt.Errorf("端口 %q 无法解析（写成 53、3478-3479 或 53,853 这样）", part)
		}
		out = append(out, portRule{uint16(a), uint16(b), nets})
	}
	return out, nil
}

type keywordRule struct {
	s     string
	group uint16
}

type regexpRule struct {
	re *regexp.Regexp
	// 预筛条件：正则要命中，域名必须以 suffix 结尾、并且包含 need。两者都可以为空（不预筛）。
	// 匹配前先做这两个字符串比较，绝大多数不相关的域名不必真的跑正则。
	suffix string
	need   string
	group  uint16
}

// requiredLiterals 从正则里取出域名必须具备的字面量，用作预筛条件。
//
// 只处理“整体是一个顺序连接”的正则：连接里直接出现的每一段字面量都是必须出现的。
// suffix 是紧挨在结尾锚点 $ 前面的那一段；need 是其中最长的一段。
// 顶层带“或”、不区分大小写、或者解析不了的正则，返回两个空串，不做预筛。
func requiredLiterals(pattern string) (suffix, need string) {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil || re.Op != syntax.OpConcat {
		return "", ""
	}
	n := len(re.Sub)
	for i, sub := range re.Sub {
		if sub.Op != syntax.OpLiteral || sub.Flags&syntax.FoldCase != 0 {
			continue
		}
		lit := string(sub.Rune)
		if len(lit) > len(need) {
			need = lit
		}
		if i == n-2 && re.Sub[n-1].Op == syntax.OpEndText {
			suffix = lit
		}
	}
	if need == suffix || len(need) < 3 {
		need = "" // 和后缀重复，或者太短、筛不掉什么
	}
	return suffix, need
}

func NewSet() *Set {
	return &Set{
		full:   map[string]uint16{},
		suffix: map[string]uint16{},
		kwSeen: map[string]struct{}{},
		reSeen: map[string]struct{}{},
		v4:     map[netip.Prefix]struct{}{},
		v6:     map[netip.Prefix]struct{}{},
	}
}

// Size 返回规则条数，用于日志和自检。
func (s *Set) Size() int {
	return len(s.full) + len(s.suffix) + len(s.keywords) + len(s.regexps) + len(s.v4) + len(s.v6) +
		len(s.ports) + bits.OnesCount8(uint8(s.protos))
}

// NormalizeDomain 转小写并去掉末尾的点。
func NormalizeDomain(d string) string {
	d = strings.TrimSuffix(d, ".")
	for i := 0; i < len(d); i++ {
		if c := d[i]; c >= 'A' && c <= 'Z' {
			return strings.ToLower(d)
		}
	}
	return d
}

// MatchDomain 判断域名是否命中。传入的域名需要先经过 NormalizeDomain。
func (s *Set) MatchDomain(d string) bool {
	_, ok := s.LookupDomain(d)
	return ok
}

// LookupDomain 判断域名是否命中，并返回命中规则的分组编号。
// 优先级：完整匹配，其次是最具体的后缀，然后是关键字和正则。
func (s *Set) LookupDomain(d string) (group uint16, ok bool) {
	if d == "" {
		return 0, false
	}
	group, ok = s.lookupDomain(d)
	if ok && s.exclude != nil && s.exclude.MatchDomain(d) {
		return 0, false
	}
	return group, ok
}

func (s *Set) lookupDomain(d string) (uint16, bool) {
	if g, ok := s.full[d]; ok {
		return g, true
	}
	if len(s.suffix) > 0 {
		rest := d
		for {
			if g, ok := s.suffix[rest]; ok {
				return g, true
			}
			i := strings.IndexByte(rest, '.')
			if i < 0 {
				break
			}
			rest = rest[i+1:]
		}
	}
	for _, k := range s.keywords {
		if strings.Contains(d, k.s) {
			return k.group, true
		}
	}
	for i := range s.regexps {
		r := &s.regexps[i]
		if (r.suffix != "" && !strings.HasSuffix(d, r.suffix)) || (r.need != "" && !strings.Contains(d, r.need)) {
			continue
		}
		if r.re.MatchString(d) {
			return r.group, true
		}
	}
	return 0, false
}

// MatchIP 判断 IP 是否落在某个 CIDR 里。
func (s *Set) MatchIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if s.exclude != nil && s.exclude.MatchIP(ip) {
		return false
	}
	ip = ip.Unmap()
	table, bits := s.v4, s.v4bits
	if ip.Is6() {
		table, bits = s.v6, s.v6bits
	}
	for _, b := range bits {
		p, err := ip.Prefix(b)
		if err != nil {
			continue
		}
		if _, ok := table[p]; ok {
			return true
		}
	}
	return false
}

func (s *Set) addPrefix(p netip.Prefix) {
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	table, bits := s.v4, &s.v4bits
	if p.Addr().Is6() {
		table, bits = s.v6, &s.v6bits
	}
	if _, ok := table[p]; ok {
		return
	}
	table[p] = struct{}{}
	for _, b := range *bits {
		if b == p.Bits() {
			return
		}
	}
	*bits = append(*bits, p.Bits())
}

// AddRule 解析并加入一条不带分组的规则。include 由调用方处理。
func (s *Set) AddRule(rule string) error { return s.AddRuleGroup(rule, 0) }

// putDomain 写入一条域名规则。同一条规则出现多次时保留已有的分组，
// 只有原来没有分组时才补上。
func putDomain(m map[string]uint16, key string, group uint16) {
	if old, ok := m[key]; !ok || old == 0 {
		m[key] = group
	}
}

// AddRuleGroup 解析并加入一条规则，域名类规则记入给定分组。
func (s *Set) AddRuleGroup(rule string, group uint16) error {
	rule = strings.TrimSpace(rule)
	if rest, ok := cutPrefixFold(rule, "exclude:"); ok {
		if s.exclude == nil {
			s.exclude = NewSet()
		}
		return s.exclude.AddRuleGroup(rest, 0)
	}
	if rule == "" {
		return nil
	}
	kind, val := "domain", rule
	if i := strings.IndexByte(rule, ':'); i > 0 {
		switch k := strings.ToLower(rule[:i]); k {
		case "domain", "full", "keyword", "regexp", "ip", "port", "tcp", "udp", "protocol":
			kind, val = k, rule[i+1:]
		}
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return fmt.Errorf("规则 %q 缺少内容", rule)
	}
	// 没写前缀时，能解析成 IP 或 CIDR 的按 IP 规则处理。
	if kind == "domain" {
		if _, err := netip.ParsePrefix(val); err == nil {
			kind = "ip"
		} else if _, err := netip.ParseAddr(val); err == nil {
			kind = "ip"
		}
	}
	switch kind {
	case "domain":
		if strings.ContainsAny(val, ":/ ") {
			// 例如前缀拼错（domian:）或者把 geosite: 写进了不支持它的地方。
			return fmt.Errorf("无法识别的规则 %q", rule)
		}
		s.addSuffix(val, group)
	case "full":
		s.addFull(val, group)
	case "keyword":
		s.addKeyword(val, group)
	case "regexp":
		return s.addRegexp(val, group)
	case "ip":
		if p, err := netip.ParsePrefix(val); err == nil {
			s.addPrefix(p)
		} else if a, err := netip.ParseAddr(val); err == nil {
			s.addPrefix(netip.PrefixFrom(a, a.BitLen()))
		} else {
			return fmt.Errorf("IP 规则 %q 无法解析", val)
		}
	case "port", "tcp", "udp":
		nets := TCP | UDP
		if kind == "tcp" {
			nets = TCP
		} else if kind == "udp" {
			nets = UDP
		}
		pr, err := parsePorts(val, nets)
		if err != nil {
			return fmt.Errorf("规则 %q：%w", rule, err)
		}
		s.ports = append(s.ports, pr...)
	case "protocol":
		p, ok := ParseProto(val)
		if !ok {
			return fmt.Errorf("规则 %q：不认识的协议 %q（目前只支持 stun）", rule, val)
		}
		s.protos |= p
	}
	return nil
}

func (s *Set) addSuffix(val string, group uint16) {
	putDomain(s.suffix, NormalizeDomain(strings.TrimPrefix(val, ".")), group)
}

func (s *Set) addFull(val string, group uint16) {
	putDomain(s.full, NormalizeDomain(val), group)
}

func (s *Set) addKeyword(val string, group uint16) {
	val = strings.ToLower(val)
	if _, dup := s.kwSeen[val]; dup {
		return
	}
	s.kwSeen[val] = struct{}{}
	s.keywords = append(s.keywords, keywordRule{val, group})
}

func (s *Set) addRegexp(val string, group uint16) error {
	if _, dup := s.reSeen[val]; dup {
		return nil
	}
	re, err := regexp.Compile(val)
	if err != nil {
		return fmt.Errorf("正则 %q 无法编译：%w", val, err)
	}
	s.reSeen[val] = struct{}{}
	suffix, need := requiredLiterals(val)
	s.regexps = append(s.regexps, regexpRule{re: re, suffix: suffix, need: need, group: group})
	return nil
}

// cutPrefixFold 是不区分大小写的 strings.CutPrefix。
func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return strings.TrimSpace(s[len(prefix):]), true
	}
	return s, false
}

// stripLine 去掉注释和行尾的 @属性。
func stripLine(line string) string {
	if i := strings.IndexByte(line, '#'); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	// regexp 规则里可能含空格或 @，只对其他规则裁剪属性。
	body, _ := cutPrefixFold(line, "exclude:")
	if _, isRe := cutPrefixFold(body, "regexp:"); !isRe {
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			line = line[:i]
		}
	}
	return line
}

// CuratedMarker 标记自己维护的规则文件（写在文件第一行）。
const CuratedMarker = "# tidegate:curated"

// Loader 从目录里按名字加载规则文件，并处理 include。
type Loader struct {
	Dir string
	// GroupID 把分组名映射成编号；为 nil 时所有规则都不带分组。
	GroupID func(name string) uint16
	// Geo 提供 geosite: 和 geoip: 规则引用的数据文件；为 nil 时这两种规则会报错。
	Geo *Geo
}

// AddRule 加入一条规则，除了 Set.AddRule 支持的写法，还处理 geosite: 和 geoip:
// （以及它们的 exclude: 形式）。供配置里的内联规则使用。
func (l *Loader) AddRule(set *Set, rule string) error {
	rule = strings.TrimSpace(rule)
	target := set
	if rest, ok := cutPrefixFold(rule, "exclude:"); ok {
		if set.exclude == nil {
			set.exclude = NewSet()
		}
		target, rule = set.exclude, rest
	}
	if handled, err := l.addGeo(target, rule, target == set); handled {
		return err
	}
	return target.AddRuleGroup(rule, 0)
}

// addGeo 处理 geosite: 和 geoip: 规则。grouped 表示是否给域名规则分配站点分组
// （排除集合不需要）。
func (l *Loader) addGeo(set *Set, rule string, grouped bool) (handled bool, err error) {
	if spec, ok := cutPrefixFold(rule, "geosite:"); ok {
		if l.Geo == nil {
			return true, fmt.Errorf("规则 %q 需要 geosite 数据，但没有配置 geodata.geosite", rule)
		}
		return true, l.Geo.addSite(set, spec, grouped)
	}
	if name, ok := cutPrefixFold(rule, "geoip:"); ok {
		if l.Geo == nil {
			return true, fmt.Errorf("规则 %q 需要 geoip 数据，但没有配置 geodata.geoip", rule)
		}
		return true, l.Geo.addIP(set, name)
	}
	return false, nil
}

// LoadInto 把名为 name 的规则文件（及其 include）加入 set。
func (l *Loader) LoadInto(set *Set, name string) error {
	return l.load(set, name, map[string]bool{})
}

// groupFor 决定一个规则文件里直接写出的规则属于哪个分组。
//
// 上游的服务列表（youtube、netflix、steam……）一个文件对应一个服务，文件名就是分组。
// 自己维护的文件和 category- 开头的大类文件是许多不相关站点的合集，不设分组，
// 其中的域名各自按可注册域名处理。
func (l *Loader) groupFor(name string, data []byte) uint16 {
	if l.GroupID == nil || strings.HasPrefix(name, "category-") || strings.HasPrefix(string(data), CuratedMarker) {
		return 0
	}
	return l.GroupID(name)
}

func (l *Loader) load(set *Set, name string, visiting map[string]bool) error {
	if name == "" || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return fmt.Errorf("规则文件名 %q 不合法", name)
	}
	if visiting[name] {
		return nil // 已经加载过，或存在循环引用
	}
	visiting[name] = true
	path := filepath.Join(l.Dir, name)
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		// 允许带 .txt 后缀存放
		data, err = os.ReadFile(path + ".txt")
	}
	if err != nil {
		return fmt.Errorf("打开规则文件 %q 失败：%w", name, err)
	}
	group := l.groupFor(name, data)

	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	ln := 0
	for sc.Scan() {
		ln++
		line := stripLine(sc.Text())
		if line == "" {
			continue
		}
		target := set
		if rest, ok := cutPrefixFold(line, "exclude:"); ok {
			// exclude:include:xxx 把整份列表加入排除集合。
			if set.exclude == nil {
				set.exclude = NewSet()
			}
			target, line = set.exclude, rest
		}
		if inc, ok := cutPrefixFold(line, "include:"); ok {
			sub := l
			if target != set {
				sub = &Loader{Dir: l.Dir} // 排除集合不需要分组
			}
			// 排除集合用独立的访问记录：同一份列表可以既被引入又被部分排除。
			v := visiting
			if target != set {
				v = map[string]bool{}
			}
			if err := sub.load(target, inc, v); err != nil {
				return fmt.Errorf("%s 第 %d 行：%w", name, ln, err)
			}
			continue
		}
		if handled, err := l.addGeo(target, line, target == set); handled {
			if err != nil {
				return fmt.Errorf("%s 第 %d 行：%w", name, ln, err)
			}
			continue
		}
		g := group
		if target != set {
			g = 0
		}
		if err := target.AddRuleGroup(line, g); err != nil {
			return fmt.Errorf("%s 第 %d 行：%w", name, ln, err)
		}
	}
	return sc.Err()
}

// Scan 校验一份规则文件的内容，返回其中 include 的名字和规则条数。
// 用于下载上游规则后、落盘前的检查。
func Scan(data []byte) (includes []string, count int, err error) {
	set := NewSet()
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	ln := 0
	for sc.Scan() {
		ln++
		line := stripLine(sc.Text())
		if line == "" {
			continue
		}
		body, _ := cutPrefixFold(line, "exclude:")
		if inc, ok := cutPrefixFold(body, "include:"); ok {
			includes = append(includes, inc)
			continue
		}
		if isGeoRule(body) {
			count++
			continue
		}
		if err := set.AddRule(line); err != nil {
			return nil, 0, fmt.Errorf("第 %d 行：%w", ln, err)
		}
		count++
	}
	return includes, count, sc.Err()
}
