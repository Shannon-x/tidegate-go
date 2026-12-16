// Package geodata 读取 v2fly 格式的 geosite.dat 和 geoip.dat。
//
// 两个文件都是 protobuf 编码，结构很简单，这里直接按线格式解码，不引入 protobuf 依赖：
//
//	GeoSiteList { repeated GeoSite entry = 1; }
//	GeoSite     { string country_code = 1; repeated Domain domain = 2; }
//	Domain      { Type type = 1; string value = 2; repeated Attribute attribute = 3; }
//	Attribute   { string key = 1; bool bool_value = 2; int64 int_value = 3; }
//
//	GeoIPList { repeated GeoIP entry = 1; }
//	GeoIP     { string country_code = 1; repeated CIDR cidr = 2; }
//	CIDR      { bytes ip = 1; uint32 prefix = 2; }
//
// 文件内容来自外部下载，解码时对每个长度都做边界检查，损坏的文件只会报错，不会越界。
package geodata

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
)

// MaxFileSize 是允许读取的数据文件上限。常见的 geosite.dat 在 2 到 12 MB，geoip.dat 在 20 MB 左右。
const MaxFileSize = 256 << 20

var errTruncated = errors.New("数据不完整或已损坏")

// DomainType 是 geosite.dat 里一条域名规则的类型，数值与 protobuf 定义一致。
type DomainType uint8

const (
	Keyword DomainType = 0 // 域名里包含该字符串
	Regexp  DomainType = 1 // 正则
	Suffix  DomainType = 2 // 域名及其所有子域名
	Full    DomainType = 3 // 只匹配这一个域名
)

// Domain 是 geosite.dat 里的一条规则。
type Domain struct {
	Type  DomainType
	Value string
	// Attrs 是规则带的属性名（如 cn、ads），多数规则没有。
	Attrs []string
}

// HasAttr 判断规则是否带有某个属性。
func (d *Domain) HasAttr(name string) bool {
	for _, a := range d.Attrs {
		if a == name {
			return true
		}
	}
	return false
}

// ---- protobuf 线格式 ----

type reader struct {
	b []byte
}

func (r *reader) done() bool { return len(r.b) == 0 }

func (r *reader) varint() (uint64, error) {
	var x uint64
	for i := 0; i < len(r.b) && i < 10; i++ {
		c := r.b[i]
		x |= uint64(c&0x7f) << (7 * uint(i))
		if c < 0x80 {
			r.b = r.b[i+1:]
			return x, nil
		}
	}
	return 0, errTruncated
}

// field 读出下一个字段的编号和线类型。
func (r *reader) field() (num uint64, wire uint8, err error) {
	tag, err := r.varint()
	if err != nil {
		return 0, 0, err
	}
	return tag >> 3, uint8(tag & 7), nil
}

func (r *reader) bytes() ([]byte, error) {
	n, err := r.varint()
	if err != nil {
		return nil, err
	}
	if n > uint64(len(r.b)) {
		return nil, errTruncated
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, nil
}

func (r *reader) skip(wire uint8) error {
	switch wire {
	case 0:
		_, err := r.varint()
		return err
	case 1:
		if len(r.b) < 8 {
			return errTruncated
		}
		r.b = r.b[8:]
	case 2:
		_, err := r.bytes()
		return err
	case 5:
		if len(r.b) < 4 {
			return errTruncated
		}
		r.b = r.b[4:]
	default:
		return fmt.Errorf("不支持的 protobuf 线类型 %d", wire)
	}
	return nil
}

// entry 是文件顶层的一个分类：名字，以及尚未解码的条目数据。
type entry struct {
	name  string
	body  []byte
	count int
}

// index 扫描文件顶层，取出每个分类的名字和条目数，条目本身留到用的时候再解码。
func index(data []byte) (map[string]*entry, []string, error) {
	byName := map[string]*entry{}
	var names []string
	r := reader{data}
	for !r.done() {
		num, wire, err := r.field()
		if err != nil {
			return nil, nil, err
		}
		if num != 1 || wire != 2 {
			if err := r.skip(wire); err != nil {
				return nil, nil, err
			}
			continue
		}
		body, err := r.bytes()
		if err != nil {
			return nil, nil, err
		}
		e := &entry{body: body}
		er := reader{body}
		for !er.done() {
			num, wire, err := er.field()
			if err != nil {
				return nil, nil, err
			}
			switch {
			case num == 1 && wire == 2:
				b, err := er.bytes()
				if err != nil {
					return nil, nil, err
				}
				e.name = strings.ToLower(string(b))
			case num == 2 && wire == 2:
				if _, err := er.bytes(); err != nil {
					return nil, nil, err
				}
				e.count++
			default:
				if err := er.skip(wire); err != nil {
					return nil, nil, err
				}
			}
		}
		if e.name == "" {
			continue
		}
		if old, ok := byName[e.name]; ok {
			// 同名分类出现多次时合并（protobuf 允许这样拼接）。
			old.body = append(append([]byte{}, old.body...), e.body...)
			old.count += e.count
			continue
		}
		byName[e.name] = e
		names = append(names, e.name)
	}
	if len(names) == 0 {
		return nil, nil, errors.New("文件里没有任何分类，可能不是 geosite/geoip 数据文件")
	}
	sort.Strings(names)
	return byName, names, nil
}

func readFile(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > MaxFileSize {
		return nil, fmt.Errorf("%s 有 %d MB，超过上限 %d MB", path, st.Size()>>20, MaxFileSize>>20)
	}
	return os.ReadFile(path)
}

// ---- geosite ----

// Sites 是一份已建立索引的 geosite.dat。
type Sites struct {
	Path   string
	byName map[string]*entry
	names  []string
}

// LoadSites 读取并索引一份 geosite.dat。
func LoadSites(path string) (*Sites, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	s, err := ParseSites(data)
	if err != nil {
		return nil, fmt.Errorf("解析 %s 失败：%w", path, err)
	}
	s.Path = path
	return s, nil
}

// ParseSites 索引内存里的一份 geosite 数据。data 之后不能再被修改。
func ParseSites(data []byte) (*Sites, error) {
	byName, names, err := index(data)
	if err != nil {
		return nil, err
	}
	return &Sites{byName: byName, names: names}, nil
}

// Names 返回全部分类名（小写，按字母序）。
func (s *Sites) Names() []string { return s.names }

// Count 返回某个分类的规则条数；分类不存在时 ok 为 false。
func (s *Sites) Count(name string) (n int, ok bool) {
	e, ok := s.byName[strings.ToLower(name)]
	if !ok {
		return 0, false
	}
	return e.count, true
}

// Each 依次解码某个分类里的规则并交给 fn。传给 fn 的 Domain 只在调用期间有效。
func (s *Sites) Each(name string, fn func(d *Domain) error) error {
	e, ok := s.byName[strings.ToLower(name)]
	if !ok {
		return fmt.Errorf("geosite 里没有分类 %q", name)
	}
	r := reader{e.body}
	var d Domain
	for !r.done() {
		num, wire, err := r.field()
		if err != nil {
			return err
		}
		if num != 2 || wire != 2 {
			if err := r.skip(wire); err != nil {
				return err
			}
			continue
		}
		body, err := r.bytes()
		if err != nil {
			return err
		}
		if err := decodeDomain(body, &d); err != nil {
			return fmt.Errorf("geosite:%s：%w", e.name, err)
		}
		if d.Value == "" {
			continue
		}
		if err := fn(&d); err != nil {
			return err
		}
	}
	return nil
}

func decodeDomain(b []byte, d *Domain) error {
	d.Type, d.Value, d.Attrs = Suffix, "", d.Attrs[:0]
	// proto3 里等于默认值的字段不写出：没有 type 字段就是 0（关键字）。
	typ := uint64(0)
	r := reader{b}
	for !r.done() {
		num, wire, err := r.field()
		if err != nil {
			return err
		}
		switch {
		case num == 1 && wire == 0:
			if typ, err = r.varint(); err != nil {
				return err
			}
		case num == 2 && wire == 2:
			v, err := r.bytes()
			if err != nil {
				return err
			}
			d.Value = string(v)
		case num == 3 && wire == 2:
			ab, err := r.bytes()
			if err != nil {
				return err
			}
			ar := reader{ab}
			for !ar.done() {
				num, wire, err := ar.field()
				if err != nil {
					return err
				}
				if num == 1 && wire == 2 {
					k, err := ar.bytes()
					if err != nil {
						return err
					}
					d.Attrs = append(d.Attrs, strings.ToLower(string(k)))
					continue
				}
				if err := ar.skip(wire); err != nil {
					return err
				}
			}
		default:
			if err := r.skip(wire); err != nil {
				return err
			}
		}
	}
	if typ > 3 {
		return fmt.Errorf("未知的域名规则类型 %d", typ)
	}
	d.Type = DomainType(typ)
	return nil
}

// ---- geoip ----

// IPs 是一份已建立索引的 geoip.dat。
type IPs struct {
	Path   string
	byName map[string]*entry
	names  []string
}

// LoadIPs 读取并索引一份 geoip.dat。
func LoadIPs(path string) (*IPs, error) {
	data, err := readFile(path)
	if err != nil {
		return nil, err
	}
	g, err := ParseIPs(data)
	if err != nil {
		return nil, fmt.Errorf("解析 %s 失败：%w", path, err)
	}
	g.Path = path
	return g, nil
}

// ParseIPs 索引内存里的一份 geoip 数据。data 之后不能再被修改。
func ParseIPs(data []byte) (*IPs, error) {
	byName, names, err := index(data)
	if err != nil {
		return nil, err
	}
	return &IPs{byName: byName, names: names}, nil
}

// Names 返回全部分类名（小写，按字母序）。
func (g *IPs) Names() []string { return g.names }

// Count 返回某个分类的地址段条数；分类不存在时 ok 为 false。
func (g *IPs) Count(name string) (n int, ok bool) {
	e, ok := g.byName[strings.ToLower(name)]
	if !ok {
		return 0, false
	}
	return e.count, true
}

// Each 依次解码某个分类里的地址段并交给 fn。
func (g *IPs) Each(name string, fn func(p netip.Prefix) error) error {
	e, ok := g.byName[strings.ToLower(name)]
	if !ok {
		return fmt.Errorf("geoip 里没有分类 %q", name)
	}
	r := reader{e.body}
	for !r.done() {
		num, wire, err := r.field()
		if err != nil {
			return err
		}
		if num != 2 || wire != 2 {
			if err := r.skip(wire); err != nil {
				return err
			}
			continue
		}
		body, err := r.bytes()
		if err != nil {
			return err
		}
		p, err := decodeCIDR(body)
		if err != nil {
			return fmt.Errorf("geoip:%s：%w", e.name, err)
		}
		if err := fn(p); err != nil {
			return err
		}
	}
	return nil
}

func decodeCIDR(b []byte) (netip.Prefix, error) {
	var ip []byte
	var bits uint64
	r := reader{b}
	for !r.done() {
		num, wire, err := r.field()
		if err != nil {
			return netip.Prefix{}, err
		}
		switch {
		case num == 1 && wire == 2:
			if ip, err = r.bytes(); err != nil {
				return netip.Prefix{}, err
			}
		case num == 2 && wire == 0:
			if bits, err = r.varint(); err != nil {
				return netip.Prefix{}, err
			}
		default:
			if err := r.skip(wire); err != nil {
				return netip.Prefix{}, err
			}
		}
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("地址长度 %d 不是 4 或 16", len(ip))
	}
	if bits > uint64(addr.BitLen()) {
		return netip.Prefix{}, fmt.Errorf("前缀长度 %d 超出范围", bits)
	}
	return netip.PrefixFrom(addr, int(bits)).Masked(), nil
}
