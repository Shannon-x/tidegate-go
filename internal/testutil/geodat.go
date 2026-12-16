package testutil

import "net/netip"

// GeoDomain 是测试用 geosite 数据里的一条规则。Type 与 geosite.dat 一致：
// 0 关键字、1 正则、2 域名及子域名、3 完整匹配。
type GeoDomain struct {
	Type  int
	Value string
	Attrs []string
}

type GeoCategory struct {
	Name    string
	Domains []GeoDomain
}

type GeoIPCategory struct {
	Name  string
	CIDRs []string
}

func pbVarint(b []byte, x uint64) []byte {
	for x >= 0x80 {
		b = append(b, byte(x)|0x80)
		x >>= 7
	}
	return append(b, byte(x))
}

func pbBytes(b []byte, field int, v []byte) []byte {
	b = pbVarint(b, uint64(field)<<3|2)
	b = pbVarint(b, uint64(len(v)))
	return append(b, v...)
}

func pbUint(b []byte, field int, v uint64) []byte {
	b = pbVarint(b, uint64(field)<<3)
	return pbVarint(b, v)
}

// BuildGeoSite 生成一份 geosite.dat 格式的数据。和真实文件一样，等于默认值的字段不写出
// （类型 0 的规则没有 type 字段）。
func BuildGeoSite(cats []GeoCategory) []byte {
	var out []byte
	for _, c := range cats {
		entry := pbBytes(nil, 1, []byte(c.Name))
		for _, d := range c.Domains {
			var dom []byte
			if d.Type != 0 {
				dom = pbUint(dom, 1, uint64(d.Type))
			}
			dom = pbBytes(dom, 2, []byte(d.Value))
			for _, a := range d.Attrs {
				attr := pbBytes(nil, 1, []byte(a))
				attr = pbUint(attr, 2, 1) // bool_value = true
				dom = pbBytes(dom, 3, attr)
			}
			entry = pbBytes(entry, 2, dom)
		}
		out = pbBytes(out, 1, entry)
	}
	return out
}

// BuildGeoIP 生成一份 geoip.dat 格式的数据。
func BuildGeoIP(cats []GeoIPCategory) []byte {
	var out []byte
	for _, c := range cats {
		entry := pbBytes(nil, 1, []byte(c.Name))
		for _, s := range c.CIDRs {
			p := netip.MustParsePrefix(s)
			cidr := pbBytes(nil, 1, p.Addr().AsSlice())
			cidr = pbUint(cidr, 2, uint64(p.Bits()))
			entry = pbBytes(entry, 2, cidr)
		}
		out = pbBytes(out, 1, entry)
	}
	return out
}
