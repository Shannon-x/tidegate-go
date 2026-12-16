package exit

import (
	"errors"
	"net/netip"
)

// ErrForbidden 表示目标地址属于不允许用户访问的范围（本机、内网等）。
var ErrForbidden = errors.New("目标地址不允许访问")

// special 是不应由用户访问的地址段：本机、内网、链路本地、运营商级 NAT、组播和保留地址。
// 程序后面连着本机和主线一侧的内网；不拦的话，任何一个用户都能经它
// 访问本机的管理接口、本机其他服务的端口，或主线路由器的后台。
// 文档用地址段（192.0.2.0/24 等）没有安全意义，不在其中。
var special = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3",
		"::/127", "64:ff9b::/96", "64:ff9b:1::/48", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// IsSpecial 报告地址是否落在 special 里。IPv4 映射的 IPv6 地址按 IPv4 判断。
func IsSpecial(a netip.Addr) bool {
	if !a.IsValid() {
		return true
	}
	a = a.Unmap().WithZone("")
	for _, p := range special {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Allowed 报告转发的流量能否经该出口发往这个地址。
func (e *Exit) Allowed(a netip.Addr) bool { return !e.Guard || !IsSpecial(a) }
