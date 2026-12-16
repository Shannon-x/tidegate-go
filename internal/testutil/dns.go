// Package testutil 提供测试和本地模拟环境用的小工具。
package testutil

import (
	"net"
	"net/netip"
	"strings"
)

// ServeDNS 在 conn 上应答 A 记录查询。records 的键是小写域名；
// 以 "*." 开头的键匹配该后缀下的任意子域名。查不到的名字返回 NXDOMAIN。
func ServeDNS(conn net.PacketConn, records map[string]netip.Addr) {
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		if resp := answer(buf[:n], records); resp != nil {
			conn.WriteTo(resp, from)
		}
	}
}

func lookup(name string, records map[string]netip.Addr) (netip.Addr, bool) {
	if a, ok := records[name]; ok {
		return a, true
	}
	rest := name
	for {
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			return netip.Addr{}, false
		}
		rest = rest[i+1:]
		if a, ok := records["*."+rest]; ok {
			return a, true
		}
	}
}

func answer(q []byte, records map[string]netip.Addr) []byte {
	if len(q) < 12 || q[2]&0x80 != 0 || int(q[4])<<8|int(q[5]) != 1 {
		return nil
	}
	// 解析问题段里的域名
	var labels []string
	p := 12
	for {
		if p >= len(q) {
			return nil
		}
		l := int(q[p])
		p++
		if l == 0 {
			break
		}
		if l > 63 || p+l > len(q) {
			return nil
		}
		labels = append(labels, strings.ToLower(string(q[p:p+l])))
		p += l
	}
	if p+4 > len(q) {
		return nil
	}
	qtype := int(q[p])<<8 | int(q[p+1])
	qend := p + 4
	name := strings.Join(labels, ".")

	resp := make([]byte, 0, qend+16)
	resp = append(resp, q[0], q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0)
	resp = append(resp, q[12:qend]...)
	addr, ok := lookup(name, records)
	if !ok {
		resp[3] = 0x83 // NXDOMAIN
		return resp
	}
	if qtype == 1 && addr.Is4() {
		resp[7] = 1
		ip := addr.As4()
		resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		resp = append(resp, ip[:]...)
	}
	return resp
}
