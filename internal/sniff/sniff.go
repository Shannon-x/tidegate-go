// Package sniff 从连接的首包里取出域名：TLS ClientHello 的 SNI，或 HTTP 请求的 Host。
// 只在 SOCKS5 请求里给的是纯 IP、拿不到域名时使用。
package sniff

import (
	"bytes"
	"strings"
)

type Status uint8

const (
	// No 表示这段数据不是该协议，或者里面没有域名。
	No Status = iota
	// NeedMore 表示看起来是该协议，但数据还不完整。
	NeedMore
	// Found 表示已取得域名。
	Found
)

// Sniff 依次尝试 TLS 和 HTTP。
func Sniff(b []byte) (string, Status) {
	if len(b) == 0 {
		return "", NeedMore
	}
	if b[0] == 0x16 {
		return TLS(b)
	}
	return HTTP(b)
}

// TLS 解析 ClientHello 并返回 SNI。ClientHello 跨多个 TLS 记录时会先拼接。
func TLS(b []byte) (string, Status) {
	if len(b) < 5 {
		if len(b) > 0 && b[0] != 0x16 {
			return "", No
		}
		return "", NeedMore
	}
	if b[0] != 0x16 || b[1] != 0x03 {
		return "", No
	}
	recLen := int(b[3])<<8 | int(b[4])
	if recLen == 0 || recLen > 16384+256 {
		return "", No
	}
	if len(b) < 5+recLen {
		// 首个记录还没收全；先看握手头能不能确认是 ClientHello。
		if len(b) >= 6 && b[5] != 0x01 {
			return "", No
		}
		return "", NeedMore
	}
	rec := b[5 : 5+recLen]
	if len(rec) < 4 || rec[0] != 0x01 {
		return "", No
	}
	hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
	if hsLen > 65536 {
		return "", No
	}
	hs := rec[4:]
	if len(hs) < hsLen {
		// ClientHello 跨多个记录：把后续握手记录的内容拼起来。
		joined := append([]byte(nil), hs...)
		rest := b[5+recLen:]
		for len(joined) < hsLen {
			if len(rest) < 5 {
				return "", NeedMore
			}
			if rest[0] != 0x16 {
				return "", No
			}
			n := int(rest[3])<<8 | int(rest[4])
			if len(rest) < 5+n {
				return "", NeedMore
			}
			joined = append(joined, rest[5:5+n]...)
			rest = rest[5+n:]
		}
		hs = joined
	}
	return clientHelloSNI(hs[:hsLen])
}

func clientHelloSNI(h []byte) (string, Status) {
	// client_version(2) + random(32)
	if len(h) < 34 {
		return "", No
	}
	p := h[34:]
	skip := func(lenBytes int) bool {
		if len(p) < lenBytes {
			return false
		}
		n := 0
		for i := 0; i < lenBytes; i++ {
			n = n<<8 | int(p[i])
		}
		if len(p) < lenBytes+n {
			return false
		}
		p = p[lenBytes+n:]
		return true
	}
	// session_id, cipher_suites, compression_methods
	if !skip(1) || !skip(2) || !skip(1) {
		return "", No
	}
	if len(p) < 2 {
		return "", No // 没有扩展
	}
	extLen := int(p[0])<<8 | int(p[1])
	p = p[2:]
	if len(p) < extLen {
		return "", No
	}
	p = p[:extLen]
	for len(p) >= 4 {
		typ := int(p[0])<<8 | int(p[1])
		n := int(p[2])<<8 | int(p[3])
		if len(p) < 4+n {
			return "", No
		}
		body := p[4 : 4+n]
		p = p[4+n:]
		if typ != 0 {
			continue
		}
		// server_name_list
		if len(body) < 2 {
			return "", No
		}
		list := body[2:]
		for len(list) >= 3 {
			nameType := list[0]
			nameLen := int(list[1])<<8 | int(list[2])
			if len(list) < 3+nameLen {
				return "", No
			}
			if nameType == 0 {
				name := string(list[3 : 3+nameLen])
				if validHost(name) {
					return strings.ToLower(name), Found
				}
				return "", No
			}
			list = list[3+nameLen:]
		}
		return "", No
	}
	return "", No
}

var httpMethods = [][]byte{
	[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "),
	[]byte("OPTIONS "), []byte("PATCH "), []byte("CONNECT "), []byte("TRACE "),
}

// HTTP 解析明文 HTTP/1.x 请求头里的 Host。
func HTTP(b []byte) (string, Status) {
	matched := false
	for _, m := range httpMethods {
		if len(b) >= len(m) {
			if bytes.Equal(b[:len(m)], m) {
				matched = true
				break
			}
		} else if bytes.Equal(b, m[:len(b)]) {
			return "", NeedMore
		}
	}
	if !matched {
		return "", No
	}
	end := bytes.Index(b, []byte("\r\n\r\n"))
	head := b
	if end >= 0 {
		head = b[:end+2]
	}
	// 逐行找 Host 头（大小写不敏感）。
	rest := head
	first := true
	for {
		i := bytes.Index(rest, []byte("\r\n"))
		if i < 0 {
			break
		}
		line := rest[:i]
		rest = rest[i+2:]
		if first {
			first = false
			continue
		}
		if len(line) > 5 && (line[0] == 'H' || line[0] == 'h') && strings.EqualFold(string(line[:5]), "host:") {
			host := strings.TrimSpace(string(line[5:]))
			// 去掉端口；IPv6 字面量形如 [::1]:80
			if strings.HasPrefix(host, "[") {
				return "", No
			}
			if j := strings.LastIndexByte(host, ':'); j >= 0 {
				host = host[:j]
			}
			if validHost(host) {
				return strings.ToLower(host), Found
			}
			return "", No
		}
	}
	if end >= 0 {
		return "", No // 头部已完整但没有 Host
	}
	return "", NeedMore
}

// validHost 做最基本的合法性检查，并排除纯 IP（纯 IP 对分类没有额外帮助）。
func validHost(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	hasAlpha := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			hasAlpha = true
		case c >= '0' && c <= '9', c == '-', c == '.', c == '_':
		default:
			return false
		}
	}
	return hasAlpha && h[0] != '.' && strings.IndexByte(h, '.') > 0
}
