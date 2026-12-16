// Package socks5 实现 tidegate 入口用到的 SOCKS5 服务端协议（RFC 1928、RFC 1929）：
// 握手、CONNECT 与 UDP ASSOCIATE 请求解析，以及 UDP 数据报头的编解码。
package socks5

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
)

const (
	CmdConnect      = 0x01
	CmdUDPAssociate = 0x03

	RepSuccess            = 0x00
	RepGeneralFailure     = 0x01
	RepNotAllowed         = 0x02
	RepNetworkUnreachable = 0x03
	RepHostUnreachable    = 0x04
	RepCmdNotSupported    = 0x07
	RepAddrNotSupported   = 0x08

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

// Dest 是请求的目标：域名或 IP 二选一。
type Dest struct {
	Host string     // 域名；为空表示目标是 IP
	IP   netip.Addr // Host 为空时有效
	Port uint16
}

func (d Dest) String() string {
	if d.Host != "" {
		return d.Host + ":" + strconv.Itoa(int(d.Port))
	}
	return netip.AddrPortFrom(d.IP, d.Port).String()
}

// Request 是握手完成后的客户端请求。
type Request struct {
	Cmd  byte
	Dest Dest
}

var (
	ErrVersion = errors.New("socks5: 不是 SOCKS5 协议")
	ErrAuth    = errors.New("socks5: 认证失败")
)

// Handshake 完成方法协商、可选的用户名密码认证，并读取请求。
// username 为空表示不需要认证。
func Handshake(rw io.ReadWriter, username, password string) (Request, error) {
	var req Request
	var buf [262]byte

	if _, err := io.ReadFull(rw, buf[:2]); err != nil {
		return req, err
	}
	if buf[0] != 5 {
		return req, ErrVersion
	}
	n := int(buf[1])
	if _, err := io.ReadFull(rw, buf[:n]); err != nil {
		return req, err
	}
	want := byte(0x00)
	if username != "" {
		want = 0x02
	}
	ok := false
	for _, m := range buf[:n] {
		if m == want {
			ok = true
			break
		}
	}
	if !ok {
		rw.Write([]byte{5, 0xff})
		return req, ErrAuth
	}
	if _, err := rw.Write([]byte{5, want}); err != nil {
		return req, err
	}

	if want == 0x02 {
		// RFC 1929: VER ULEN UNAME PLEN PASSWD
		if _, err := io.ReadFull(rw, buf[:2]); err != nil {
			return req, err
		}
		if buf[0] != 1 {
			return req, ErrAuth
		}
		ulen := int(buf[1])
		if _, err := io.ReadFull(rw, buf[:ulen+1]); err != nil {
			return req, err
		}
		user := string(buf[:ulen])
		plen := int(buf[ulen])
		if _, err := io.ReadFull(rw, buf[:plen]); err != nil {
			return req, err
		}
		pass := string(buf[:plen])
		uok := subtle.ConstantTimeCompare([]byte(user), []byte(username))
		pok := subtle.ConstantTimeCompare([]byte(pass), []byte(password))
		if uok&pok != 1 {
			rw.Write([]byte{1, 1})
			return req, ErrAuth
		}
		if _, err := rw.Write([]byte{1, 0}); err != nil {
			return req, err
		}
	}

	// VER CMD RSV ATYP
	if _, err := io.ReadFull(rw, buf[:4]); err != nil {
		return req, err
	}
	if buf[0] != 5 {
		return req, ErrVersion
	}
	req.Cmd = buf[1]
	switch buf[3] {
	case atypIPv4:
		if _, err := io.ReadFull(rw, buf[:6]); err != nil {
			return req, err
		}
		req.Dest.IP = netip.AddrFrom4([4]byte(buf[:4]))
		req.Dest.Port = uint16(buf[4])<<8 | uint16(buf[5])
	case atypIPv6:
		if _, err := io.ReadFull(rw, buf[:18]); err != nil {
			return req, err
		}
		req.Dest.IP = netip.AddrFrom16([16]byte(buf[:16])).Unmap()
		req.Dest.Port = uint16(buf[16])<<8 | uint16(buf[17])
	case atypDomain:
		if _, err := io.ReadFull(rw, buf[:1]); err != nil {
			return req, err
		}
		l := int(buf[0])
		if _, err := io.ReadFull(rw, buf[:l+2]); err != nil {
			return req, err
		}
		host := string(buf[:l])
		req.Dest.Port = uint16(buf[l])<<8 | uint16(buf[l+1])
		// 有些客户端会把 IP 当作域名类型发过来。
		if ip, err := netip.ParseAddr(host); err == nil {
			req.Dest.IP = ip.Unmap()
		} else {
			req.Dest.Host = host
		}
	default:
		WriteReply(rw, RepAddrNotSupported, netip.AddrPort{})
		return req, fmt.Errorf("socks5: 不支持的地址类型 %#x", buf[3])
	}
	return req, nil
}

// WriteReply 发送应答。bind 无效时填 0.0.0.0:0。
func WriteReply(w io.Writer, rep byte, bind netip.AddrPort) error {
	var b [22]byte
	b[0], b[1], b[2] = 5, rep, 0
	if !bind.IsValid() {
		b[3] = atypIPv4
		_, err := w.Write(b[:10])
		return err
	}
	a := bind.Addr().Unmap()
	if a.Is4() {
		b[3] = atypIPv4
		ip := a.As4()
		copy(b[4:], ip[:])
		b[8], b[9] = byte(bind.Port()>>8), byte(bind.Port())
		_, err := w.Write(b[:10])
		return err
	}
	b[3] = atypIPv6
	ip := a.As16()
	copy(b[4:], ip[:])
	b[20], b[21] = byte(bind.Port()>>8), byte(bind.Port())
	_, err := w.Write(b[:22])
	return err
}

// MaxUDPHeader 是 UDP 数据报头的最大长度（IPv6 地址时）。
const MaxUDPHeader = 22

// ParseUDP 解析客户端发来的 UDP 数据报，返回目标和负载的起始偏移。
// 分片数据报（FRAG != 0）不支持，返回错误。
func ParseUDP(b []byte) (Dest, int, error) {
	var d Dest
	if len(b) < 4 {
		return d, 0, io.ErrUnexpectedEOF
	}
	if b[2] != 0 {
		return d, 0, errors.New("socks5: 不支持 UDP 分片")
	}
	switch b[3] {
	case atypIPv4:
		if len(b) < 10 {
			return d, 0, io.ErrUnexpectedEOF
		}
		d.IP = netip.AddrFrom4([4]byte(b[4:8]))
		d.Port = uint16(b[8])<<8 | uint16(b[9])
		return d, 10, nil
	case atypIPv6:
		if len(b) < 22 {
			return d, 0, io.ErrUnexpectedEOF
		}
		d.IP = netip.AddrFrom16([16]byte(b[4:20])).Unmap()
		d.Port = uint16(b[20])<<8 | uint16(b[21])
		return d, 22, nil
	case atypDomain:
		if len(b) < 5 {
			return d, 0, io.ErrUnexpectedEOF
		}
		l := int(b[4])
		if len(b) < 5+l+2 {
			return d, 0, io.ErrUnexpectedEOF
		}
		host := string(b[5 : 5+l])
		d.Port = uint16(b[5+l])<<8 | uint16(b[5+l+1])
		if ip, err := netip.ParseAddr(host); err == nil {
			d.IP = ip.Unmap()
		} else {
			d.Host = host
		}
		return d, 5 + l + 2, nil
	}
	return d, 0, fmt.Errorf("socks5: 不支持的地址类型 %#x", b[3])
}

// UDPHeaderLen 只计算 UDP 数据报头的长度，不解析地址。
func UDPHeaderLen(b []byte) (int, error) {
	if len(b) < 5 {
		return 0, io.ErrUnexpectedEOF
	}
	if b[2] != 0 {
		return 0, errors.New("socks5: 不支持 UDP 分片")
	}
	var n int
	switch b[3] {
	case atypIPv4:
		n = 10
	case atypIPv6:
		n = 22
	case atypDomain:
		n = 5 + int(b[4]) + 2
	default:
		return 0, fmt.Errorf("socks5: 不支持的地址类型 %#x", b[3])
	}
	if len(b) < n {
		return 0, io.ErrUnexpectedEOF
	}
	return n, nil
}

// PutUDPHeader 把来源地址编码成 UDP 数据报头，写在 b 的末尾并返回头部长度。
// 调用方在负载前预留 MaxUDPHeader 字节，然后把头部紧贴负载放置，避免拷贝负载。
func PutUDPHeader(b []byte, src netip.AddrPort) int {
	a := src.Addr().Unmap()
	if a.Is4() {
		h := b[len(b)-10:]
		h[0], h[1], h[2], h[3] = 0, 0, 0, atypIPv4
		ip := a.As4()
		copy(h[4:], ip[:])
		h[8], h[9] = byte(src.Port()>>8), byte(src.Port())
		return 10
	}
	h := b[len(b)-22:]
	h[0], h[1], h[2], h[3] = 0, 0, 0, atypIPv6
	ip := a.As16()
	copy(h[4:], ip[:])
	h[20], h[21] = byte(src.Port()>>8), byte(src.Port())
	return 22
}
