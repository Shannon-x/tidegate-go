package socks5

import (
	"bytes"
	"net/netip"
	"testing"
)

type rw struct {
	in  *bytes.Reader
	out bytes.Buffer
}

func (r *rw) Read(p []byte) (int, error)  { return r.in.Read(p) }
func (r *rw) Write(p []byte) (int, error) { return r.out.Write(p) }

func TestHandshakeConnectDomain(t *testing.T) {
	in := []byte{5, 1, 0, 5, 1, 0, 3, 11}
	in = append(in, "example.com"...)
	in = append(in, 0x01, 0xbb)
	c := &rw{in: bytes.NewReader(in)}
	req, err := Handshake(c, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if req.Cmd != CmdConnect || req.Dest.Host != "example.com" || req.Dest.Port != 443 {
		t.Fatalf("解析结果不对：%+v", req)
	}
	if !bytes.Equal(c.out.Bytes(), []byte{5, 0}) {
		t.Fatalf("方法协商应答不对：%v", c.out.Bytes())
	}
}

func TestHandshakeIPAndAuth(t *testing.T) {
	in := []byte{5, 2, 0, 2, 1, 2, 'u', '1', 2, 'p', 'w', 5, 3, 0, 1, 10, 0, 0, 7, 0, 53}
	c := &rw{in: bytes.NewReader(in)}
	req, err := Handshake(c, "u1", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if req.Cmd != CmdUDPAssociate || req.Dest.IP != netip.MustParseAddr("10.0.0.7") || req.Dest.Port != 53 {
		t.Fatalf("解析结果不对：%+v", req)
	}
	// 密码错误
	bad := []byte{5, 1, 2, 1, 2, 'u', '1', 2, 'x', 'x'}
	if _, err := Handshake(&rw{in: bytes.NewReader(bad)}, "u1", "pw"); err != ErrAuth {
		t.Fatalf("密码错误应返回 ErrAuth，得到 %v", err)
	}
	// 要求认证但客户端只提供“无认证”
	if _, err := Handshake(&rw{in: bytes.NewReader([]byte{5, 1, 0})}, "u1", "pw"); err != ErrAuth {
		t.Fatalf("应返回 ErrAuth，得到 %v", err)
	}
}

func TestHandshakeIPAsDomain(t *testing.T) {
	in := []byte{5, 1, 0, 5, 1, 0, 3, 7}
	in = append(in, "1.2.3.4"...)
	in = append(in, 0, 80)
	req, err := Handshake(&rw{in: bytes.NewReader(in)}, "", "")
	if err != nil || req.Dest.Host != "" || req.Dest.IP != netip.MustParseAddr("1.2.3.4") {
		t.Fatalf("写成域名类型的 IP 应被识别为 IP：%+v, %v", req, err)
	}
}

func TestUDPHeaderRoundTrip(t *testing.T) {
	for _, src := range []string{"8.8.8.8:53", "[2001:db8::1]:443"} {
		ap := netip.MustParseAddrPort(src)
		payload := []byte("hello")
		buf := make([]byte, MaxUDPHeader+len(payload))
		copy(buf[MaxUDPHeader:], payload)
		hlen := PutUDPHeader(buf[:MaxUDPHeader], ap)
		pkt := buf[MaxUDPHeader-hlen:]

		n, err := UDPHeaderLen(pkt)
		if err != nil || n != hlen {
			t.Fatalf("UDPHeaderLen = %d, %v；期望 %d", n, err, hlen)
		}
		d, off, err := ParseUDP(pkt)
		if err != nil || off != hlen || d.IP != ap.Addr() || d.Port != ap.Port() || d.Host != "" {
			t.Fatalf("ParseUDP(%s) = %+v, %d, %v", src, d, off, err)
		}
		if string(pkt[off:]) != "hello" {
			t.Fatal("负载被破坏")
		}
	}
	// 域名目标
	pkt := append([]byte{0, 0, 0, 3, 5}, "a.com"...)
	pkt = append(pkt, 0x01, 0xbb, 'x')
	d, off, err := ParseUDP(pkt)
	if err != nil || d.Host != "a.com" || d.Port != 443 || string(pkt[off:]) != "x" {
		t.Fatalf("域名目标解析不对：%+v, %d, %v", d, off, err)
	}
	// 分片与截断
	if _, _, err := ParseUDP([]byte{0, 0, 1, 1, 1, 2, 3, 4, 0, 53}); err == nil {
		t.Error("分片数据报应当被拒绝")
	}
	for i := 0; i < len(pkt)-1; i++ {
		if _, err := UDPHeaderLen(pkt[:i]); err == nil {
			t.Errorf("截断到 %d 字节应当报错", i)
		}
	}
}

func FuzzParseUDP(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 9})
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseUDP(b)
		UDPHeaderLen(b)
	})
}
