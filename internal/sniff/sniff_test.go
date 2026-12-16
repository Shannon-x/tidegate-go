package sniff

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// clientHello 用标准库的 TLS 客户端生成一个真实的 ClientHello。
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: serverName, InsecureSkipVerify: true}) // 仅用于生成测试数据
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Handshake()
	}()
	buf := make([]byte, 16384)
	b.SetReadDeadline(time.Now().Add(2 * time.Second))
	n := 0
	for {
		m, err := b.Read(buf[n:])
		n += m
		if err != nil {
			t.Fatalf("读取 ClientHello 失败：%v", err)
		}
		if n >= 5 && n >= 5+(int(buf[3])<<8|int(buf[4])) {
			return buf[:n]
		}
	}
}

func TestTLSSNI(t *testing.T) {
	hello := clientHello(t, "Chat.OpenAI.com")
	host, st := Sniff(hello)
	if st != Found || host != "chat.openai.com" {
		t.Fatalf("Sniff = %q, %v；期望取到 chat.openai.com", host, st)
	}
	// 任何截断的前缀都应报告 NeedMore，而不是误判或越界。
	for i := 0; i < len(hello); i++ {
		if _, st := Sniff(hello[:i]); st != NeedMore {
			t.Fatalf("前 %d 字节应为 NeedMore，得到 %v", i, st)
		}
	}
}

func TestTLSSplitAcrossRecords(t *testing.T) {
	hello := clientHello(t, "claude.ai")
	body := hello[5:]
	cut := len(body) / 2
	rec := func(p []byte) []byte {
		return append([]byte{0x16, 0x03, 0x01, byte(len(p) >> 8), byte(len(p))}, p...)
	}
	split := append(rec(body[:cut]), rec(body[cut:])...)
	host, st := Sniff(split)
	if st != Found || host != "claude.ai" {
		t.Fatalf("跨记录的 ClientHello：Sniff = %q, %v", host, st)
	}
	if _, st := Sniff(split[:5+cut+3]); st != NeedMore {
		t.Fatalf("第二个记录未收全时应为 NeedMore，得到 %v", st)
	}
}

func TestTLSNoSNI(t *testing.T) {
	hello := clientHello(t, "") // 标准库在 ServerName 为空时不发送 SNI
	if host, st := Sniff(hello); st != No || host != "" {
		t.Fatalf("没有 SNI 时应为 No，得到 %q, %v", host, st)
	}
}

func TestHTTPHost(t *testing.T) {
	cases := []struct {
		in   string
		host string
		st   Status
	}{
		{"GET / HTTP/1.1\r\nHost: Example.com\r\nUser-Agent: x\r\n\r\n", "example.com", Found},
		{"POST /a HTTP/1.1\r\nAccept: */*\r\nhost:api.example.com:8080\r\n\r\n", "api.example.com", Found},
		{"GET / HTTP/1.1\r\nHost: exa", "", NeedMore},
		{"GE", "", NeedMore},
		{"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n", "", No},
		{"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n", "", No},
		{"SSH-2.0-OpenSSH_9.6\r\n", "", No},
		{"\x05\x01\x00", "", No},
	}
	for _, c := range cases {
		host, st := Sniff([]byte(c.in))
		if host != c.host || st != c.st {
			t.Errorf("Sniff(%q) = %q, %v；期望 %q, %v", c.in, host, st, c.host, c.st)
		}
	}
}

// 任意输入都不能让解析器崩溃。
func FuzzSniff(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a.com\r\n\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) { Sniff(b) })
}
