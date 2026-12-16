package sniff

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/rand"
	"testing"

	"tidegate/internal/testutil"
)

// RFC 9001 附录 A.1 给出的客户端 Initial 密钥，用来核对密钥推导。
func TestQUICInitialKeysRFC9001(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	initial := hkdfExtract(quicSaltV1, dcid)
	if got := hex.EncodeToString(initial); got != "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44" {
		t.Fatalf("initial_secret = %s", got)
	}
	client := hkdfExpandLabel(initial, "client in", 32)
	if got := hex.EncodeToString(client); got != "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea" {
		t.Fatalf("client_initial_secret = %s", got)
	}
	for label, want := range map[string]string{
		"quic key": "1f369613dd76d5467730efcbe3b1a22d",
		"quic iv":  "fa044b2f42a3fd3b46fb255c",
		"quic hp":  "9f50449e04a0e810283a1e9933adedd2",
	} {
		if got := hex.EncodeToString(hkdfExpandLabel(client, label, len(want)/2)); got != want {
			t.Errorf("%s = %s，期望 %s", label, got, want)
		}
	}
}

func quicClientHello(t testing.TB, serverName string) []byte {
	t.Helper()
	h, err := testutil.QUICClientHello(serverName)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func cryptoFrame(off int, data []byte) []byte { return testutil.QUICCryptoFrame(off, data) }

func initialPacket(_ testing.TB, version uint32, dcid []byte, pn uint32, frames []byte, size int) []byte {
	return testutil.QUICInitial(version, dcid, pn, frames, size)
}

var testDCID = []byte{0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08}

func TestQUICSinglePacket(t *testing.T) {
	for _, version := range []uint32{quicV1, quicV2, quicDraft29} {
		hello := quicClientHello(t, "chat.example.com")
		pkt := initialPacket(t, version, testDCID, 0, cryptoFrame(0, hello), 1200)
		if !LooksLikeQUIC(pkt) {
			t.Fatalf("版本 %#x：LooksLikeQUIC 应为真", version)
		}
		orig := append([]byte(nil), pkt...)
		var q QUIC
		host, st := q.Feed(pkt)
		if st != Found || host != "chat.example.com" {
			t.Fatalf("版本 %#x：得到 %q / %v", version, host, st)
		}
		if !bytes.Equal(orig, pkt) {
			t.Fatalf("版本 %#x：Feed 修改了传入的数据报", version)
		}
	}
}

// Chrome 会把 ClientHello 拆成多个乱序的 CRYPTO 帧，中间夹着 PADDING 和 PING。
func TestQUICShuffledFrames(t *testing.T) {
	hello := quicClientHello(t, "video.example.org")
	rng := rand.New(rand.NewSource(1))
	type piece struct{ off, end int }
	var pieces []piece
	for off := 0; off < len(hello); {
		n := 20 + rng.Intn(80)
		if off+n > len(hello) {
			n = len(hello) - off
		}
		pieces = append(pieces, piece{off, off + n})
		off += n
	}
	rng.Shuffle(len(pieces), func(i, j int) { pieces[i], pieces[j] = pieces[j], pieces[i] })
	var frames []byte
	for i, p := range pieces {
		frames = append(frames, cryptoFrame(p.off, hello[p.off:p.end])...)
		if i%2 == 0 {
			frames = append(frames, 0x01, 0x00, 0x00) // PING + PADDING
		}
	}
	var q QUIC
	if host, st := q.Feed(initialPacket(t, quicV1, testDCID, 1, frames, 1250)); st != Found || host != "video.example.org" {
		t.Fatalf("得到 %q / %v", host, st)
	}
}

// 带后量子密钥交换的 ClientHello 超过一个包，会跨两个 Initial；到达顺序也可能颠倒。
func TestQUICAcrossPackets(t *testing.T) {
	hello := quicClientHello(t, "big.example.net")
	// 在末尾补一个大的扩展不现实，直接把同一个 ClientHello 切成两半分到两个包里。
	half := len(hello) / 2
	first := initialPacket(t, quicV1, testDCID, 0, cryptoFrame(0, hello[:half]), 1200)
	second := initialPacket(t, quicV1, testDCID, 1, cryptoFrame(half, hello[half:]), 1200)

	for _, order := range [][2][]byte{{first, second}, {second, first}} {
		var q QUIC
		if host, st := q.Feed(order[0]); st != NeedMore {
			t.Fatalf("只有一半时应为 NeedMore，得到 %q / %v", host, st)
		}
		if host, st := q.Feed(order[1]); st != Found || host != "big.example.net" {
			t.Fatalf("得到 %q / %v", host, st)
		}
	}

	// 两个 Initial 合并在同一个数据报里。
	var q QUIC
	if host, st := q.Feed(append(append([]byte(nil), first...), second...)); st != Found || host != "big.example.net" {
		t.Fatalf("合并数据报：得到 %q / %v", host, st)
	}
}

func TestQUICNegative(t *testing.T) {
	// 没有 SNI 的 ClientHello。
	var q QUIC
	if host, st := q.Feed(initialPacket(t, quicV1, testDCID, 0, cryptoFrame(0, quicClientHello(t, "")), 1200)); st != No || host != "" {
		t.Fatalf("无 SNI：得到 %q / %v", host, st)
	}
	// 不是 QUIC 的数据。
	junk := bytes.Repeat([]byte{0x17}, 1300)
	if LooksLikeQUIC(junk) {
		t.Fatal("随机数据不应被当成 QUIC")
	}
	q = QUIC{}
	if _, st := q.Feed(junk); st != No {
		t.Fatalf("随机数据：%v", st)
	}
	// 密文被改过：认证失败。
	pkt := initialPacket(t, quicV1, testDCID, 0, cryptoFrame(0, quicClientHello(t, "a.example.com")), 1200)
	pkt[len(pkt)-1] ^= 1
	q = QUIC{}
	if _, st := q.Feed(pkt); st != No {
		t.Fatalf("被篡改的包：%v", st)
	}
	// 一直等不到剩下的部分：到包数上限后放弃。
	hello := quicClientHello(t, "never.example.com")
	q = QUIC{}
	var st Status
	for i := 0; i < maxQUICPackets+1; i++ {
		_, st = q.Feed(initialPacket(t, quicV1, testDCID, uint32(i), cryptoFrame(0, hello[:40]), 1200))
	}
	if st != No {
		t.Fatalf("超过包数上限后应放弃，得到 %v", st)
	}
	// 短数据报、不认识的版本。
	if LooksLikeQUIC(pkt[:600]) {
		t.Fatal("不足 1200 字节的数据报不应通过预判")
	}
	unknown := append([]byte(nil), pkt...)
	binary.BigEndian.PutUint32(unknown[1:5], 0xfaceb002)
	if LooksLikeQUIC(unknown) {
		t.Fatal("不认识的版本不应通过预判")
	}
}

func FuzzQUIC(f *testing.F) {
	hello := quicClientHello(f, "fuzz.example.com")
	f.Add(initialPacket(f, quicV1, testDCID, 0, cryptoFrame(0, hello), 1200))
	f.Add(initialPacket(f, quicV2, testDCID, 0, cryptoFrame(7, hello[7:]), 1200))
	f.Add([]byte{0xc3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x40, 0x20})
	f.Fuzz(func(t *testing.T, b []byte) {
		var q QUIC
		q.Feed(b)
		q.Feed(b)
		// 直接喂帧解析器，绕过认证，覆盖帧解析的边界。
		q.frames(b)
		q.result()
	})
}

func TestQUICLike(t *testing.T) {
	hello := quicClientHello(t, "a.example.com")
	long := initialPacket(t, quicV1, testDCID, 0, cryptoFrame(0, hello), 1200)
	unknown := append([]byte(nil), long...)
	copy(unknown[1:5], []byte{0xfa, 0xce, 0xb0, 0x02}) // 认不出的版本也算
	short := append([]byte{0x41}, make([]byte, 40)...)
	for name, b := range map[string][]byte{"Initial": long, "未知版本的长包头": unknown, "短包头": short} {
		if !QUICLike(b) {
			t.Errorf("%s 应判为像 QUIC", name)
		}
	}
	stun := append([]byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...)
	dtls := append([]byte{0x16, 0xfe, 0xfd}, make([]byte, 60)...)
	rtp := append([]byte{0x80, 0x60}, make([]byte, 60)...)
	wireguard := append([]byte{0x01, 0x00, 0x00, 0x00}, make([]byte, 144)...)
	for name, b := range map[string][]byte{"STUN": stun, "DTLS": dtls, "RTP": rtp, "WireGuard": wireguard, "太短": {0x40, 1, 2}, "空": nil} {
		if QUICLike(b) {
			t.Errorf("%s 不应判为像 QUIC", name)
		}
	}
}
