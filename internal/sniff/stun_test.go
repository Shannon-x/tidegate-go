package sniff

import (
	"encoding/binary"
	"testing"
)

// stunMessage 造一条 STUN 报文：类型、属性区长度 n 字节（内容全零）。
func stunMessage(typ uint16, n int) []byte {
	b := make([]byte, 20+n)
	binary.BigEndian.PutUint16(b[0:2], typ)
	binary.BigEndian.PutUint16(b[2:4], uint16(n))
	binary.BigEndian.PutUint32(b[4:8], stunCookie)
	for i := 8; i < 20; i++ {
		b[i] = byte(i) // 事务号
	}
	return b
}

func TestSTUN(t *testing.T) {
	yes := map[string][]byte{
		"Binding 请求，无属性":   stunMessage(0x0001, 0),
		"Binding 请求，带属性":   stunMessage(0x0001, 8),
		"Binding 应答":       stunMessage(0x0101, 12),
		"TURN Allocate 请求": stunMessage(0x0003, 28),
		"TURN Send 指示":     stunMessage(0x0016, 120),
	}
	for name, b := range yes {
		if !STUN(b) {
			t.Errorf("%s：应当认作 STUN", name)
		}
	}

	short := stunMessage(0x0001, 0)[:19]
	badCookie := stunMessage(0x0001, 0)
	badCookie[7] ^= 1
	topBits := stunMessage(0x0001, 0)
	topBits[0] |= 0x40 // TURN ChannelData 以 01 开头，没有魔数，不算
	oddLen := stunMessage(0x0001, 8)
	binary.BigEndian.PutUint16(oddLen[2:4], 6)
	trailing := append(stunMessage(0x0001, 4), 0, 0, 0, 0)
	truncated := stunMessage(0x0001, 8)[:24]
	// 长度字段不是 4 的倍数，但恰好和数据报长度对上：仍然不算。
	odd2 := make([]byte, 22)
	binary.BigEndian.PutUint16(odd2[2:4], 2)
	binary.BigEndian.PutUint32(odd2[4:8], stunCookie)
	quic := initialPacket(t, quicV1, testDCID, 0, cryptoFrame(0, quicClientHello(t, "a.example")), 1200)
	dns := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1}
	no := map[string][]byte{
		"空":             nil,
		"不足 20 字节":      short,
		"魔数不对":          badCookie,
		"最高两位不为 0":      topBits,
		"长度不是 4 的倍数":    oddLen,
		"长度不是 4 的倍数（二）": odd2,
		"报文后面还有多余的字节":   trailing,
		"报文被截断":         truncated,
		"QUIC Initial":  quic,
		"DNS 查询":        dns,
		"全零":            make([]byte, 20),
	}
	for name, b := range no {
		if STUN(b) {
			t.Errorf("%s：不应认作 STUN", name)
		}
	}
}

func FuzzSTUN(f *testing.F) {
	f.Add(stunMessage(0x0001, 0))
	f.Add(stunMessage(0x0101, 12))
	f.Add([]byte{0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if STUN(b) {
			// 认作 STUN 的报文一定满足这几条，不然就是判断写错了。
			if len(b) < 20 || len(b)%4 != 0 || b[0]>>6 != 0 {
				t.Fatalf("误判：% x", b)
			}
		}
	})
}

func TestInitialDCID(t *testing.T) {
	hello := quicClientHello(t, "chat.example.com")
	for _, version := range []uint32{quicV1, quicV2, quicDraft29} {
		pkt := initialPacket(t, version, testDCID, 0, cryptoFrame(0, hello), 1200)
		got, ok := InitialDCID(pkt)
		if !ok || string(got) != string(testDCID) {
			t.Errorf("版本 %#x：得到 % x / %v", version, got, ok)
		}
	}
	// 零长度的连接 ID 也是合法的。
	if got, ok := InitialDCID(initialPacket(t, quicV1, nil, 0, cryptoFrame(0, hello), 1200)); !ok || len(got) != 0 {
		t.Errorf("零长度连接 ID：得到 % x / %v", got, ok)
	}

	pkt := initialPacket(t, quicV1, testDCID, 0, cryptoFrame(0, hello), 1200)
	shortHeader := append([]byte(nil), pkt...)
	shortHeader[0] &^= 0x80
	unknownVersion := append([]byte(nil), pkt...)
	binary.BigEndian.PutUint32(unknownVersion[1:5], 0xdeadbeef)
	handshake := append([]byte(nil), pkt...)
	handshake[0] = handshake[0]&^0x30 | 0x20 // v1 的 Handshake 包
	tooLong := append([]byte(nil), pkt...)
	tooLong[5] = 21
	cut := append([]byte(nil), pkt[:6+3]...) // 声明 8 字节的连接 ID，只给了 3 字节
	for name, b := range map[string][]byte{
		"空": nil, "太短": pkt[:6], "短包头": shortHeader, "不认识的版本": unknownVersion,
		"不是 Initial": handshake, "连接 ID 超过 20 字节": tooLong, "连接 ID 被截断": cut,
		"STUN": stunMessage(0x0001, 0),
	} {
		if _, ok := InitialDCID(b); ok {
			t.Errorf("%s：不应返回连接 ID", name)
		}
	}
}

func TestQUICDCID(t *testing.T) {
	var q QUIC
	if q.DCID() != nil {
		t.Fatal("还没喂过包时应返回 nil")
	}
	// 解不开的包（连接 ID 和加密用的对不上）不算打开过。
	hello := quicClientHello(t, "chat.example.com")
	pkt := initialPacket(t, quicV1, testDCID, 0, cryptoFrame(0, hello), 1200)
	broken := append([]byte(nil), pkt...)
	broken[6] ^= 0xff
	if _, st := q.Feed(broken); st == Found {
		t.Fatal("改过连接 ID 的包不应解得开")
	}
	if q.DCID() != nil {
		t.Fatal("没解开过包时应返回 nil")
	}

	var q2 QUIC
	if host, st := q2.Feed(pkt); st != Found || host != "chat.example.com" {
		t.Fatalf("得到 %q / %v", host, st)
	}
	if got := q2.DCID(); string(got) != string(testDCID) {
		t.Fatalf("DCID() = % x，应为 % x", got, testDCID)
	}

	// 分成两个包的 ClientHello：第一个包解开之后就已经知道连接 ID。
	var q3 QUIC
	half := len(hello) / 2
	p1 := initialPacket(t, quicV1, testDCID, 0, cryptoFrame(0, hello[:half]), 1200)
	p2 := initialPacket(t, quicV1, testDCID, 1, cryptoFrame(half, hello[half:]), 1200)
	if _, st := q3.Feed(p1); st != NeedMore {
		t.Fatalf("第一个包之后应为 NeedMore，得到 %v", st)
	}
	if got := q3.DCID(); string(got) != string(testDCID) {
		t.Fatalf("第一个包之后 DCID() = % x", got)
	}
	if host, st := q3.Feed(p2); st != Found || host != "chat.example.com" {
		t.Fatalf("第二个包之后得到 %q / %v", host, st)
	}
}
