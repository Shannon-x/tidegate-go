package sniff

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

// QUIC 的 Initial 包虽然加密，但密钥只由包头里的目的连接 ID 和一个公开的盐推出来
// （RFC 9001 第 5.2 节），任何中间设备都能解开，从里面的 TLS ClientHello 取出 SNI。
// 这里支持 QUIC v1、v2（RFC 9369）和 draft-29。

const (
	quicV1      = 0x00000001
	quicV2      = 0x6b3343cf
	quicDraft29 = 0xff00001d

	// 客户端的首个 Initial 数据报必须填充到至少 1200 字节（RFC 9000 第 14.1 节）。
	quicMinInitial = 1200
	// ClientHello 带后量子密钥交换时约 1.8 KB，会跨两个包；这里给足余量。
	maxQUICCrypto  = 8192
	maxQUICPackets = 6
)

var (
	quicSaltV1      = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicSaltV2      = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
	quicSaltDraft29 = []byte{0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99}
)

// quicInitialType 返回该版本里 Initial 包的类型位；版本不认识时 ok 为 false。
func quicInitialType(version uint32) (typ byte, ok bool) {
	switch version {
	case quicV1, quicDraft29:
		return 0, true
	case quicV2:
		return 1, true
	}
	return 0, false
}

// LooksLikeQUIC 快速判断一个数据报是不是客户端发出的 QUIC Initial。不解密，只看包头。
func LooksLikeQUIC(b []byte) bool {
	if len(b) < quicMinInitial || b[0]&0xc0 != 0xc0 {
		return false
	}
	typ, ok := quicInitialType(binary.BigEndian.Uint32(b[1:5]))
	return ok && (b[0]>>4)&3 == typ
}

// QUICLike 粗略判断一个数据报像不像 QUIC，不限版本和包类型：长包头和短包头的固定位都是 1，
// 最短的包也有二十来个字节。STUN、DTLS、RTP、WireGuard 的首字节都不带这一位，不会被算进来。
// 用在拿不到域名的时候：像 QUIC 的可以丢掉让客户端回落到 TCP，不像的照常转发。
func QUICLike(b []byte) bool {
	return len(b) >= 21 && b[0]&0x40 != 0
}

type quicSpan struct{ start, end int }

// QUIC 从一条 QUIC 流开头的几个数据报里取 SNI。ClientHello 可能被拆成乱序的多个
// CRYPTO 帧，也可能跨多个包，所以要逐个喂入，直到 Feed 返回 Found 或 No。
// Feed 不会修改传入的数据。零值可用，不可并发使用。
type QUIC struct {
	started bool // 已推出密钥
	opened  bool // 至少成功解开过一个包
	version uint32
	dcid    [20]byte
	dcidLen int
	aead    cipher.AEAD
	hp      cipher.Block
	iv      [12]byte

	buf     []byte     // CRYPTO 流的重组缓冲
	got     []quicSpan // 已收到的区间，按起点排序且互不相接
	packets int
}

// Feed 处理一个数据报。返回 NeedMore 时应继续喂入同一条流的下一个数据报。
func (q *QUIC) Feed(datagram []byte) (string, Status) {
	q.packets++
	if q.packets > maxQUICPackets {
		return "", No
	}
	parsed := false
	// 一个数据报里可以合并多个 QUIC 包（例如 Initial 后面跟 0-RTT）。
	for rest := datagram; len(rest) > 0; {
		n, ok := q.packet(rest)
		if !ok {
			break
		}
		parsed = true
		rest = rest[n:]
	}
	if !parsed && !q.opened {
		return "", No
	}
	return q.result()
}

func (q *QUIC) result() (string, Status) {
	have := 0
	if len(q.got) > 0 && q.got[0].start == 0 {
		have = q.got[0].end
	}
	if have < 4 {
		return "", NeedMore
	}
	if q.buf[0] != 0x01 { // 不是 ClientHello
		return "", No
	}
	hsLen := int(q.buf[1])<<16 | int(q.buf[2])<<8 | int(q.buf[3])
	if 4+hsLen > maxQUICCrypto {
		return "", No
	}
	if have < 4+hsLen {
		return "", NeedMore
	}
	return clientHelloSNI(q.buf[4 : 4+hsLen])
}

// packet 解开 b 开头的一个 Initial 包，返回它占用的长度。
func (q *QUIC) packet(b []byte) (int, bool) {
	if len(b) < 7 || b[0]&0xc0 != 0xc0 {
		return 0, false
	}
	version := binary.BigEndian.Uint32(b[1:5])
	typ, ok := quicInitialType(version)
	if !ok || (b[0]>>4)&3 != typ {
		return 0, false
	}
	p := 5
	dl := int(b[p])
	p++
	if dl > 20 || len(b) < p+dl+1 {
		return 0, false
	}
	dcid := b[p : p+dl]
	p += dl
	sl := int(b[p])
	p++
	if sl > 20 || len(b) < p+sl {
		return 0, false
	}
	p += sl
	tokLen, n := quicVarint(b[p:])
	if n == 0 || tokLen > uint64(len(b)-p-n) {
		return 0, false
	}
	p += n + int(tokLen)
	length, n := quicVarint(b[p:])
	if n == 0 {
		return 0, false
	}
	p += n
	// length 覆盖包号和密文；取样需要包号起点之后的第 4 到 20 字节。
	if length < 20 || length > uint64(len(b)-p) {
		return 0, false
	}
	pnOff, end := p, p+int(length)

	if !q.started {
		if err := q.setKeys(version, dcid); err != nil {
			return 0, false
		}
	} else if version != q.version || string(dcid) != string(q.dcid[:q.dcidLen]) {
		return 0, false
	}

	var mask [aes.BlockSize]byte
	q.hp.Encrypt(mask[:], b[pnOff+4:pnOff+20])
	first := b[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&3) + 1

	// 解密需要去掉保护的包头做附加数据；在副本上改，不动调用方的数据。
	hdr := make([]byte, pnOff+pnLen)
	copy(hdr, b[:pnOff+pnLen])
	hdr[0] = first
	var pn uint64
	for i := 0; i < pnLen; i++ {
		hdr[pnOff+i] ^= mask[1+i]
		pn = pn<<8 | uint64(hdr[pnOff+i])
	}
	nonce := q.iv
	for i := 0; i < 8; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	plain, err := q.aead.Open(nil, nonce[:], b[pnOff+pnLen:end], hdr)
	if err != nil {
		return 0, false
	}
	q.opened = true
	q.frames(plain)
	return end, true
}

func (q *QUIC) setKeys(version uint32, dcid []byte) error {
	salt, prefix := quicSaltV1, "quic "
	switch version {
	case quicV2:
		salt, prefix = quicSaltV2, "quicv2 "
	case quicDraft29:
		salt = quicSaltDraft29
	}
	secret := hkdfExpandLabel(hkdfExtract(salt, dcid), "client in", 32)
	block, err := aes.NewCipher(hkdfExpandLabel(secret, prefix+"key", 16))
	if err != nil {
		return err
	}
	if q.aead, err = cipher.NewGCM(block); err != nil {
		return err
	}
	if q.hp, err = aes.NewCipher(hkdfExpandLabel(secret, prefix+"hp", 16)); err != nil {
		return err
	}
	copy(q.iv[:], hkdfExpandLabel(secret, prefix+"iv", 12))
	q.version, q.dcidLen = version, copy(q.dcid[:], dcid)
	q.started = true
	return nil
}

// frames 遍历 Initial 包里的帧，把 CRYPTO 帧的数据放进重组缓冲。
func (q *QUIC) frames(p []byte) {
	next := func() (uint64, bool) {
		v, n := quicVarint(p)
		if n == 0 {
			return 0, false
		}
		p = p[n:]
		return v, true
	}
	for len(p) > 0 {
		t := p[0]
		p = p[1:]
		switch t {
		case 0x00, 0x01: // PADDING、PING
		case 0x02, 0x03: // ACK
			var count uint64
			for i := 0; i < 4; i++ {
				v, ok := next()
				if !ok {
					return
				}
				if i == 2 {
					count = v
				}
			}
			skip := count * 2
			if t == 0x03 {
				skip += 3
			}
			if skip > uint64(len(p)) { // 每个变长整数至少一个字节
				return
			}
			for ; skip > 0; skip-- {
				if _, ok := next(); !ok {
					return
				}
			}
		case 0x06: // CRYPTO
			off, ok := next()
			if !ok {
				return
			}
			n, ok := next()
			if !ok || n > uint64(len(p)) {
				return
			}
			q.addCrypto(off, p[:n])
			p = p[n:]
		default:
			return
		}
	}
}

func (q *QUIC) addCrypto(off uint64, data []byte) {
	if len(data) == 0 || off >= maxQUICCrypto {
		return
	}
	start := int(off)
	end := start + len(data)
	if end > maxQUICCrypto {
		end = maxQUICCrypto
	}
	if end > len(q.buf) {
		q.buf = append(q.buf, make([]byte, end-len(q.buf))...)
	}
	copy(q.buf[start:end], data)

	// 把 [start,end) 并入已收到的区间。
	out := q.got[:0:0]
	placed := false
	for _, s := range q.got {
		switch {
		case s.end < start:
			out = append(out, s)
		case s.start > end:
			if !placed {
				out = append(out, quicSpan{start, end})
				placed = true
			}
			out = append(out, s)
		default: // 相交或相接：合并
			if s.start < start {
				start = s.start
			}
			if s.end > end {
				end = s.end
			}
		}
	}
	if !placed {
		out = append(out, quicSpan{start, end})
	}
	q.got = out
}

func quicVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n
}

func hkdfExtract(salt, ikm []byte) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

// hkdfExpandLabel 是 TLS 1.3 的 HKDF-Expand-Label，上下文为空，输出不超过 32 字节。
func hkdfExpandLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(n>>8), byte(n), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	m := hmac.New(sha256.New, secret)
	m.Write(info)
	m.Write([]byte{1})
	return m.Sum(nil)[:n]
}

// InitialDCID 返回客户端 Initial 包头里的目的连接 ID。不是认识的版本的 Initial 包时 ok 为 false。
// 返回的切片指向 b 内部。
func InitialDCID(b []byte) (dcid []byte, ok bool) {
	if len(b) < 7 || b[0]&0xc0 != 0xc0 {
		return nil, false
	}
	typ, known := quicInitialType(binary.BigEndian.Uint32(b[1:5]))
	if !known || (b[0]>>4)&3 != typ {
		return nil, false
	}
	dl := int(b[5])
	if dl > 20 || len(b) < 6+dl {
		return nil, false
	}
	return b[6 : 6+dl], true
}

// DCID 返回已经解开的那条连接的目的连接 ID；还没有成功解开过任何包时返回 nil。
//
// 只有一条连接最开头的那批 Initial 包能用包头里的连接 ID 解开：服务器应答之后，客户端
// 改用服务器给的连接 ID，而密钥仍然由最初那个推出。所以“解得开”就意味着这是一条新连接的开头。
func (q *QUIC) DCID() []byte {
	if !q.opened {
		return nil
	}
	return q.dcid[:q.dcidLen]
}
