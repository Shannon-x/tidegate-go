package testutil

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
)

// 测试用的 QUIC Initial 构造器。密钥推导在这里独立实现一遍，不引用被测的嗅探代码，
// 两边写错同一个地方才会互相抵消。

const (
	QUICv1      uint32 = 0x00000001
	QUICv2      uint32 = 0x6b3343cf
	QUICDraft29 uint32 = 0xff00001d
)

// QUICClientHello 用标准库的 QUIC 握手接口生成一个真实的 ClientHello（握手消息，不带记录层）。
// serverName 为空时生成不带 SNI 的 ClientHello。
func QUICClientHello(serverName string) ([]byte, error) {
	conn := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: serverName, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"},
		InsecureSkipVerify: serverName == "", // 只为生成不带 SNI 的测试数据，不会真的建立连接
	}})
	defer conn.Close()
	conn.SetTransportParameters([]byte{0x01, 0x02, 0x41, 0x00})
	if err := conn.Start(context.Background()); err != nil {
		return nil, err
	}
	for {
		switch e := conn.NextEvent(); e.Kind {
		case tls.QUICWriteData:
			return append([]byte(nil), e.Data...), nil
		case tls.QUICNoEvent:
			return nil, errors.New("没有生成 ClientHello")
		}
	}
}

func quicAppendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, 0x40|byte(v>>8), byte(v))
	default:
		return append(b, 0x80|byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

// QUICCryptoFrame 生成一个 CRYPTO 帧。
func QUICCryptoFrame(off int, data []byte) []byte {
	f := quicAppendVarint([]byte{0x06}, uint64(off))
	f = quicAppendVarint(f, uint64(len(data)))
	return append(f, data...)
}

func quicLabel(secret []byte, label string, n int) []byte {
	full := "tls13 " + label
	info := append([]byte{byte(n >> 8), byte(n), byte(len(full))}, full...)
	info = append(info, 0, 1) // 空上下文，加上 HKDF-Expand 的第一块计数
	m := hmac.New(sha256.New, secret)
	m.Write(info)
	return m.Sum(nil)[:n]
}

// QUICInitial 按 RFC 9001 第 5 节加密并保护一个客户端 Initial 包，数据报填充到 size 字节。
func QUICInitial(version uint32, dcid []byte, pn uint32, frames []byte, size int) []byte {
	salt, prefix, typ := "38762cf7f55934b34d179ae6a4c80cadccbb7f0a", "quic ", byte(0)
	switch version {
	case QUICv2:
		salt, prefix, typ = "0dede3def700a6db819381be6e269dcbf9bd2ed9", "quicv2 ", 1
	case QUICDraft29:
		salt = "afbfec289993d24c9e9786f19c6111e04390a899"
	}
	ext := hmac.New(sha256.New, mustHex(salt))
	ext.Write(dcid)
	client := quicLabel(ext.Sum(nil), "client in", 32)
	block, _ := aes.NewCipher(quicLabel(client, prefix+"key", 16))
	aead, _ := cipher.NewGCM(block)
	hp, _ := aes.NewCipher(quicLabel(client, prefix+"hp", 16))
	nonce := quicLabel(client, prefix+"iv", 12)

	scid := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	hdr := []byte{0xc0 | typ<<4 | 3} // 4 字节包号
	hdr = binary.BigEndian.AppendUint32(hdr, version)
	hdr = append(append(hdr, byte(len(dcid))), dcid...)
	hdr = append(append(hdr, byte(len(scid))), scid...)
	hdr = append(hdr, 0) // 没有 token
	const pnLen, tag = 4, 16
	pad := size - (len(hdr) + 2 + pnLen + len(frames) + tag)
	if pad < 0 {
		pad = 0
	}
	plain := append(append([]byte(nil), frames...), make([]byte, pad)...)
	hdr = append(hdr, 0x40|byte((pnLen+len(plain)+tag)>>8), byte(pnLen+len(plain)+tag))
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)
	for i := 0; i < 4; i++ {
		nonce[11-i] ^= byte(pn >> (8 * i))
	}
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce, plain, hdr)
	var mask [16]byte
	hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		pkt[pnOff+i] ^= mask[1+i]
	}
	return pkt
}

func mustHex(s string) []byte {
	out := make([]byte, len(s)/2)
	for i := range out {
		out[i] = hexNibble(s[2*i])<<4 | hexNibble(s[2*i+1])
	}
	return out
}

func hexNibble(c byte) byte {
	if c >= 'a' {
		return c - 'a' + 10
	}
	return c - '0'
}
