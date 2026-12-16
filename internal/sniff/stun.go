package sniff

import "encoding/binary"

// stunCookie 是 STUN 报文头第 4 到 8 字节的固定值（RFC 5389 第 6 节）。
const stunCookie = 0x2112A442

// STUN 判断一个 UDP 数据报是不是 STUN 报文。TURN 用的是同一种报文格式，也算在内。
//
// 报文头 20 字节：最高两位为 0，类型 14 位，属性总长 16 位（一定是 4 的倍数），固定的魔数
// 32 位，事务号 96 位。一个数据报里只有一条报文，所以长度必须正好对上。
// WebRTC 用 STUN 向服务器询问“你看到我的地址是什么”，网页由此得知出口地址。
func STUN(b []byte) bool {
	if len(b) < 20 || b[0]&0xc0 != 0 {
		return false
	}
	if binary.BigEndian.Uint32(b[4:8]) != stunCookie {
		return false
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	return n%4 == 0 && 20+n == len(b)
}
