package server

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"tidegate/internal/exit"
	"tidegate/internal/flow"
)

// 每转发这么多字节更新一次计数。两端都是 TCP 套接字时，标准库的 ReadFrom 走内核 splice，
// 数据不经过用户态；分块只是为了能在连接进行中看到实时字节数。
const relayChunk = 128 << 10

// relay 在客户端连接和上游连接之间双向转发，直到两个方向都结束。
func (s *Server) relay(c, up *net.TCPConn, f *flow.Flow, ex *exit.Exit) {
	var half atomic.Bool
	halfTimeout := s.cfg.Limits.HalfCloseTimeout.D()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		copyCount(up, c, &f.Up, &ex.BytesUp, &half, halfTimeout)
		// 客户端方向结束：通知上游，并给另一个方向设一个收尾期限，
		// 防止对端永远不关闭导致连接泄漏。
		up.CloseWrite()
		half.Store(true)
		up.SetReadDeadline(time.Now().Add(halfTimeout))
	}()
	copyCount(c, up, &f.Down, &ex.BytesDown, &half, halfTimeout)
	c.CloseWrite()
	half.Store(true)
	c.SetReadDeadline(time.Now().Add(halfTimeout))
	wg.Wait()
}

// copyCount 把 src 的数据转发到 dst 并累加字节计数。
func copyCount(dst, src *net.TCPConn, flowBytes, exitBytes *atomic.Int64, half *atomic.Bool, halfTimeout time.Duration) {
	lr := io.LimitedReader{R: src}
	for {
		if half.Load() {
			// 另一个方向已经结束：只要这个方向还在持续传输就不断顺延期限。
			src.SetReadDeadline(time.Now().Add(halfTimeout))
		}
		lr.N = relayChunk
		n, err := dst.ReadFrom(&lr)
		if n > 0 {
			flowBytes.Add(n)
			exitBytes.Add(n)
		}
		if err != nil || n < relayChunk {
			return // 出错，或 src 已读到 EOF
		}
	}
}
