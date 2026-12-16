package exit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// 按属组引流（gid）时的套接字创建。
//
// 防火墙按属组匹配（nft 的 meta skgid、iptables 的 owner --gid-owner）看的是套接字
// 创建那一刻的文件系统组（fsgid），之后再改不算数。所以这种方式不能像绑网卡、打标那样
// 在标准库拨号器的 Control 回调里做，必须自己调用 socket()：
//
//	锁定当前线程 → setfsgid(目标组) → socket() → setfsgid(原来的组) → 解锁
//
// fsgid 是每个线程各自的属性，只在 socket() 这一个系统调用前后改动，connect 等待期间
// 不占用线程。Go 运行时不会从被锁定的线程派生新线程，改动不会泄漏到别的线程。
// 之后的 connect 照常走运行时的网络轮询，最后交还给标准库，得到普通的 *net.TCPConn。

// lookupGID 把属组名或数字解析成 gid。
func lookupGID(s string) (uint32, error) {
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		if uint32(n) == ^uint32(0) {
			return 0, fmt.Errorf("gid %s 无效", s)
		}
		return uint32(n), nil
	}
	g, err := user.LookupGroup(s)
	if err != nil {
		return 0, fmt.Errorf("找不到属组 %q：%w", s, err)
	}
	n, err := strconv.ParseUint(g.Gid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("属组 %q 的 gid %q 无法解析", s, g.Gid)
	}
	return uint32(n), nil
}

// ErrNoSetgid 表示进程没有权限切换到出口配置的属组。
var ErrNoSetgid = errors.New("进程需要 CAP_SETGID 能力（或者直接以该属组运行）")

func setfsgid(gid uintptr) uintptr {
	// setfsgid 总是返回调用之前的 fsgid，不返回错误。
	prev, _, _ := syscall.RawSyscall(syscall.SYS_SETFSGID, gid, 0, 0)
	return prev
}

// socket 创建一个非阻塞套接字；出口配置了 gid 时，以该属组的身份创建。
func (e *Exit) socket(family, sotype int) (int, error) {
	sotype |= syscall.SOCK_NONBLOCK | syscall.SOCK_CLOEXEC
	if !e.hasGID {
		return syscall.Socket(family, sotype, 0)
	}
	want := uintptr(e.gid)
	runtime.LockOSThread()
	orig := setfsgid(want)
	fd, err := syscall.Socket(family, sotype, 0)
	was := setfsgid(orig)
	// 传一个无效的 gid 不会改动任何东西，只返回当前值，用来确认已经恢复。
	now := setfsgid(^uintptr(0))
	if uint32(now) != uint32(orig) {
		// 恢复失败（理论上不会发生）：不解锁，这个线程会随协程结束而销毁，不会被别的协程复用。
		if err == nil {
			syscall.Close(fd)
		}
		return -1, fmt.Errorf("出口 %s：恢复线程的 fsgid 失败", e.Name)
	}
	runtime.UnlockOSThread()
	if err != nil {
		return -1, os.NewSyscallError("socket", err)
	}
	if uint32(was) != e.gid {
		syscall.Close(fd)
		return -1, fmt.Errorf("出口 %s：无法以属组 %d 创建套接字：%w", e.Name, e.gid, ErrNoSetgid)
	}
	return fd, nil
}

// setOpts 设置绑网卡和打标两个套接字选项。
func (e *Exit) setOpts(fd int) error {
	if e.Iface != "" {
		if err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, e.Iface); err != nil {
			return fmt.Errorf("绑定网卡 %s 失败：%w", e.Iface, err)
		}
	}
	if e.fwmark != 0 {
		if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(e.fwmark)); err != nil {
			return fmt.Errorf("设置 fwmark %d 失败：%w", e.fwmark, err)
		}
	}
	return nil
}

// ipBindAddressNoPort 让“绑定源地址、端口填 0”的 TCP 套接字把选端口推迟到 connect 时。
// 否则 bind 就会占掉一个本地端口，同一个源地址总共只能有两三万条并发连接；
// 推迟之后端口可以在不同目标之间复用。Linux 4.2 起支持。
const ipBindAddressNoPort = 24

func sockaddr(a netip.Addr, port uint16) (syscall.Sockaddr, int) {
	if a.Is4() {
		return &syscall.SockaddrInet4{Addr: a.As4(), Port: int(port)}, syscall.AF_INET
	}
	sa := &syscall.SockaddrInet6{Addr: a.As16(), Port: int(port)}
	if z := a.Zone(); z != "" {
		if ifi, err := net.InterfaceByName(z); err == nil {
			sa.ZoneId = uint32(ifi.Index)
		}
	}
	return sa, syscall.AF_INET6
}

// dialRaw 自己创建套接字并连接到 raddr，返回标准库的连接对象。
// sotype 是 syscall.SOCK_STREAM 或 syscall.SOCK_DGRAM。
func (e *Exit) dialRaw(ctx context.Context, sotype int, raddr netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ra := raddr.Addr().Unmap()
	sa, family := sockaddr(ra, raddr.Port())
	fd, err := e.socket(family, sotype)
	if err != nil {
		return nil, err
	}
	if err := e.setOpts(fd); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if src := e.sourceFor(ra); src.IsValid() {
		if sotype == syscall.SOCK_STREAM {
			syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, ipBindAddressNoPort, 1)
		}
		la, _ := sockaddr(src, 0)
		if err := syscall.Bind(fd, la); err != nil {
			syscall.Close(fd)
			return nil, fmt.Errorf("绑定源地址 %s 失败：%w", src, err)
		}
	}

	err = syscall.Connect(fd, sa)
	// 交给 os.File 之后，描述符由运行时的网络轮询器管理，可以带超时地等待连接完成。
	f := os.NewFile(uintptr(fd), "tidegate-"+e.Name)
	defer f.Close()
	opErr := func(err error) error {
		var addr net.Addr = net.TCPAddrFromAddrPort(raddr)
		if sotype == syscall.SOCK_DGRAM {
			addr = net.UDPAddrFromAddrPort(raddr)
		}
		return &net.OpError{Op: "dial", Net: addr.Network(), Addr: addr, Err: err}
	}
	switch err {
	case nil, syscall.EISCONN:
	case syscall.EINPROGRESS, syscall.EALREADY, syscall.EINTR:
		if err := e.waitConnect(ctx, f, timeout); err != nil {
			return nil, opErr(err)
		}
	default:
		return nil, opErr(os.NewSyscallError("connect", err))
	}
	// FileConn 复制一份描述符并识别出套接字类型，返回 *net.TCPConn 或 *net.UDPConn。
	// 复制的描述符指向同一个内核套接字，创建时的属组不变。
	c, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	return c, nil
}

var errConnectTimeout = &timeoutError{}

type timeoutError struct{}

func (*timeoutError) Error() string   { return "i/o timeout" }
func (*timeoutError) Timeout() bool   { return true }
func (*timeoutError) Temporary() bool { return true }

// waitConnect 等待非阻塞 connect 完成，受 timeout 和 ctx 两者约束。
func (e *Exit) waitConnect(ctx context.Context, f *os.File, timeout time.Duration) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	deadline := time.Time{}
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	if d, ok := ctx.Deadline(); ok && (deadline.IsZero() || d.Before(deadline)) {
		deadline = d
	}
	if err := f.SetWriteDeadline(deadline); err != nil {
		return err
	}
	// ctx 被取消时，把截止时间拨到过去，唤醒下面的等待。
	stop := context.AfterFunc(ctx, func() { f.SetWriteDeadline(time.Unix(1, 0)) })
	defer stop()

	var cerr error
	werr := rc.Write(func(fd uintptr) bool {
		n, err := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_ERROR)
		if err != nil {
			cerr = os.NewSyscallError("getsockopt", err)
			return true
		}
		switch errno := syscall.Errno(n); errno {
		case 0:
			// 轮询器可能提前唤醒：确认真的连上了，否则继续等。
			if _, err := syscall.Getpeername(int(fd)); err == nil {
				return true
			}
			return false
		case syscall.EINPROGRESS, syscall.EALREADY, syscall.EINTR:
			return false
		case syscall.EISCONN:
			return true
		default:
			cerr = os.NewSyscallError("connect", errno)
			return true
		}
	})
	if cerr != nil {
		return cerr
	}
	if werr != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		if errors.Is(werr, os.ErrDeadlineExceeded) {
			return errConnectTimeout
		}
		return werr
	}
	return nil
}

// listenUDPRaw 自己创建并绑定一个 UDP 套接字。
func (e *Exit) listenUDPRaw() (*net.UDPConn, error) {
	family := syscall.AF_INET
	var la syscall.Sockaddr = &syscall.SockaddrInet4{}
	bound := true
	switch {
	case e.localAddr.IsValid():
		la, family = sockaddr(e.localAddr, 0)
	case e.localAddr6.IsValid():
		la, family = sockaddr(e.localAddr6, 0)
	case e.ipv6:
		family, la, bound = syscall.AF_INET6, &syscall.SockaddrInet6{}, false
	}
	fd, err := e.socket(family, syscall.SOCK_DGRAM)
	if err != nil {
		return nil, err
	}
	if family == syscall.AF_INET6 && !bound {
		// 双栈：同一个套接字既能发 IPv6 也能发 IPv4。
		syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 0)
	}
	if err := e.setOpts(fd); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := syscall.Bind(fd, la); err != nil {
		syscall.Close(fd)
		return nil, os.NewSyscallError("bind", err)
	}
	f := os.NewFile(uintptr(fd), "tidegate-"+e.Name)
	defer f.Close()
	pc, err := net.FilePacketConn(f)
	if err != nil {
		return nil, err
	}
	uc, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("出口 %s：得到的不是 UDP 套接字", e.Name)
	}
	return uc, nil
}

// socketGID 返回套接字创建时的属组。
func socketGID(c syscall.Conn) (uint32, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var st syscall.Stat_t
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = syscall.Fstat(int(fd), &st) }); err != nil {
		return 0, err
	}
	return st.Gid, serr
}

// Verify 检查这个出口的引流设置在本机能不能生效：创建一个不发任何数据的套接字，
// 看绑网卡、打标、绑源地址、切换属组是否都被内核接受。启动时和 check 里调用，
// 缺权限、网卡不存在、源地址不在本机这类问题在这里就能发现，不必等到有流量时才失败。
func (e *Exit) Verify() error {
	uc, err := e.ListenUDP(context.Background())
	if err != nil {
		return fmt.Errorf("出口 %s：%w", e.Name, err)
	}
	defer uc.Close()
	if e.hasGID {
		gid, err := socketGID(uc)
		if err != nil {
			return fmt.Errorf("出口 %s：读取套接字属组失败：%w", e.Name, err)
		}
		if gid != e.gid {
			return fmt.Errorf("出口 %s：套接字的属组是 %d，不是配置的 %d", e.Name, gid, e.gid)
		}
	}
	return nil
}
