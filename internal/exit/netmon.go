package exit

import (
	"context"
	"errors"
	"os"
	"syscall"
)

// 内核的路由变化通知分组（rtnetlink 的 RTNLGRP_*，这里写成 bind 用的位掩码）。
const (
	nlGroupLink      = 1 << 0  // 网卡出现、消失、启停
	nlGroupIPv4Addr  = 1 << 4  // IPv4 地址增减
	nlGroupIPv4Route = 1 << 6  // IPv4 路由增减（所有路由表）
	nlGroupIPv4Rule  = 1 << 7  // IPv4 策略路由规则增减
	nlGroupIPv6Addr  = 1 << 8  // IPv6 地址增减
	nlGroupIPv6Route = 1 << 10 // IPv6 路由增减
	nlGroupIPv6Rule  = 1 << 18 // IPv6 策略路由规则增减
)

// WatchNetwork 订阅本机网卡、地址、路由和策略路由规则的变化，每收到一批通知就调用一次
// notify。通知只说明“有东西变了”，变成什么样由调用方自己重新查询。ctx 结束后停止。
//
// 订阅不需要特权。网卡被关掉时内核不会为随之消失的 IPv4 路由逐条发通知，但网卡本身的
// 状态变化会通知到，所以两类都要订阅。
func WatchNetwork(ctx context.Context, notify func()) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return os.NewSyscallError("socket(netlink)", err)
	}
	groups := uint32(nlGroupLink | nlGroupIPv4Addr | nlGroupIPv4Route | nlGroupIPv4Rule |
		nlGroupIPv6Addr | nlGroupIPv6Route | nlGroupIPv6Rule)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		syscall.Close(fd)
		return os.NewSyscallError("bind(netlink)", err)
	}
	// 交给运行时的轮询器：读的时候不占用线程，关闭文件就能唤醒读操作。
	f := os.NewFile(uintptr(fd), "netlink-monitor")
	stop := context.AfterFunc(ctx, func() { f.Close() })
	go func() {
		defer stop()
		defer f.Close()
		buf := make([]byte, 32<<10)
		for {
			_, err := f.Read(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
					return
				}
				if errors.Is(err, syscall.ENOBUFS) {
					// 通知太多、接收缓冲溢出：丢了哪些不知道，当作有变化处理。
					notify()
					continue
				}
				return
			}
			notify()
		}
	}()
	return nil
}
