package exit

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"tidegate/internal/config"
	"tidegate/internal/testutil"
)

// 测试用的属组：一个本机基本不会用到的数字 gid。
const testGID = 54321

func needSetgid(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("按属组创建套接字的测试需要 root（CAP_SETGID）")
	}
}

func newExit(t *testing.T, c *config.Exit) *Exit {
	t.Helper()
	if c.ConnectTimeout == 0 {
		c.ConnectTimeout = config.Duration(2 * time.Second)
	}
	if len(c.DNS) == 0 {
		c.DNS = []string{"127.0.0.1:53"}
	}
	e, err := New("test", c, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// echoServer 接受连接，把对端地址写回去，然后原样回显。
func echoServer(t *testing.T) (netip.AddrPort, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var peers []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			peers = append(peers, c.RemoteAddr().(*net.TCPAddr).IP.String())
			mu.Unlock()
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), peers...)
	}
}

func roundTrip(t *testing.T, c net.Conn) {
	t.Helper()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("回显 = %q, %v", buf, err)
	}
}

func TestGIDDialTCP(t *testing.T) {
	needSetgid(t)
	addr, peers := echoServer(t)
	e := newExit(t, &config.Exit{GID: "54321", LocalAddr: "127.0.0.2"})
	if err := e.Verify(); err != nil {
		t.Fatal(err)
	}
	c, err := e.DialTCP(context.Background(), "", addr.Addr(), addr.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// 套接字是以配置的属组创建的。
	if gid, err := socketGID(c); err != nil || gid != testGID {
		t.Fatalf("套接字属组 = %d, %v；应为 %d", gid, err, testGID)
	}
	roundTrip(t, c)
	// 源地址绑定和属组可以同时生效；得到的是带正确地址信息的普通 TCPConn。
	if got := c.LocalAddr().(*net.TCPAddr).IP.String(); got != "127.0.0.2" {
		t.Errorf("本地地址 = %s", got)
	}
	if got := c.RemoteAddr().(*net.TCPAddr).AddrPort(); got != addr {
		t.Errorf("对端地址 = %s", got)
	}
	if p := peers(); len(p) != 1 || p[0] != "127.0.0.2" {
		t.Errorf("服务端看到的来源 = %v", p)
	}
	if e.Dials.Load() != 1 || e.DialFails.Load() != 0 {
		t.Errorf("拨号统计 = %d/%d", e.Dials.Load(), e.DialFails.Load())
	}
}

// 切换属组只影响 socket() 那一下：同时创建的其他套接字、以及之后在任何线程上创建的套接字，
// 属组都必须还是进程原来的。
func TestGIDDoesNotLeak(t *testing.T) {
	needSetgid(t)
	addr, _ := echoServer(t)
	marked := newExit(t, &config.Exit{GID: "54321"})
	plain := newExit(t, &config.Exit{})
	own := uint32(os.Getegid())
	var wg sync.WaitGroup
	errs := make(chan string, 1024)
	for i := 0; i < 300; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			c, err := marked.DialTCP(context.Background(), "", addr.Addr(), addr.Port())
			if err != nil {
				errs <- "属组出口拨号失败：" + err.Error()
				return
			}
			defer c.Close()
			if gid, _ := socketGID(c); gid != testGID {
				errs <- "属组出口的套接字属组不对"
			}
		}()
		go func() {
			defer wg.Done()
			c, err := plain.DialTCP(context.Background(), "", addr.Addr(), addr.Port())
			if err != nil {
				errs <- "普通出口拨号失败：" + err.Error()
				return
			}
			defer c.Close()
			if gid, _ := socketGID(c); gid != own {
				errs <- "普通出口的套接字被带上了别的属组"
			}
			u, err := plain.ListenUDP(context.Background())
			if err != nil {
				errs <- err.Error()
				return
			}
			defer u.Close()
			if gid, _ := socketGID(u); gid != own {
				errs <- "普通出口的 UDP 套接字被带上了别的属组"
			}
		}()
	}
	wg.Wait()
	close(errs)
	seen := map[string]int{}
	for e := range errs {
		seen[e]++
	}
	if len(seen) > 0 {
		t.Fatalf("%v", seen)
	}
}

func TestGIDUDPAndDNS(t *testing.T) {
	needSetgid(t)
	// UDP 回显
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := srv.ReadFrom(buf)
			if err != nil {
				return
			}
			srv.WriteTo(buf[:n], from)
		}
	}()
	// DNS
	dns, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dns.Close()
	go testutil.ServeDNS(dns, map[string]netip.Addr{"echo.test": netip.MustParseAddr("127.0.0.1")})

	e := newExit(t, &config.Exit{GID: "54321", DNS: []string{dns.LocalAddr().String()}})
	u, err := e.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if gid, _ := socketGID(u); gid != testGID {
		t.Fatalf("UDP 套接字属组 = %d", gid)
	}
	u.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := u.WriteToUDPAddrPort([]byte("hello"), srv.LocalAddr().(*net.UDPAddr).AddrPort()); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	n, from, err := u.ReadFromUDPAddrPort(buf)
	if err != nil || string(buf[:n]) != "hello" || from.Port() != srv.LocalAddr().(*net.UDPAddr).AddrPort().Port() {
		t.Fatalf("UDP 回显 = %q from %v, %v", buf[:n], from, err)
	}

	// 域名解析的查询也经属组套接字发出；解析后再连接。
	addr, _ := echoServer(t)
	c, err := e.ProbeTCP(context.Background(), "echo.test", netip.Addr{}, addr.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
}

func TestGIDIPv6(t *testing.T) {
	needSetgid(t)
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("本机没有 IPv6 回环")
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	e := newExit(t, &config.Exit{GID: "54321", IPv6: true})
	ap := ln.Addr().(*net.TCPAddr).AddrPort()
	c, err := e.ProbeTCP(context.Background(), "", ap.Addr(), ap.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c)
	// 双栈 UDP 套接字：能向 IPv4 目标发包。
	u, err := e.ListenUDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if _, err := u.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("127.0.0.1:9")); err != nil {
		t.Errorf("双栈套接字发 IPv4 失败：%v", err)
	}
	if _, err := u.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("[::1]:9")); err != nil {
		t.Errorf("双栈套接字发 IPv6 失败：%v", err)
	}
}

// blackhole 返回一个连不上也不拒绝的地址：监听但从不 accept，把连接队列占满，
// 之后的 SYN 会被内核直接丢弃。
func blackhole(t *testing.T) netip.AddrPort {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	sa, _ := syscall.Getsockname(fd)
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(sa.(*syscall.SockaddrInet4).Port))
	// 占满队列。
	for i := 0; i < 4; i++ {
		c, err := net.DialTimeout("tcp4", addr.String(), 200*time.Millisecond)
		if err != nil {
			break
		}
		t.Cleanup(func() { c.Close() })
	}
	return addr
}

func TestGIDConnectFailures(t *testing.T) {
	needSetgid(t)
	e := newExit(t, &config.Exit{GID: "54321", ConnectTimeout: config.Duration(300 * time.Millisecond)})

	// 端口没人监听：立刻得到“连接被拒绝”。
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	closed := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()
	start := time.Now()
	_, err := e.DialTCP(context.Background(), "", closed.Addr(), closed.Port())
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("err = %v，应为连接被拒绝", err)
	}
	if time.Since(start) > 200*time.Millisecond {
		t.Errorf("被拒绝的连接不应该等到超时，用了 %v", time.Since(start))
	}
	if e.DialFails.Load() != 1 {
		t.Errorf("失败计数 = %d", e.DialFails.Load())
	}

	// 对端不应答：按 connect_timeout 超时。
	hole := blackhole(t)
	start = time.Now()
	_, err = e.DialTCP(context.Background(), "", hole.Addr(), hole.Port())
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("err = %v，应为超时", err)
	}
	if d := time.Since(start); d < 250*time.Millisecond || d > time.Second {
		t.Errorf("超时用了 %v，配置是 300ms", d)
	}

	// 等待期间上下文被取消：立刻返回。
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start = time.Now()
	_, err = e.DialTCP(ctx, "", hole.Addr(), hole.Port())
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v，应为 context.Canceled", err)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Errorf("取消后过了 %v 才返回", d)
	}

	// 失败的拨号不能漏文件描述符。
	before := countFDs(t)
	for i := 0; i < 50; i++ {
		e.DialTCP(context.Background(), "", closed.Addr(), closed.Port())
	}
	if after := countFDs(t); after > before+2 {
		t.Errorf("文件描述符从 %d 涨到 %d", before, after)
	}
}

func countFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip(err)
	}
	return len(ents)
}

// 没有 CAP_SETGID 时必须明确报错，而不是悄悄用进程自己的属组（那样流量会走错出口）。
func TestGIDWithoutCapability(t *testing.T) {
	needSetgid(t)
	e := newExit(t, &config.Exit{GID: "54321"})
	done := make(chan error, 1)
	go func() {
		// 只在这个线程上丢掉 CAP_SETGID。线程不解锁，协程结束后随之销毁。
		runtime.LockOSThread()
		type capHeader struct {
			version uint32
			pid     int32
		}
		type capData struct{ effective, permitted, inheritable uint32 }
		hdr := capHeader{version: 0x20080522} // _LINUX_CAPABILITY_VERSION_3
		var data [2]capData
		if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
			done <- errno
			return
		}
		const capSetgid = 6
		data[0].effective &^= 1 << capSetgid
		if _, _, errno := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); errno != 0 {
			done <- errno
			return
		}
		done <- e.Verify()
	}()
	err := <-done
	if !errors.Is(err, ErrNoSetgid) {
		t.Fatalf("err = %v，应为 ErrNoSetgid", err)
	}
	// 其他线程不受影响。
	if err := e.Verify(); err != nil {
		t.Fatalf("其他线程上应该照常可用：%v", err)
	}
}

func TestVerifyAndMethod(t *testing.T) {
	if got := newExit(t, &config.Exit{}).Method(); got != "本机默认路由" {
		t.Errorf("Method = %q", got)
	}
	e := newExit(t, &config.Exit{BindInterface: "wg9", FwMark: 0x101, LocalAddr: "10.90.0.1", GID: "7", StatsInterface: "wgt1"})
	if got, want := e.Method(), "绑定网卡 wg9 + 打标 0x101 + 源地址 10.90.0.1 + 属组 7"; got != want {
		t.Errorf("Method = %q，应为 %q", got, want)
	}
	if e.StatsIface() != "wgt1" {
		t.Errorf("StatsIface = %q", e.StatsIface())
	}
	if got := newExit(t, &config.Exit{BindInterface: "wg9"}).StatsIface(); got != "wg9" {
		t.Errorf("没写 stats_interface 时应沿用 bind_interface，得到 %q", got)
	}
	// 回环网卡一定存在，可以读到计数器。
	lo := newExit(t, &config.Exit{StatsInterface: "lo"})
	if _, _, ok := lo.IfaceBytes(); !ok {
		t.Error("读不到 lo 的流量计数")
	}
	if err := lo.Verify(); err != nil {
		t.Errorf("默认出口自检失败：%v", err)
	}
	// 源地址不在本机：自检报错，但不是权限类错误。
	err := newExit(t, &config.Exit{LocalAddr: "203.0.113.77"}).Verify()
	if err == nil || errors.Is(err, ErrNoSetgid) {
		t.Errorf("err = %v", err)
	}
	// 不存在的属组名。
	if _, err := New("x", &config.Exit{GID: "no-such-group-tidegate", DNS: []string{"1.1.1.1:53"}}, time.Minute); err == nil {
		t.Error("不存在的属组应该报错")
	}
	// 按属组引流时 DNS 服务器必须是 IP。
	if _, err := New("x", &config.Exit{GID: "7", DNS: []string{"dns.example:53"}}, time.Minute); err == nil {
		t.Error("gid 模式下 dns 写主机名应该报错")
	}
}

func TestLookupGID(t *testing.T) {
	if gid, err := lookupGID("2001"); err != nil || gid != 2001 {
		t.Errorf("数字 gid：%d, %v", gid, err)
	}
	if _, err := lookupGID("4294967295"); err == nil {
		t.Error("gid -1 无效，应该报错")
	}
	// 组名从 /etc/group 里查。root 组在哪台机器上都是 0。
	if gid, err := lookupGID("root"); err != nil || gid != 0 {
		t.Errorf("组名 root：%d, %v", gid, err)
	}
}
