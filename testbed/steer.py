#!/usr/bin/env python3
"""引流方式的端到端测试：在网络命名空间里照两种常见的接法搭一遍，看 tidegate 的流量到底从哪里出去。

  一、按属组打标（一台机器接两条主线）
      wgt1、wgt2 两条隧道不接管默认路由；nft 按进程属组给新连接打标 0x101 / 0x102，
      ip rule 把标记送进路由表 101 / 102，表里默认走隧道、隧道断了有 unreachable 兜底；
      tunnel_guard 丢掉带标却不走隧道的包；源地址 10.90.0.1 的连接不打标，SNAT 成备线的指定公网 IP。
      tidegate 每条线一个实例：主线出口 gid，备线出口 local_addr: 10.90.0.1。

  二、按源地址查表
      隧道 wgt3 的地址是 10.60.0.25，ip rule from 10.60.0.25 查表走隧道。
      tidegate：主线出口 local_addr: 10.60.0.25，备线出口走默认路由。

  三、核对去向（expect_interface）
      在上面两种接法上分别把隧道的路由拿掉、把策略路由规则删掉、把网卡关掉，
      看 tidegate 是否在发包之前就拒绝，以及没有这项设置时流量会去哪里。
      另外在真实的选路和防火墙规则下过一遍端口规则、协议规则和 UDP 的改判。

  四、连接数上限（connections）
      主线三的对端用 nft 的连接计数模拟“整台机器最多 50 条同时连接，超过就丢握手包”的线路。
      先看不设上限时顶到头是什么样，再看设了 connections.limit 之后各级怎样让位，
      以及同一台主线机器上的两个实例怎样合起来算。

“互联网”上的测试服务器回报它看到的来源地址，由此判断每条连接实际走了哪个出口。
隧道用 veth 代替（沙箱里没有 WireGuard 模块），策略路由和防火墙规则与实际机器上是同一套机制。

用法（需要 root、iproute2、nft）：

    python3 steer.py [--tidegate /tmp/tidegate] [--helper /tmp/tbhelper] [--work 输出目录]

只在自己创建的网络命名空间里操作，不改动宿主机的网络配置。
"""
import argparse
from contextlib import ExitStack, contextmanager
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.request

NS = {'dc': 'tgs-dc', 'r1': 'tgs-r1', 'r2': 'tgs-r2', 'r3': 'tgs-r3', 'inet': 'tgs-inet'}
# 不用文档保留网段：tidegate 默认拒绝发往内网和保留地址的连接。
WEB, ANCHOR_A, ANCHOR_B = '93.184.216.10', '93.184.216.11', '93.184.216.12'
DC_MAIN, DC_ALT, DC_GW = '45.10.0.34', '45.10.0.50', '45.10.0.1'   # 本机的主 IP、SNAT 用的 IP、网关
DC_SRC = '10.90.0.1'                                                # 备线出口用的源地址
R1_WAN, R2_WAN, R3_WAN = '46.20.0.1', '46.21.0.1', '47.30.0.1'     # 三条主线的公网 IP
R3_SRC = '10.60.0.25'
GID1, GID2 = 2001, 2002                                             # 代替 tunnel1、tunnel2
HOST = '127.0.0.1'
NAMES = {DC_MAIN: '备线主IP', DC_ALT: '备线副IP', R1_WAN: '主线一', R2_WAN: '主线二', R3_WAN: '主线三'}


def run(*cmd, check=True, **kw):
    return subprocess.run([str(c) for c in cmd], check=check, capture_output=True, text=True, **kw)


def nsx(name, *cmd):
    return ['ip', 'netns', 'exec', NS[name], *[str(c) for c in cmd]]


def cleanup():
    for name in NS.values():
        for pid in run('ip', 'netns', 'pids', name, check=False).stdout.split():
            try:
                os.kill(int(pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
    time.sleep(0.3)
    for name in NS.values():
        run('ip', 'netns', 'del', name, check=False)


# 本机上的防火墙规则，对应第一种部署。{lo} 处在“放行回环”的变体里填一条规则。
NFT_DC = '''
table inet steer {{
  chain mark_out {{
    type route hook output priority mangle; policy accept;
    {lo}
    {clobber}
    ip saddr %(src)s accept
    ct mark != 0 meta mark set ct mark accept
    ct state new meta skgid %(g1)d meta mark set 0x101 ct mark set 0x101
    ct state new meta skgid %(g2)d meta mark set 0x102 ct mark set 0x102
  }}
  chain tunnel_guard {{
    type filter hook postrouting priority filter; policy accept;
    {lo}
    meta mark 0x101 oifname != "wgt1" counter drop
    meta mark 0x102 oifname != "wgt2" counter drop
  }}
  chain nat_post {{
    type nat hook postrouting priority srcnat; policy accept;
    oifname "wgt1" masquerade
    oifname "wgt2" masquerade
    ip saddr %(src)s oifname "eth0" snat to %(alt)s
  }}
}}
''' % {'src': DC_SRC, 'g1': GID1, 'g2': GID2, 'alt': DC_ALT}


def load_dc_rules(lo=False, clobber=False):
    """装载（或替换）本机的规则。lo：放行回环；clobber：每个包先用连接标记覆盖套接字标记。"""
    text = NFT_DC.format(lo='oifname "lo" accept' if lo else '',
                         clobber='meta mark set ct mark' if clobber else '')
    run('nft', 'delete', 'table', 'inet', 'steer', check=False)
    done = subprocess.run(['nft', '-f', '-'], input=text, text=True, capture_output=True)
    if done.returncode:
        raise RuntimeError('nft 规则装载失败：' + done.stderr)


def tunnel_routes(dev, peer, table):
    """隧道的策略路由表：默认走隧道，隧道没了落到 unreachable，而不是回到主表。"""
    run('ip', 'route', 'replace', 'default', 'via', peer, 'dev', dev, 'table', table)
    run('ip', 'route', 'replace', 'unreachable', 'default', 'metric', '4278198272', 'table', table)


def build_network():
    dc, inet = NS['dc'], NS['inet']
    for key, name in NS.items():
        run('ip', 'netns', 'add', name)
        run('ip', '-n', name, 'link', 'set', 'lo', 'up')
        run(*nsx(key, 'sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=0', 'net.ipv4.conf.default.rp_filter=0'))

    def link(a, adev, aaddr, b, bdev, baddr):
        run('ip', 'link', 'add', adev, 'netns', NS[a], 'type', 'veth', 'peer', 'name', bdev, 'netns', NS[b])
        run('ip', '-n', NS[a], 'addr', 'add', aaddr, 'dev', adev)
        run('ip', '-n', NS[b], 'addr', 'add', baddr, 'dev', bdev)
        run('ip', '-n', NS[a], 'link', 'set', adev, 'up')
        run('ip', '-n', NS[b], 'link', 'set', bdev, 'up')

    # 本机的上联：两个公网 IP，默认从主 IP 出。
    link('dc', 'eth0', DC_MAIN + '/24', 'inet', 'dci', DC_GW + '/24')
    run('ip', '-n', dc, 'addr', 'add', DC_ALT + '/24', 'dev', 'eth0')
    run('ip', '-n', dc, 'route', 'add', 'default', 'via', DC_GW, 'src', DC_MAIN)
    # 备线出口用的源地址放在一块 dummy 网卡上；内核没有 dummy 模块时放在回环上，效果相同。
    if run('ip', '-n', dc, 'link', 'add', 'dummy0', 'type', 'dummy', check=False).returncode == 0:
        run('ip', '-n', dc, 'addr', 'add', DC_SRC + '/32', 'dev', 'dummy0')
        run('ip', '-n', dc, 'link', 'set', 'dummy0', 'up')
    else:
        run('ip', '-n', dc, 'addr', 'add', DC_SRC + '/32', 'dev', 'lo')
    # 三条隧道和三台主线对端。
    link('dc', 'wgt1', '10.7.0.2/30', 'r1', 'wg', '10.7.0.1/30')
    link('dc', 'wgt2', '10.8.0.2/30', 'r2', 'wg', '10.8.0.1/30')
    link('dc', 'wgt3', R3_SRC + '/30', 'r3', 'wg', '10.60.0.26/30')
    for key, wan, gw, idev in (('r1', R1_WAN, '46.20.0.2', 'r1i'), ('r2', R2_WAN, '46.21.0.2', 'r2i'),
                               ('r3', R3_WAN, '47.30.0.2', 'r3i')):
        link(key, 'wan', wan + '/30', 'inet', idev, gw + '/30')
        run('ip', '-n', NS[key], 'route', 'add', 'default', 'via', gw)
        run(*nsx(key, 'sysctl', '-qw', 'net.ipv4.ip_forward=1'))
        nat = subprocess.run(nsx(key, 'nft', '-f', '-'), text=True, capture_output=True, input=(
            'table ip nat {\n chain post {\n  type nat hook postrouting priority 100;\n  oifname "wan" masquerade\n }\n}\n'
            'table ip dnscount {\n chain forwarded {\n  type filter hook forward priority 0;\n  udp dport 53 counter\n }\n}\n'))
        if nat.returncode:
            raise RuntimeError('主线侧 nft 规则装载失败：' + nat.stderr)
    for address in (WEB, ANCHOR_A, ANCHOR_B):
        run('ip', '-n', inet, 'addr', 'add', address + '/32', 'dev', 'lo')


def outer(args):
    if os.geteuid():
        sys.exit('需要 root')
    for binary in (args.tidegate, args.helper):
        if not Path(binary).is_file():
            sys.exit(f'找不到 {binary}')
    work = Path(args.work).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    os.chmod(work, 0o755)
    cleanup()
    try:
        build_network()
        with (work / 'serve.log').open('wb') as log:
            subprocess.Popen(nsx('inet', args.helper, 'serve', '-web', WEB,
                                 '-anchors', f'{ANCHOR_A}:443,{ANCHOR_B}:443'), stdout=log, stderr=subprocess.STDOUT)
        time.sleep(0.5)
        code = subprocess.call(nsx('dc', sys.executable, __file__, '--inner', '--tidegate', args.tidegate,
                                   '--helper', args.helper, '--work', work))
    finally:
        cleanup()
    sys.exit(code)


# ------------------------------------------------------------------ SOCKS5 客户端

def receive(sock, n):
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError('连接提前关闭')
        data += chunk
    return data


def socks_address(host, port):
    try:
        return b'\x01' + socket.inet_aton(host) + struct.pack('!H', port)
    except OSError:
        name = host.encode()
        return b'\x03' + bytes([len(name)]) + name + struct.pack('!H', port)


def socks_open(proxy, command, host, port, timeout=6, source=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if source:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(source)
        s.connect(proxy)
        s.sendall(b'\x05\x01\x00')
        assert receive(s, 2) == b'\x05\x00'
        s.sendall(b'\x05' + bytes([command]) + b'\x00' + socks_address(host, port))
        reply = receive(s, 4)
        if reply[1] != 0:
            raise ConnectionError(f'SOCKS 回复 {reply[1]}')
        if reply[3] == 1:
            bound = (socket.inet_ntoa(receive(s, 4)), struct.unpack('!H', receive(s, 2))[0])
        elif reply[3] == 4:
            bound = (socket.inet_ntop(socket.AF_INET6, receive(s, 16)), struct.unpack('!H', receive(s, 2))[0])
        else:
            bound = (receive(s, receive(s, 1)[0]).decode(), struct.unpack('!H', receive(s, 2))[0])
    except BaseException:
        s.close()
        raise
    return s, bound


def tcp_whoami(proxy, host, port=4000, timeout=6, source=None):
    """经 tidegate 连到测试服务器，返回服务器看到的来源 IP；不通时返回 None。"""
    try:
        s, _ = socks_open(proxy, 1, host, port, timeout, source)
    except (OSError, AssertionError):
        return None
    with s:
        try:
            s.sendall(b'hello\n')
            data = b''
            while not data.endswith(b'\n'):
                chunk = s.recv(256)
                if not chunk:
                    break
                data += chunk
        except OSError:
            return None
    return data.strip().decode(errors='replace') or None


class UDPAssociation:
    """一个 SOCKS5 UDP 关联。同一个关联上发往同一目标的数据报，在 tidegate 里是同一条流。"""

    def __init__(self, proxy, timeout=4):
        self.control, bound = socks_open(proxy, 3, '0.0.0.0', 0)
        self.relay = (proxy[0] if bound[0] in ('0.0.0.0', '::') else bound[0], bound[1])
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.settimeout(timeout)

    def exchange(self, host, port, payload):
        """发一个数据报，返回对端回的负载；没有回音时返回 None。"""
        try:
            self.sock.sendto(b'\0\0\0' + socks_address(host, port) + payload, self.relay)
            frame = self.sock.recv(65536)
        except OSError:
            return None
        skip = 4 + {1: 4, 4: 16}.get(frame[3], 1 + frame[4]) + 2
        return frame[skip:]

    def whoami(self, host, port=4000, payload=b'ping'):
        """测试服务器回的是 "来源IP|负载"。"""
        reply = self.exchange(host, port, payload)
        return reply.partition(b'|')[0].decode(errors='replace') if reply else None

    def close(self):
        self.sock.close()
        self.control.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def udp_whoami(proxy, host, port=4000, timeout=4, payload=b'ping'):
    try:
        association = UDPAssociation(proxy, timeout)
    except (OSError, AssertionError):
        return None
    with association:
        return association.whoami(host, port, payload)


# 一条 STUN Binding 请求：类型 0x0001，属性长度 0，魔数，12 字节事务号。
STUN_BINDING = struct.pack('!HHI', 0x0001, 0, 0x2112A442) + bytes(range(12))
# 一条 DNS 查询：probe.test 的 A 记录。
DNS_QUERY = struct.pack('!HHHHHH', 0x4242, 0x0100, 1, 0, 0, 0) + b'\x05probe\x04test\x00' + struct.pack('!HH', 1, 1)


def client_mode(args):
    """以当前进程的身份（属组由调用方设定）做一次请求，把结果打印出来。"""
    host, port = args.client.rsplit(':', 1)
    source = (args.source, 0) if args.source else None
    print(json.dumps(tcp_whoami((host, int(port)), args.target, timeout=4, source=source)))


def as_group(gid, proxy, target, source=None):
    """让一个属组为 gid 的进程经 proxy 访问 target，模拟上游进程。source 是连接用的源地址。"""
    done = subprocess.run([sys.executable, __file__, '--client', f'{proxy[0]}:{proxy[1]}', '--target', target,
                           *(['--source', source] if source else [])],
                          group=gid, capture_output=True, text=True, timeout=30)
    try:
        return json.loads(done.stdout)
    except ValueError:
        return None


# ------------------------------------------------------------------ tidegate 实例

def wait(condition, seconds=20, what='条件'):
    deadline = time.monotonic() + seconds
    while True:
        try:
            if condition():
                return
        except OSError:
            pass
        if time.monotonic() > deadline:
            raise TimeoutError(f'等待超时：{what}')
        time.sleep(0.1)


class Instance:
    """一个 tidegate 实例。resi、dc 是 YAML 的行内映射，写出口的引流方式。"""
    next_admin = 9190

    def __init__(self, tidegate, work, name, listen, resi, dc, classes='', interval='1s', control='', extra=''):
        self.tidegate, self.name = tidegate, name
        # 状态页的时间要等第一轮控制循环才有；探测间隔调长的实例只等管理接口起来。
        self.slow = interval != '1s'
        host, port = listen.rsplit(':', 1)
        self.proxy = (host, int(port))
        self.admin_port = Instance.next_admin
        Instance.next_admin += 1
        self.config = work / f'{name}.yaml'
        self.log = work / f'{name}.log'
        self.config.write_text(f'''listen: {listen}
admin: {HOST}:{self.admin_port}
log_level: debug
exits:
  resi: {{{resi}, dns: ["{WEB}:53"], connect_timeout: 2s}}
  dc:   {{{dc}, dns: ["{WEB}:53"], connect_timeout: 2s}}
classes:
{classes}  - {{name: pinned, policy: pinned, rules: ["ai.test"]}}
default: {{name: general, policy: elastic}}
probe:
  targets: ["{ANCHOR_A}:443", "{ANCHOR_B}:443"]
  interval: {interval}
  timeout: 400ms
  down_after: 3
control:
  capacity_mbps: 100
{control}{extra}''')
        os.chmod(self.config, 0o644)

    @contextmanager
    def running(self, **popen):
        with self.log.open('ab') as output:
            child = subprocess.Popen([self.tidegate, 'run', '-c', str(self.config)], stdin=subprocess.DEVNULL,
                                     stdout=output, stderr=subprocess.STDOUT, **popen)
            try:
                wait(lambda: self.status() is not None and (self.slow or self.status()['time'] > '0002'), 15, f'{self.name} 启动')
                yield child
            finally:
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()

    def admin(self, path, method='GET'):
        request = urllib.request.Request(f'http://{HOST}:{self.admin_port}{path}', method=method)
        with urllib.request.urlopen(request, timeout=3) as response:
            return json.loads(response.read())

    def status(self):
        return self.admin('/status')['status']

    def status_events(self):
        return self.admin('/events') or []

    def pressure(self, value):
        self.admin(f'/override?pressure={value}', 'POST')
        wait(lambda: abs(self.status()['pressure'] - value) < 1e-9, 5, '压力值生效')

    def check(self):
        return run(self.tidegate, 'check', '-c', self.config, '-url', f'http://{WEB}/ip', check=False)

    def tcp(self, host, **kw):
        return tcp_whoami(self.proxy, host, **kw)

    def udp(self, host, **kw):
        return udp_whoami(self.proxy, host, **kw)

    def route(self, exit_name='resi'):
        """状态页里某个出口的去向核对结果。"""
        return next(r for r in self.status()['routes'] if r['exit'] == exit_name)

    def hold(self, host, port=80):
        """经 tidegate 开一条不会自己结束的连接：只发半行请求，对端一直等下文。"""
        s, _ = socks_open(self.proxy, 1, host, port)
        s.sendall(b'GET /')
        return s

    def conns(self):
        """状态页里连接数上限的一栏。"""
        return self.status()['conns']

    def timed_tcp(self, host, **kw):
        """和 tcp 一样，另外返回这条连接从发起到拿到结果用了几秒。"""
        started = time.monotonic()
        got = self.tcp(host, **kw)
        return got, time.monotonic() - started


class Report:
    def __init__(self):
        self.rows = []
        self.failed = 0

    def check(self, name, ok, detail=''):
        self.rows.append({'case': name, 'ok': bool(ok), 'detail': str(detail)})
        self.failed += not ok
        print(f'{"PASS" if ok else "FAIL"}  {name}' + (f'  [{detail}]' if detail != '' else ''), flush=True)

    def note(self, name, detail):
        self.rows.append({'case': name, 'ok': None, 'detail': str(detail)})
        print(f'INFO  {name}  [{detail}]', flush=True)

    def section(self, title):
        print(f'\n== {title}', flush=True)


def where(ip):
    return NAMES.get(ip, ip if ip else '不通')


def dns_forwarded(ns):
    """某台主线对端转发过的 DNS 查询包数。"""
    out = run(*['ip', 'netns', 'exec', NS[ns], 'nft', 'list', 'chain', 'ip', 'dnscount', 'forwarded']).stdout
    return int(out.split('packets')[1].split()[0])


def guard_drops():
    out = run('nft', 'list', 'chain', 'inet', 'steer', 'tunnel_guard').stdout
    return sum(int(part.split()[0]) for part in out.split('packets')[1:])


# 第三部分用的两张表。astray 数的是“带着隧道源地址、却要从默认网卡出去”的包，分两种：
# 新发起的（TCP 的 SYN 和所有 UDP 数据报），以及此前已经建立的 TCP 连接后续的包。
# 判断只用前一种：后一种里混着路由变化之前建立的连接的收尾包（断开时的 RST、重发的 FIN），
# 这些包内核照新的路由发，程序拦不住，README 的“核对去向”里有说明。
# widenat 是一条宽泛的 NAT 规则（很多机器上都有类似的一条），它会把走错路的包改成备线的地址发出去。
NFT_ASTRAY = '''
table inet astray {
  chain post {
    type filter hook postrouting priority -10; policy accept;
    oifname "eth0" ip saddr %(src)s tcp flags & (syn | ack) == syn counter comment "new"
    oifname "eth0" ip saddr %(src)s meta l4proto udp counter comment "new"
    oifname "eth0" ip saddr %(src)s tcp flags & (syn | ack) != syn counter comment "tail"
  }
}
''' % {'src': R3_SRC}
NFT_WIDENAT = '''
table ip widenat {
  chain post {
    type nat hook postrouting priority 110; policy accept;
    oifname "eth0" masquerade
  }
}
'''


def nft_load(text):
    done = subprocess.run(['nft', '-f', '-'], input=text, text=True, capture_output=True)
    if done.returncode:
        raise RuntimeError('nft 规则装载失败：' + done.stderr)


def astray_packets(kind='new'):
    out = run('nft', 'list', 'chain', 'inet', 'astray', 'post').stdout
    return sum(int(line.split('packets')[1].split()[0]) for line in out.splitlines()
               if 'packets' in line and f'comment "{kind}"' in line)


def closed_within(sock, seconds):
    """连接是否在这段时间内被对端关闭。"""
    sock.settimeout(seconds)
    try:
        return sock.recv(1) == b''
    except socket.timeout:
        return False
    except OSError:
        return True


def inner(args):
    work = Path(args.work)
    tidegate = args.tidegate
    report = Report()
    serial = [0]

    def fresh(suffix):
        """每次用没解析过的域名，绕开 DNS 缓存。"""
        serial[0] += 1
        return f'n{serial[0]}.{suffix}'

    # ---- 本机的策略路由（两种部署共用一台机器）
    run('ip', 'rule', 'add', 'fwmark', '0x101', 'lookup', '101', 'pref', '1010')
    run('ip', 'rule', 'add', 'fwmark', '0x102', 'lookup', '102', 'pref', '1020')
    tunnel_routes('wgt1', '10.7.0.1', '101')
    tunnel_routes('wgt2', '10.8.0.1', '102')
    run('ip', 'rule', 'add', 'from', R3_SRC, 'lookup', '201', 'pref', '2010')
    tunnel_routes('wgt3', '10.60.0.26', '201')
    load_dc_rules()

    def make(name, listen, resi, dc, **kw):
        return Instance(tidegate, work, name, listen, resi, dc, **kw)

    ln1 = make('ln1', f'{HOST}:1081', f'gid: {GID1}, stats_interface: wgt1', f'local_addr: {DC_SRC}')
    ln2 = make('ln2', f'{HOST}:1082', f'gid: {GID2}, stats_interface: wgt2', f'local_addr: {DC_SRC}')
    ln1m = make('ln1m', f'{HOST}:1083', 'fwmark: 0x101, stats_interface: wgt1', f'local_addr: {DC_SRC}')
    ln1l = make('ln1l', f'{DC_SRC}:1085', f'gid: {GID1}, stats_interface: wgt1', f'local_addr: {DC_SRC}')
    ln1g = make('ln1g', f'{HOST}:1086', 'stats_interface: wgt1', f'local_addr: {DC_SRC}')
    ln3 = make('ln3', f'{HOST}:1087', f'local_addr: {R3_SRC}, stats_interface: wgt3', 'ipv6: false')

    # ================================================================== 一、按属组打标
    report.section('一、按属组打标（两条线，各一个实例）')
    done = ln1.check()
    report.check('check 通过，两个出口的出口 IP 不同', done.returncode == 0, done.stdout.strip().splitlines()[-1] if done.stdout else done.stderr.strip())
    report.check('check 显示主线出口用属组引流、出口 IP 是主线一', f'属组 {GID1}' in done.stdout and f'出口 IP {R1_WAN}' in done.stdout)
    report.check('check 显示备线出口用源地址引流、出口 IP 是 SNAT 后的副 IP', f'源地址 {DC_SRC}' in done.stdout and f'出口 IP {DC_ALT}' in done.stdout)

    with ExitStack() as stack:
        stack.enter_context(ln1.running())
        stack.enter_context(ln2.running())

        before = dns_forwarded('r1')
        got = ln1.tcp(fresh('ai.test'))
        report.check('固定类（域名）TCP 从主线一出去', got == R1_WAN, where(got))
        report.check('主线出口的域名解析也走隧道', dns_forwarded('r1') > before, f'主线一转发的 DNS 包 {before} → {dns_forwarded("r1")}')
        got = ln1.tcp(WEB)
        report.check('普通类（IP 目标）不拥塞时从主线一出去', got == R1_WAN, where(got))
        got = ln1.udp(fresh('ai.test'))
        report.check('固定类 UDP 从主线一出去', got == R1_WAN, where(got))

        ln1.pressure(1)
        before = dns_forwarded('r1')
        got = ln1.tcp(fresh('web.test'))
        report.check('压力为 1 时普通类 TCP 从备线副 IP 出去', got == DC_ALT, where(got))
        report.check('备线出口的域名解析不进隧道', dns_forwarded('r1') == before)
        got = ln1.udp(WEB)
        report.check('压力为 1 时普通类 UDP 从备线副 IP 出去', got == DC_ALT, where(got))
        got = ln1.tcp(fresh('ai.test'))
        report.check('压力为 1 时固定类仍从主线一出去', got == R1_WAN, where(got))
        ln1.pressure(0)

        got = ln2.tcp(fresh('ai.test'))
        report.check('第二个实例的固定类从主线二出去', got == R2_WAN, where(got))
        ln2.pressure(1)
        got = ln2.tcp(fresh('web.test'))
        report.check('第二个实例的备线出口同样是副 IP', got == DC_ALT, where(got))
        ln2.pressure(0)

        # 两个实例同时跑一批混合请求，一条都不能串线。
        def burst(instance, expect):
            wrong = 0
            with ThreadPoolExecutor(32) as pool:
                jobs = [pool.submit(instance.tcp, fresh('ai.test') if i % 2 else WEB) for i in range(200)]
                for job in jobs:
                    wrong += job.result() != expect
            return wrong
        with ThreadPoolExecutor(2) as pool:
            w1, w2 = pool.submit(burst, ln1, R1_WAN), pool.submit(burst, ln2, R2_WAN)
            report.check('两个实例各 200 条并发请求，全部走各自的主线', w1.result() == 0 and w2.result() == 0,
                         f'走错 {w1.result()} + {w2.result()} 条')
        status = ln1.status()
        report.check('占用率信号读到了隧道网卡 wgt1 的计数', status['util'] >= 0, f'util={status["util"]:.4f}')

        # ---- 隧道断开：固定类不能漏到备线 IP
        report.section('隧道断开时不泄漏')
        drops = guard_drops()
        run('ip', 'link', 'set', 'wgt1', 'down')
        got = ln1.tcp(fresh('ai.test'), timeout=5)
        report.check('主线一的隧道断开后，固定类连接失败，没有改从备线 IP 出去', got is None, where(got))
        got = ln1.udp(fresh('ai.test'))
        report.check('固定类 UDP 同样不泄漏', got is None, where(got))
        got = ln1.tcp(WEB, timeout=8)
        report.check('普通类在主线拨号失败后改走备线副 IP', got == DC_ALT, where(got))
        got = ln2.tcp(fresh('ai.test'))
        report.check('另一条线不受影响', got == R2_WAN, where(got))
        wait(lambda: ln1.status()['probe']['down'], 15, '探测判定链路断开')
        report.check('探测把主线一判定为断开', ln1.status()['verdict'] == 'down', ln1.status()['verdict'])
        # 上面是 unreachable 兜底路由在起作用。把它也拿掉，看第二道防线：包回到主表、要从默认网卡出去，
        # 但它带着 0x101 的标记，tunnel_guard 应该把它丢掉。
        run('ip', 'route', 'flush', 'table', '101')
        got = ln1.tcp(fresh('ai.test'), timeout=4)
        after = guard_drops()
        report.check('连 unreachable 兜底也没有时，tunnel_guard 拦下了要从默认网卡出去的主线流量', got is None and after > drops,
                     f'{where(got)}；tunnel_guard 丢弃的包数 {drops} → {after}')
        run('ip', 'link', 'set', 'wgt1', 'up')
        tunnel_routes('wgt1', '10.7.0.1', '101')
        wait(lambda: not ln1.status()['probe']['down'], 20, '探测判定链路恢复')
        wait(lambda: ln1.tcp(fresh('ai.test')) == R1_WAN, 10, '固定类恢复')
        report.check('隧道恢复后固定类重新从主线一出去', True)

        # ---- 上游进程（带属组）连回环上的 tidegate
        report.section('上游进程怎样连到 tidegate')
        drops = guard_drops()
        got = as_group(GID1, ln1.proxy, fresh('ai.test'))
        strict_blocks = got is None and guard_drops() > drops
        report.note('tunnel_guard 不放行回环时，属组进程连 127.0.0.1 上的 tidegate',
                    f'连不上，tunnel_guard 丢弃的包数 {drops} → {guard_drops()}' if got is None else where(got))
        got = as_group(GID1, ln1.proxy, fresh('ai.test'), source=DC_SRC)
        report.check(f'属组进程用源地址 {DC_SRC} 去连（上游程序的出站指定这个源地址），不改防火墙就能连上 127.0.0.1 上的 tidegate，固定类从主线一出去',
                     got == R1_WAN, where(got))
        stack.enter_context(ln1l.running())
        got = as_group(GID1, ln1l.proxy, fresh('ai.test'))
        report.check(f'或者让 tidegate 监听在 {DC_SRC} 上，属组进程同样不改防火墙就能连上', got == R1_WAN, where(got))
        load_dc_rules(lo=True)
        got = as_group(GID1, ln1.proxy, fresh('ai.test'))
        report.check('防火墙放行回环后，属组进程可以连 127.0.0.1 上的 tidegate', got == R1_WAN, where(got))
        got = ln1.tcp(fresh('ai.test'))
        report.check('放行回环不影响出口：固定类仍从主线一出去', got == R1_WAN, where(got))
        load_dc_rules()
        report.note('结论：tunnel_guard 不放行回环时，带属组的上游进程连不上 127.0.0.1 上的 tidegate', strict_blocks)

    # ---- 整个进程以该属组运行（不写 gid，不需要 CAP_SETGID）
    report.section('整个进程以属组运行')
    with ln1g.running(group=GID1):
        got = ln1g.tcp(fresh('ai.test'))
        report.check('进程属组就是打标的那个组时，主线出口什么都不用写', got == R1_WAN, where(got))
        ln1g.pressure(1)
        got = ln1g.tcp(fresh('web.test'))
        report.check('备线出口靠源地址绕开打标，从副 IP 出去', got == DC_ALT, where(got))

    # ---- 没有 CAP_SETGID 时
    done = subprocess.run([tidegate, 'run', '-c', str(ln1.config)], user=65534, group=65534, capture_output=True, text=True, timeout=20)
    report.check('没有 CAP_SETGID 时启动即报错退出，不会带着错误的出口运行',
                 done.returncode != 0 and 'CAP_SETGID' in done.stderr, done.stderr.strip().splitlines()[-1][:120] if done.stderr else '')

    # ---- 打标方式
    report.section('打标（fwmark）方式，以及它为什么在这类机器上不如属组稳妥')
    done = ln1m.check()
    report.check('fwmark 方式在这套规则下可用：check 通过，出口 IP 是主线一', done.returncode == 0 and f'出口 IP {R1_WAN}' in done.stdout)
    with ln1m.running():
        got = ln1m.tcp(fresh('ai.test'))
        report.check('fwmark 方式：固定类从主线一出去', got == R1_WAN, where(got))
    # 如果防火墙脚本在每个包上都先用连接标记覆盖包标记（常见写法），套接字自己打的标会被清掉。
    load_dc_rules(clobber=True)
    done = ln1m.check()
    leaked = [ip for ip in (DC_MAIN, DC_ALT) if f'[resi]' in done.stdout and done.stdout.split('[dc]')[0].count(f'出口 IP {ip}')]
    report.check('防火墙覆盖包标记时，fwmark 方式失效，check 能发现（不通过）', done.returncode != 0,
                 '主线出口实测失败' if not leaked else f'主线出口实际从 {leaked} 出去')
    done = ln1.check()
    report.check('同样的规则下，属组方式不受影响：check 通过，出口 IP 是主线一', done.returncode == 0 and f'出口 IP {R1_WAN}' in done.stdout)
    load_dc_rules()

    # ================================================================== 二、按源地址查表
    report.section('二、按源地址查表')
    done = ln3.check()
    report.check('check 通过：主线出口是主线三，备线出口是备线主 IP',
                 done.returncode == 0 and f'出口 IP {R3_WAN}' in done.stdout and f'出口 IP {DC_MAIN}' in done.stdout,
                 done.stdout.strip().splitlines()[-1] if done.stdout else done.stderr.strip())
    with ln3.running():
        got = ln3.tcp(fresh('ai.test'))
        report.check('固定类 TCP 从主线三出去', got == R3_WAN, where(got))
        got = ln3.udp(fresh('ai.test'))
        report.check('固定类 UDP 从主线三出去', got == R3_WAN, where(got))
        ln3.pressure(1)
        got = ln3.tcp(fresh('web.test'))
        report.check('压力为 1 时普通类从备线主 IP 出去', got == DC_MAIN, where(got))
        got = ln3.tcp(fresh('ai.test'))
        report.check('压力为 1 时固定类仍从主线三出去', got == R3_WAN, where(got))
        ln3.pressure(0)
        report.check('占用率信号读到了隧道网卡 wgt3 的计数', ln3.status()['util'] >= 0)

        # 同一个源地址上的并发连接数：把本机可用的临时端口压到 64 个，再同时保持 200 条连接。
        # 绑定源地址时如果每条连接都先占一个本地端口，第 65 条就会失败。
        old_range = Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split()
        before = ln3.status()['counters']
        run('sysctl', '-qw', 'net.ipv4.ip_local_port_range=40000 40063')
        held, failed = [], 0
        try:
            targets = [(WEB, 4000), (WEB, 443), (WEB, 80), (WEB, 8443), (ANCHOR_A, 443)]
            for i in range(200):
                host, port = targets[i % len(targets)]
                try:
                    # 测试客户端自己用区间外的端口，不占那 64 个。
                    s, _ = socks_open(ln3.proxy, 1, host, port, timeout=5, source=(HOST, 20000 + i))
                    held.append(s)
                except (OSError, AssertionError):
                    failed += 1
            time.sleep(2.5)  # tidegate 先回复再拨号，等拨号结果和状态页都更新
        finally:
            # 先恢复端口范围再读状态：端口真被占满时，连管理接口的请求都发不出去。
            run('sysctl', '-qw', f'net.ipv4.ip_local_port_range={old_range[0]} {old_range[1]}')
        status = ln3.status()
        errors = sum(status['counters'][k] - before[k] for k in ('dial_errors', 'fallbacks'))
        report.check('只有 64 个临时端口时，同一源地址同时保持 200 条到 5 个目标的连接',
                     failed == 0 and errors == 0 and status['active_flows'] == 200,
                     f'入口失败 {failed}，拨号失败或改道 {errors}，活跃 {status["active_flows"]}')
        for s in held:
            s.close()

        run('ip', 'link', 'set', 'wgt3', 'down')
        got = ln3.tcp(fresh('ai.test'), timeout=5)
        report.check('隧道断开后固定类连接失败，没有改从备线 IP 出去（路由表里有 unreachable 兜底）', got is None, where(got))
        run('ip', 'link', 'set', 'wgt3', 'up')
        tunnel_routes('wgt3', '10.60.0.26', '201')
        # 没有兜底路由时会怎样：查表落空后回到主表，带着隧道的源地址从默认网卡出去。
        run('ip', 'route', 'flush', 'table', '201')
        got = ln3.tcp(fresh('ai.test'), timeout=4)
        report.note('表里没有任何路由（也没有 unreachable 兜底）时固定类的去向', where(got) + '；包带着隧道源地址从默认网卡发出，这里因为没有回程而不通，真实机器上若有宽泛的 NAT 规则就会变成从备线 IP 出去')
        tunnel_routes('wgt3', '10.60.0.26', '201')

    part_three(report, make, fresh)
    part_four(report, make, fresh)

    (work / 'results.json').write_text(json.dumps(report.rows, ensure_ascii=False, indent=1))
    total = sum(1 for row in report.rows if row['ok'] is not None)
    print(f'\n{total - report.failed} 项通过，{report.failed} 项失败。', flush=True)
    return 1 if report.failed else 0


def part_three(report, make, fresh):
    """核对去向、端口和协议规则、UDP 改判：都在真实的选路和防火墙规则下过一遍。"""
    def last(done):
        """check 输出里最能说明结果的一行：有路由核对的结论就用它，否则用最后一行。"""
        lines = [line.strip() for line in (done.stdout + done.stderr).splitlines() if line.strip()]
        verdict = [line for line in lines if '路由核对' in line or line.startswith('错误')]
        return (verdict or lines or [''])[-1][:200]

    # ================================================================== 三（甲）按源地址查表
    report.section('三、核对去向：按源地址查表的线路')
    plain = make('ln3', f'{HOST}:1087', f'local_addr: {R3_SRC}, stats_interface: wgt3', 'ipv6: false')
    # 探测间隔放到 30 秒：下面“1 秒内发现”的几项只能靠内核的路由变化通知，等不到定时核对。
    guarded = make('ln3x', f'{HOST}:1088', f'local_addr: {R3_SRC}, stats_interface: wgt3, expect_interface: wgt3',
                   'ipv6: false', interval='30s')
    nft_load(NFT_ASTRAY)
    done = guarded.check()
    report.check('check 通过，并报告主线出口的流量从 wgt3 出去', done.returncode == 0 and '路由核对通过：流量从 wgt3 出去' in done.stdout, last(done))
    done = plain.check()
    report.check('没写 expect_interface 时 check 给出提示', done.returncode == 0 and '没有写 expect_interface' in done.stdout)

    with ExitStack() as stack, ExitStack() as comparison:
        comparison.enter_context(plain.running())
        stack.enter_context(guarded.running())
        got = guarded.tcp(fresh('ai.test'))
        report.check('路由正常时固定类 TCP 从主线三出去', got == R3_WAN, where(got))
        got = guarded.udp(fresh('ai.test'))
        report.check('路由正常时固定类 UDP 从主线三出去', got == R3_WAN, where(got))
        report.check('状态页显示主线出口的去向核对通过', guarded.route()['ok'] is True, guarded.route())

        # ---- 隧道的路由没了，也没有 unreachable 兜底：查表落空，回到主表，要从默认网卡出去。
        held_plain, held = plain.hold(fresh('ai.test')), guarded.hold(fresh('ai.test'))
        time.sleep(0.8)  # 等两条连接都拨出去
        report.check('两个实例各有一条固定类的长连接', plain.status()['active_flows'] == 1 and guarded.status()['active_flows'] == 1,
                     f'{plain.status()["active_flows"]} / {guarded.status()["active_flows"]}')
        nft_load(NFT_WIDENAT)
        run('ip', 'route', 'flush', 'table', '201')
        started = time.monotonic()
        wait(lambda: not guarded.route()['ok'], 3, '发现去向不对')
        took = time.monotonic() - started
        report.check('路由表被清空后 1 秒内发现去向不对（靠内核的路由变化通知，定时核对要等 30 秒）', took < 1, f'{took:.2f} 秒；{guarded.route().get("detail", "")}')
        report.check('已有的固定类连接随即被断开', closed_within(held, 2))
        report.check('对照：没写 expect_interface 的实例，已有连接还留着', not closed_within(held_plain, 0.5))

        before = astray_packets()
        got = plain.tcp(fresh('ai.test'), timeout=5)
        report.check('对照：没写 expect_interface 时，固定类从备线主 IP 出去了（这就是要堵的漏点）', got == DC_MAIN and astray_packets() > before,
                     f'{where(got)}；带隧道源地址从默认网卡出去的 SYN 和 UDP 包数 {before} → {astray_packets()}')
        # 对照用的实例到此为止：它的探测包也会走错路，留着会混进下面的计数。
        held_plain.close()
        comparison.close()
        time.sleep(0.3)
        before, refused = astray_packets(), guarded.status()['counters']['route_refused']
        got_tcp = guarded.tcp(fresh('ai.test'), timeout=5)
        got_udp = guarded.udp(fresh('ai.test'), timeout=2)
        time.sleep(1.2)  # 再留出一点时间，覆盖至少一轮链路探测（被拒绝的探测会很快重试）
        after, refused_after = astray_packets(), guarded.status()['counters']['route_refused']
        report.check('写了 expect_interface 时，固定类 TCP 和 UDP 都被拒绝', got_tcp is None and got_udp is None, f'{where(got_tcp)} / {where(got_udp)}')
        report.check('而且没有发起任何新连接：TCP 的 SYN、UDP 数据报、域名解析和链路探测的包都没有从默认网卡出去', after == before,
                     f'带隧道源地址从默认网卡出去的 SYN 和 UDP 包数 {before} → {after}')
        report.check('拒绝次数记在 route_refused 里', refused_after > refused, f'{refused} → {refused_after}')
        got = guarded.tcp(fresh('web.test'), timeout=6)
        report.check('普通类这时改走备线', got == DC_MAIN, where(got))
        done = guarded.check()
        report.check('这时跑 check 不通过，并指出流量不会从 wgt3 出去', done.returncode != 0 and '路由核对未通过' in done.stdout, last(done))
        held.close()

        tunnel_routes('wgt3', '10.60.0.26', '201')
        started = time.monotonic()
        wait(lambda: guarded.route()['ok'], 3, '发现去向恢复')
        report.check('路由恢复后 1 秒内重新放行', time.monotonic() - started < 1, f'{time.monotonic() - started:.2f} 秒')
        got = guarded.tcp(fresh('ai.test'))
        report.check('固定类重新从主线三出去', got == R3_WAN, where(got))
        kinds = [event['kind'] for event in guarded.status_events()]
        report.check('事件记录里有 route-bad 和 route-ok', 'route-bad' in kinds and 'route-ok' in kinds, kinds)

        # ---- 策略路由规则被删（路由表还在）：同样是回到主表。
        run('ip', 'rule', 'del', 'from', R3_SRC, 'lookup', '201', 'pref', '2010')
        wait(lambda: not guarded.route()['ok'], 3, '发现规则被删')
        before = astray_packets()
        got = guarded.tcp(fresh('ai.test'), timeout=5)
        report.check('策略路由规则被删后，固定类被拒绝，没有包发出去', got is None and astray_packets() == before, where(got))
        run('ip', 'rule', 'add', 'from', R3_SRC, 'lookup', '201', 'pref', '2010')
        wait(lambda: guarded.route()['ok'], 3, '发现规则恢复')

        # ---- 网卡关掉（有 unreachable 兜底）：内核本来就不会放行，这里看 tidegate 的判断是否一致。
        run('ip', 'link', 'set', 'wgt3', 'down')
        wait(lambda: not guarded.route()['ok'], 3, '发现网卡关闭')
        got = guarded.tcp(fresh('ai.test'), timeout=5)
        report.check('隧道网卡关掉后，固定类被拒绝', got is None, f'{where(got)}；{guarded.route().get("detail", "")}')
        run('ip', 'link', 'set', 'wgt3', 'up')
        tunnel_routes('wgt3', '10.60.0.26', '201')
        wait(lambda: guarded.route()['ok'], 3, '发现网卡恢复')
        got = guarded.tcp(fresh('ai.test'))
        report.check('网卡恢复后固定类从主线三出去', got == R3_WAN, where(got))

        # ---- 发往本机自己的公网地址
        with socket.socket() as listener:
            listener.bind((DC_ALT, 4001))
            listener.listen(4)
            listener.settimeout(1)
            got = guarded.tcp(DC_ALT, port=4001, timeout=3)
            try:
                listener.accept()[0].close()
                reached = True
            except socket.timeout:
                reached = False
            report.check('目标是本机自己的公网地址时拒绝连接（不让外面的人借它访问本机的服务）', got is None and not reached,
                         f'本机监听的端口{"收到了" if reached else "没有收到"}连接')
    run('nft', 'delete', 'table', 'ip', 'widenat')

    never = make('ln3n', f'{HOST}:1091', f'local_addr: {R3_SRC}, expect_interface: wgt9', 'ipv6: false')
    done = never.check()
    report.check('expect_interface 写了一块不存在的网卡时 check 不通过', done.returncode != 0 and '路由核对未通过' in done.stdout, last(done))
    both = make('ln3v6', f'{HOST}:1092', f'local_addr: {R3_SRC}, ipv6: true', 'ipv6: false')
    done = both.check()
    report.check('只按 IPv4 源地址引流却打开 IPv6 的配置被拒绝', done.returncode != 0 and 'local_addr6' in done.stderr + done.stdout, last(done))

    # ================================================================== 三（乙）按属组打标
    report.section('三、核对去向：按属组打标的线路')
    marked = make('ln1x', f'{HOST}:1089', f'gid: {GID1}, stats_interface: wgt1, expect_interface: wgt1, route_mark: 0x101',
                  f'local_addr: {DC_SRC}', interval='30s')
    done = marked.check()
    report.check('check 通过，并报告主线出口的流量从 wgt1 出去', done.returncode == 0 and '路由核对通过：流量从 wgt1 出去' in done.stdout, last(done))
    if shutil.which('setpriv'):
        # 自带的 systemd 单元以非特权用户运行，只留三项能力。核对去向用的查询不需要特权，这里照那样跑一遍。
        caps = '+net_raw,+net_admin,+setgid'
        done = run('setpriv', '--reuid', '65534', '--regid', '65534', '--clear-groups', '--inh-caps', caps, '--ambient-caps', caps,
                   marked.tidegate, 'check', '-c', marked.config, '-url', f'http://{WEB}/ip', check=False)
        report.check('以非特权用户、只带三项能力运行时（和自带的 systemd 单元一样），去向核对照常通过',
                     done.returncode == 0 and '路由核对通过：流量从 wgt1 出去' in done.stdout, last(done))
    wrong = make('ln1w', f'{HOST}:1093', f'gid: {GID1}, expect_interface: wgt1, route_mark: 0x102', f'local_addr: {DC_SRC}')
    done = wrong.check()
    report.check('route_mark 写成另一条线的标记时 check 不通过', done.returncode != 0 and '路由核对未通过' in done.stdout, last(done))
    missing = make('ln1q', f'{HOST}:1094', f'gid: {GID1}, expect_interface: wgt1', f'local_addr: {DC_SRC}')
    done = missing.check()
    report.check('按属组引流又要核对去向、却没写 route_mark 的配置被拒绝', done.returncode != 0 and 'route_mark' in done.stderr + done.stdout, last(done))

    both = make('ln1xm', f'{HOST}:1095', f'gid: {GID1}, fwmark: 0x101, stats_interface: wgt1, expect_interface: wgt1',
                f'local_addr: {DC_SRC}', interval='30s')
    with ExitStack() as stack:
        stack.enter_context(marked.running())
        stack.enter_context(both.running())
        got = marked.tcp(fresh('ai.test'))
        report.check('路由正常时固定类从主线一出去', got == R1_WAN, where(got))
        got = both.tcp(fresh('ai.test'))
        report.check('属组和 fwmark 一起写：固定类从主线一出去', got == R1_WAN, where(got))
        got = both.udp(fresh('ai.test'))
        report.check('属组和 fwmark 一起写：固定类 UDP 从主线一出去', got == R1_WAN, where(got))

        drops, refused = guard_drops(), marked.status()['counters']['route_refused']
        run('ip', 'route', 'flush', 'table', '101')
        wait(lambda: not marked.route()['ok'], 3, '发现去向不对')
        got_tcp, got_udp = marked.tcp(fresh('ai.test'), timeout=5), marked.udp(fresh('ai.test'), timeout=2)
        report.check('路由表 101 被清空后，固定类 TCP 和 UDP 都被拒绝', got_tcp is None and got_udp is None, f'{where(got_tcp)} / {where(got_udp)}')
        report.check('拒绝发生在发包之前：tunnel_guard 没有丢过包', guard_drops() == drops and marked.status()['counters']['route_refused'] > refused,
                     f'tunnel_guard 丢弃的包数 {drops} → {guard_drops()}，route_refused {refused} → {marked.status()["counters"]["route_refused"]}')
        tunnel_routes('wgt1', '10.7.0.1', '101')
        wait(lambda: marked.route()['ok'], 3, '发现去向恢复')
        got = marked.tcp(fresh('ai.test'))
        report.check('路由恢复后固定类重新从主线一出去', got == R1_WAN, where(got))

        # ---- 核对不到的情况：防火墙的打标规则整个没了。路由表没变，所以核对仍然通过；
        # 只按属组引流的流量不再被打标，按默认路由出去。套接字自己带着标记（fwmark）的不受影响。
        run('nft', 'delete', 'table', 'inet', 'steer')
        got = marked.tcp(fresh('ai.test'), timeout=5)
        report.note('局限：防火墙的打标规则被整个清掉时，只按属组引流的固定类的去向（去向核对看的是路由表，看不到防火墙规则）', where(got))
        got = both.tcp(fresh('ai.test'), timeout=5)
        report.check('同样的情况下，属组和 fwmark 一起写的实例仍从主线一出去', got == R1_WAN, where(got))
        # 防火墙每个包先用连接标记覆盖包标记（单写 fwmark 会失效的那种写法）：属组规则会把标记补回来。
        load_dc_rules(clobber=True)
        got = both.tcp(fresh('ai.test'), timeout=5)
        report.check('防火墙覆盖包标记时，属组和 fwmark 一起写的实例同样从主线一出去', got == R1_WAN, where(got))
        load_dc_rules()
        wait(lambda: marked.tcp(fresh('ai.test')) == R1_WAN, 10, '打标规则恢复')

    # ================================================================== 三（丙）端口规则和协议规则
    report.section('三、端口规则、协议规则和 UDP 改判')
    extra = ('  - {name: closed, policy: reject, rules: ["tcp:8443"]}\n'
             '  - {name: signal, policy: pinned, rules: ["protocol:stun", "port:3478", "port:53"]}\n')
    ports = make('ln1p', f'{HOST}:1096', f'gid: {GID1}, stats_interface: wgt1, expect_interface: wgt1, route_mark: 0x101',
                 f'local_addr: {DC_SRC}', classes=extra)
    with ports.running():
        ports.pressure(1)
        got = ports.udp(WEB)
        report.check('压力为 1 时，普通的 UDP 数据报从备线副 IP 出去', got == DC_ALT, where(got))
        got = ports.udp(WEB, payload=STUN_BINDING)
        report.check('同一个目标和端口，发的是 STUN 请求时从主线一出去（protocol:stun）', got == R1_WAN, where(got))
        got = ports.udp(WEB, port=3478)
        report.check('发往 3478 端口的 UDP 从主线一出去（port:3478）', got == R1_WAN, where(got))
        before = dns_forwarded('r1')
        with UDPAssociation(ports.proxy) as association:
            reply = association.exchange(WEB, 53, DNS_QUERY)
        report.check('客户端自己发的 DNS 查询从主线一出去（port:53）', reply is not None and reply[:2] == DNS_QUERY[:2] and dns_forwarded('r1') > before,
                     f'主线一转发的 DNS 包 {before} → {dns_forwarded("r1")}')
        got = ports.tcp(WEB)
        report.check('没有规则命中的 TCP 仍从备线副 IP 出去', got == DC_ALT, where(got))
        got = ports.tcp(WEB, port=8443, timeout=3)
        report.check('tcp:8443 归到拒绝类：连接被拒绝', got is None, where(got))

        # 同一个 UDP 关联、同一个目标：先发普通数据报（走备线），再发 STUN 请求。
        with UDPAssociation(ports.proxy) as association:
            first = association.whoami(WEB)
            second = association.whoami(WEB, payload=STUN_BINDING)
            third = association.whoami(WEB)
        report.check('已经走备线的 UDP 流上出现 STUN 请求时，整条流改到主线，之后不再回到备线',
                     (first, second, third) == (DC_ALT, R1_WAN, R1_WAN), f'{where(first)} → {where(second)} → {where(third)}')
        report.check('改判次数记在 udp_reroutes 里', ports.status()['counters']['udp_reroutes'] >= 1, ports.status()['counters']['udp_reroutes'])
        ports.pressure(0)


# 主线三的对端上模拟线路的连接数上限：从隧道进来的 TCP 连接同时超过 CAP 条时，新连接的握手包被丢掉。
CAP = 50
NFT_CAPACITY = '''
table ip capacity {
  chain forward {
    type filter hook forward priority 0; policy accept;
    iifname "wg" tcp flags & (syn | ack) == syn ct count over %d counter drop
  }
}
''' % CAP


def capacity_drops():
    """主线三的对端因为连接数超限丢掉的握手包数。"""
    out = run(*nsx('r3', 'nft', 'list', 'chain', 'ip', 'capacity', 'forward')).stdout
    return int(out.split('packets')[1].split()[0])


class Holder:
    """在一个实例上保持若干条长连接，模拟占着名额不放的连接。"""

    def __init__(self, instance, fresh):
        self.instance, self.fresh, self.socks = instance, fresh, {}

    def to(self, count, suffix='ai.test'):
        """把 suffix 这一类站点上保持的连接调整到 count 条。"""
        held = self.socks.setdefault(suffix, [])
        while len(held) < count:
            held.append(self.instance.hold(self.fresh(suffix)))
        while len(held) > count:
            held.pop().close()

    def close(self):
        for held in self.socks.values():
            for s in held:
                s.close()
        self.socks = {}

    def settle(self, primary, seconds=8):
        """等主线出口上的连接数变成 primary 条（连接是先回复再拨号的，要等它们真的拨出去）。"""
        wait(lambda: self.instance.conns()['tcp'] == primary, seconds, f'{self.instance.name} 主线上有 {primary} 条连接')


def part_four(report, make, fresh):
    """连接数上限：线路按整台机器限制同时连接数时，分级让位。"""
    report.section('四、连接数上限：不设 connections.limit 时顶到线路的上限')
    loaded = subprocess.run(nsx('r3', 'nft', '-f', '-'), input=NFT_CAPACITY, text=True, capture_output=True)
    if loaded.returncode:
        raise RuntimeError('主线侧连接数规则装载失败：' + loaded.stderr)
    line = f'local_addr: {R3_SRC}, stats_interface: wgt3, expect_interface: wgt3'
    classes = ('  - {name: soft, policy: pinned, overflow: true, rules: ["soft.test"]}\n'
               '  - {name: bulk, policy: elastic, priority: 10, rules: ["bulk.test"]}\n')
    # 探测间隔放到 30 秒：这一段要看的是“没有任何反应时”新连接的遭遇，不让探测丢包把压力值调上去。
    unlimited = make('ln3u', f'{HOST}:1097', line, 'ipv6: false', classes=classes, interval='30s')
    with unlimited.running():
        holder = Holder(unlimited, fresh)
        holder.to(CAP)
        holder.settle(CAP, 12)
        report.check(f'线路的上限是 {CAP} 条：{CAP} 条固定类长连接都从主线三出去了', unlimited.conns()['tcp'] == CAP and unlimited.conns()['limit'] == 0,
                     f'主线上 {unlimited.conns()["tcp"]} 条；没有配置上限时状态页照样显示连接数')
        before = capacity_drops()
        got, took = unlimited.timed_tcp(fresh('web.test'), timeout=8)
        report.check('再来一条普通站点的连接：握手包被线路丢掉，卡到拨号超时（2 秒）才改走备线', got == DC_MAIN and took > 1.5,
                     f'{where(got)}，用了 {took:.1f} 秒')
        got, took = unlimited.timed_tcp(fresh('ai.test'), timeout=8)
        report.check('再来一条固定类的连接：连不上', got is None, f'{where(got)}，用了 {took:.1f} 秒')
        report.check('主线三的对端确实丢了握手包', capacity_drops() > before, f'{before} → {capacity_drops()}')
        holder.close()

    # ================================================================== 四（乙）分级让位
    report.section('四、连接数上限：connections.limit 设为 40（比线路的 50 留出余量）')
    # 让控制循环在测试里动得快一些；比例用默认值：enter 32 条、exit 26 条、shed_all 36 条、overflow 38 条。
    quick = ('  trip_after: 2s\n  raise_cooldown: 2s\n  clear_after: 3s\n  lower_cooldown: 1s\n  lower_step: 0.25\n'
             '  backoff_initial: 3s\n  backoff_max: 6s\n')
    limited = make('ln3c', f'{HOST}:1098', line, 'ipv6: false', classes=classes, control=quick,
                   extra='connections:\n  limit: 40\n')
    done = limited.check()
    report.check('check 列出各级对应的连接条数', done.returncode == 0 and all(f'{n} 条' in done.stdout for n in (32, 36, 38)),
                 ' / '.join(' '.join(line.split()) for line in done.stdout.splitlines() if '条（' in line)[:400])
    with limited.running():
        holder = Holder(limited, fresh)
        drops = capacity_drops()

        def probe():
            """四类站点各来一条新连接：不可溢出的固定类、可溢出的固定类、普通站点、下载类。"""
            got = []
            for suffix in ('ai.test', 'soft.test', 'web.test', 'bulk.test'):
                ip, took = limited.timed_tcp(fresh(suffix), timeout=6)
                got.append((ip, took))
            return got

        def show(got):
            return ' / '.join(f'{where(ip)} {took:.2f}s' for ip, took in got)

        def quick_enough(got):
            return all(took < 1 for _, took in got)

        # ---- 低于 enter
        holder.to(30)
        holder.settle(30)
        got = probe()
        report.check('占用 30 条（低于 enter）：四类站点的新连接都从主线三出去', [ip for ip, _ in got] == [R3_WAN] * 4, show(got))
        report.check('这时状态页的级别是 ok，压力值是 0', limited.conns()['level'] == 'ok' and limited.status()['pressure'] == 0,
                     f'{limited.conns()["level"]}，压力 {limited.status()["pressure"]}')

        # ---- enter：22 条固定类加 11 条下载类，共 33 条。控制循环按优先级让位，下载类最先。
        holder.to(22)
        holder.settle(22)  # 等断开的那几条从计数里退出再开新的，否则两头叠在一起会先碰到 shed_all
        holder.to(11, 'bulk.test')
        holder.settle(33)
        wait(lambda: limited.status()['pressure'] >= 0.5, 20, '压力值升到 0.5')
        raises = [e for e in limited.status_events() if e['kind'] == 'raise']
        report.check('占用 33 条（到了 enter）：控制循环按步上调压力值，原因记为 conns',
                     raises and all(e.get('cause') == 'conns' for e in raises),
                     '；'.join(f'{e["from"]:.1f}→{e["to"]:.1f} {e.get("cause")}' for e in raises))
        report.check('级别变化记在事件里', any(e['kind'] == 'conn-level' and e.get('cause') == 'enter' for e in limited.status_events()),
                     [f'{e.get("cause")} {e.get("detail")}' for e in limited.status_events() if e['kind'] == 'conn-level'])
        report.check('已有的连接一条没动', limited.conns()['tcp'] == 33 and limited.status()['counters']['evicted'] == 0,
                     f'主线上 {limited.conns()["tcp"]} 条，驱逐 {limited.status()["counters"]["evicted"]} 条')
        got_bulk, _ = limited.timed_tcp(fresh('bulk.test'))
        got_soft, _ = limited.timed_tcp(fresh('soft.test'))
        report.check('压力值过半后，下载类的新连接从备线出去，可溢出的固定类仍从主线三出去', (got_bulk, got_soft) == (DC_MAIN, R3_WAN),
                     f'{where(got_bulk)} / {where(got_soft)}')
        # 下载类的连接自然更替：旧的断开、新的建立，新的这时都走备线，主线上的连接数随之回落。
        holder.to(0, 'bulk.test')
        holder.to(11, 'bulk.test')
        holder.settle(22)
        report.check('下载类的连接更替一轮之后，主线上的连接数从 33 条降到 22 条', limited.conns()['tcp'] == 22, limited.conns()['tcp'])
        wait(lambda: limited.status().get('blocked') == 'conns', 30, '回切被连接数余量拦下')
        held_at = limited.status()['pressure']
        time.sleep(4)
        report.check('连接数降到 exit 以下后压力值回落，但停在“下载类回来又会顶上去”的那一级，不再往下降',
                     limited.status().get('blocked') == 'conns' and limited.status()['pressure'] == held_at and 0 < held_at < 1,
                     f'压力停在 {held_at:.2f}，blocked={limited.status().get("blocked")}')

        # ---- shed_all
        holder.to(36)
        holder.settle(36)
        got = probe()
        report.check('占用 36 条（到了 shed_all）：普通站点和下载类的新连接都从备线出去，两种固定类仍从主线三出去',
                     [ip for ip, _ in got] == [R3_WAN, R3_WAN, DC_MAIN, DC_MAIN] and quick_enough(got), show(got))
        wait(lambda: limited.status()['pressure'] == 1, 4, '压力值升到 1')
        report.check('控制循环随即把压力值升到 1，级别是 shed_all', limited.conns()['level'] == 'shed_all', limited.conns()['level'])

        # ---- overflow
        holder.to(38)
        holder.settle(38)
        got = probe()
        report.check('占用 38 条（到了 overflow）：可溢出的固定类的新连接也从备线出去，不可溢出的固定类仍从主线三出去',
                     [ip for ip, _ in got] == [R3_WAN, DC_MAIN, DC_MAIN, DC_MAIN] and quick_enough(got), show(got))
        # 级别是控制循环每秒看一次记下来的；数据面不等它，上面的新连接已经改道了。
        wait(lambda: limited.conns()['level'] == 'overflow' and limited.status_events()[-1].get('cause') == 'overflow', 4, '事件里记下 overflow')
        counters = limited.status()['counters']
        report.check('溢出的固定类连接记在 conn_overflow 里', counters['conn_overflow'] >= 1,
                     f'conn_overflow={counters["conn_overflow"]}，conn_shed={counters["conn_shed"]}')
        answer = limited.admin('/classify?host=' + fresh('soft.test'))
        report.check('classify 这时说明可溢出的固定类因为连接数改走备线', answer['exit'] == 'dc' and answer.get('conn_limited') is True, answer)

        # ---- 超过 limit
        holder.to(45)
        holder.settle(45)
        got = probe()
        report.check('占用 45 条（超过 limit，还没到线路的 50 条）：不可溢出的固定类照样从主线三出去，而且不卡',
                     [ip for ip, _ in got] == [R3_WAN, DC_MAIN, DC_MAIN, DC_MAIN] and quick_enough(got), show(got))
        report.check('整个过程中主线三的对端没有丢过一个握手包', capacity_drops() == drops, f'{drops} → {capacity_drops()}')

        # ---- 回落
        holder.close()
        holder.settle(0)
        wait(lambda: limited.status()['pressure'] == 0, 40, '压力值回到 0')
        got = probe()
        report.check('连接都断开后压力值逐步回到 0，四类站点的新连接重新从主线三出去', [ip for ip, _ in got] == [R3_WAN] * 4, show(got))
        kinds = [e.get('cause') for e in limited.status_events() if e['kind'] == 'conn-level']
        first_seen = [kinds.index(k) if k in kinds else -1 for k in ('enter', 'shed_all', 'overflow')]
        report.check('事件里先后记着 enter、shed_all、overflow，最后回到 ok',
                     -1 not in first_seen and first_seen == sorted(first_seen) and kinds[-1] == 'ok', kinds)

    # ================================================================== 四（丙）同一台主线机器上的两个实例
    report.section('四、连接数上限：同一台主线机器上的两个实例合起来算')
    port_a, port_b = Instance.next_admin, Instance.next_admin + 1
    peers = 'connections:\n  limit: 40\n  peers: ["%s:%d"]\n'
    first = make('ln3a', f'{HOST}:1099', line, 'ipv6: false', classes=classes, control=quick, extra=peers % (HOST, port_b))
    second = make('ln3b', f'{HOST}:1100', line, 'ipv6: false', classes=classes, control=quick, extra=peers % (HOST, port_a))
    assert (first.admin_port, second.admin_port) == (port_a, port_b)
    with first.running(), second.running():
        drops = capacity_drops()
        holder_a, holder_b = Holder(first, fresh), Holder(second, fresh)
        holder_a.to(20)
        holder_b.to(10)
        holder_a.settle(20)
        holder_b.settle(10)
        wait(lambda: first.conns()['total'] == 30 and second.conns()['total'] == 30, 6, '两个实例互相查到对方的连接数')
        got_a, got_b = first.tcp(fresh('web.test')), second.tcp(fresh('web.test'))
        report.check('甲 20 条、乙 10 条，合计 30 条（低于 enter）：两个实例的普通站点都从主线三出去', (got_a, got_b) == (R3_WAN, R3_WAN),
                     f'{where(got_a)} / {where(got_b)}；甲看到的合计 {first.conns()["total"]}，其中对方 {first.conns()["peers"]}')
        holder_b.to(16)
        holder_b.settle(16)
        wait(lambda: first.conns()['total'] == 36 and second.conns()['total'] == 36, 6, '合计到 36 条')
        got_a, got_b = first.timed_tcp(fresh('web.test')), second.timed_tcp(fresh('web.test'))
        report.check('乙涨到 16 条，合计 36 条（到了 shed_all）：甲自己只有 20 条，普通站点的新连接也改走备线',
                     (got_a[0], got_b[0]) == (DC_MAIN, DC_MAIN) and got_a[1] < 1 and got_b[1] < 1,
                     f'{where(got_a[0])} {got_a[1]:.2f}s / {where(got_b[0])} {got_b[1]:.2f}s；甲的级别 {first.conns()["level"]}')
        holder_b.to(18)
        holder_b.settle(18)
        wait(lambda: first.conns()['total'] == 38, 6, '合计到 38 条')
        got_soft, got_hard = first.tcp(fresh('soft.test')), first.tcp(fresh('ai.test'))
        report.check('合计 38 条（到了 overflow）：甲上可溢出的固定类改走备线，不可溢出的仍从主线三出去', (got_soft, got_hard) == (DC_MAIN, R3_WAN),
                     f'{where(got_soft)} / {where(got_hard)}')
        report.check('这一段主线三的对端同样没有丢过握手包', capacity_drops() == drops, f'{drops} → {capacity_drops()}')
        holder_b.close()
        wait(lambda: first.conns()['total'] == 20 and first.conns()['level'] == 'ok', 6, '乙的连接断开后合计回落')
        report.check('乙的连接断开后，甲看到的合计回到 20 条，级别回到 ok', True, f'{first.conns()["total"]} 条，{first.conns()["level"]}')
        holder_a.close()
    run(*nsx('r3', 'nft', 'delete', 'table', 'ip', 'capacity'))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--tidegate', default='/tmp/tidegate')
    parser.add_argument('--helper', default='/tmp/tbhelper')
    parser.add_argument('--work', default='/tmp/tg-steer')
    parser.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--client', help=argparse.SUPPRESS)
    parser.add_argument('--target', help=argparse.SUPPRESS)
    parser.add_argument('--source', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.client:
        client_mode(args)
    elif args.inner:
        sys.exit(inner(args))
    else:
        outer(args)


if __name__ == '__main__':
    main()
