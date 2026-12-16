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


def udp_whoami(proxy, host, port=4000, timeout=4):
    try:
        control, bound = socks_open(proxy, 3, '0.0.0.0', 0)
    except (OSError, AssertionError):
        return None
    relay = (proxy[0] if bound[0] in ('0.0.0.0', '::') else bound[0], bound[1])
    with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(b'\0\0\0' + socks_address(host, port) + b'ping', relay)
            frame = sock.recv(65536)
        except OSError:
            return None
    skip = 4 + {1: 4, 4: 16}.get(frame[3], 1 + frame[4]) + 2
    return frame[skip:].partition(b'|')[0].decode(errors='replace')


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

    def __init__(self, tidegate, work, name, listen, resi, dc):
        self.tidegate, self.name = tidegate, name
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
  - {{name: pinned, policy: pinned, rules: ["ai.test"]}}
default: {{name: general, policy: elastic}}
probe:
  targets: ["{ANCHOR_A}:443", "{ANCHOR_B}:443"]
  interval: 1s
  timeout: 400ms
  down_after: 3
control:
  capacity_mbps: 100
''')
        os.chmod(self.config, 0o644)

    @contextmanager
    def running(self, **popen):
        with self.log.open('ab') as output:
            child = subprocess.Popen([self.tidegate, 'run', '-c', str(self.config)], stdin=subprocess.DEVNULL,
                                     stdout=output, stderr=subprocess.STDOUT, **popen)
            try:
                wait(lambda: self.status() is not None and self.status()['time'] > '0002', 15, f'{self.name} 启动')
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

    def pressure(self, value):
        self.admin(f'/override?pressure={value}', 'POST')
        wait(lambda: abs(self.status()['pressure'] - value) < 1e-9, 5, '压力值生效')

    def check(self):
        return run(self.tidegate, 'check', '-c', self.config, '-url', f'http://{WEB}/ip', check=False)

    def tcp(self, host, **kw):
        return tcp_whoami(self.proxy, host, **kw)

    def udp(self, host):
        return udp_whoami(self.proxy, host)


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

    def make(name, listen, resi, dc):
        return Instance(tidegate, work, name, listen, resi, dc)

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

    (work / 'results.json').write_text(json.dumps(report.rows, ensure_ascii=False, indent=1))
    total = sum(1 for row in report.rows if row['ok'] is not None)
    print(f'\n{total - report.failed} 项通过，{report.failed} 项失败。', flush=True)
    return 1 if report.failed else 0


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
