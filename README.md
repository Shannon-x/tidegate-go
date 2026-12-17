# tidegate

SOCKS5 中间层，有主线和备线两个出口，按主线链路的拥塞程度给连接选出口。用 Go 编写，单个静态二进制，
唯一的第三方依赖是 YAML 解析库。

## 目录

| 路径 | 内容 |
| --- | --- |
| `deploy/config.example.yaml` | 带完整注释的配置示例 |
| `deploy/tidegate.service`、`deploy/tidegate@.service`、`deploy/install.sh` | systemd 单元（单实例和多实例模板）、安装脚本 |
| `Dockerfile`、`deploy/docker/` | 容器镜像的构建文件、入口脚本和 compose 示例 |
| `geodata/` | 随源码附带的 `geosite.dat`（来源和校验值见 `geodata/SOURCE.md`） |
| `rules/` | 自己维护的规则清单 |
| `cmd/`、`internal/` | 源码 |
| `testbed/` | 在网络命名空间里跑的两套测试 |

配置里主线出口是 `residential` 指向的那个出口，备线出口是 `datacenter` 指向的那个，示例里分别叫 `resi` 和 `dc`。

## 安装

需要 Go 1.23 或更新版本。编译到 `dist/` 之后运行安装脚本：

```bash
mkdir -p dist && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o dist/tidegate-linux-$(go env GOARCH) ./cmd/tidegate
sudo bash deploy/install.sh
```

一台机器接了多条主线时，每条线装一个实例，见第 1 步末尾的“一台机器多条线”。

### 用容器运行

镜像由仓库里的工作流（`.github/workflows/image.yml`）构建，推到 `ghcr.io/shannon-x/tidegate-go`。
amd64 和 arm64 分开构建、各有自己的标签，另外合并出两种架构通用的标签：

| 标签 | 内容 |
| --- | --- |
| `0.5.0`、`latest` | 发布的版本，两种架构通用，docker 自动选本机的那个 |
| `0.5.0-amd64`、`0.5.0-arm64` | 同一个版本的单架构镜像 |
| `edge`、`edge-amd64`、`edge-arm64` | main 分支最新一次构建 |

推送到 main 时发布 `edge`；源码里的版本号（`cmd/tidegate/main.go` 的 `version`）还没有对应的镜像时，同时发布这个版本和 `latest`。
推送 `v0.5.0` 这样的标签也会发布对应的版本。拉取请求只构建和检查，不推送。

```bash
docker login ghcr.io          # 镜像没有设成公开时才需要，用有 read:packages 权限的令牌登录
docker compose -f deploy/docker/compose.yaml up -d
```

第一次启动时，入口脚本往 `/etc/tidegate` 里放一份示例配置（观察模式）、规则清单和 `geosite.dat`，已有的文件不动。
之后的配置步骤和下面“配置三步”一样，不同的只有这几处：

- **必须用宿主机网络**（compose 示例里已经写了 `network_mode: host`）。出口要用宿主机上的隧道网卡、策略路由和防火墙规则，
  上游进程也是连宿主机的 `127.0.0.1:1080`。
- **`gid` 写数字。** 容器里没有宿主机的组名，用 `getent group tunnel1` 查出数字填进去。
  宿主机防火墙按属组匹配时看的就是这个数字，容器里创建的套接字同样匹配得上。
- **权限**：容器以 root 运行，但只保留 `NET_RAW`、`NET_ADMIN`、`SETGID` 三项能力，根文件系统只读。用不到的能力可以从 compose 文件里删掉。
- **命令对照**：

  | 直接安装 | 容器 |
  | --- | --- |
  | `tidegate check -c /etc/tidegate/config.yaml` | `docker compose -f deploy/docker/compose.yaml run --rm tidegate check -c /etc/tidegate/config.yaml` |
  | `systemctl reload tidegate` | `docker kill -s HUP tidegate` |
  | `journalctl -u tidegate -f` | `docker logs -f tidegate` |
  | `tidegate fetch-geo -c /etc/tidegate/config.yaml` | `docker compose -f deploy/docker/compose.yaml run --rm tidegate fetch-geo -c /etc/tidegate/config.yaml` |

- 一台机器多条线：每条线一个服务，各用各的配置文件和状态卷，`command` 写成 `["run", "-c", "/etc/tidegate/line2.yaml"]`。

在本机构建某一种架构的镜像（编译阶段是交叉编译，不需要模拟器）：

```bash
docker buildx build --platform linux/arm64 -t tidegate:arm64 .
```

## 配置三步

### 1. 按机器上现有的引流方式填写出口

tidegate 自己不建隧道，也不改路由和防火墙。它只需要知道：主线出口的连接要带上什么记号，
机器上现有的规则才会把它送进隧道。四种记号对应四个配置项，可以组合使用：

| 配置项 | tidegate 做什么 | 配合机器上的什么规则 |
| --- | --- | --- |
| `bind_interface: wg0` | 把套接字绑定到这块网卡 | `ip rule add oif wg0 table 100`，或者隧道本身就是默认路由 |
| `gid: tunnel1` | 以这个属组的身份创建套接字 | nft `meta skgid`（或 iptables `-m owner --gid-owner`）按属组打标，再由 `ip rule fwmark` 查表 |
| `fwmark: 0x101` | 给套接字打标 | `ip rule add fwmark 0x101 lookup 101` |
| `local_addr: 10.60.0.25` | 绑定源地址 | `ip rule add from 10.60.0.25 lookup 201`，或者按源地址放行、做 NAT 的防火墙规则 |

备线出口同样可以写这四项，什么都不写就是本机默认路由。没有绑定网卡时，另写一项 `stats_interface: 隧道网卡名`，
tidegate 用它的收发计数算带宽占用率。

后三种方式靠机器上的策略路由把流量送进隧道。那条路由哪天不在了，流量会按默认路由从备线出去。
所以主线出口用后三种方式时，再写一项 `expect_interface: 隧道网卡名`：流量不从这块网卡出去就不连。
详见下面的“核对去向”。

下面按机器上现有的做法对号入座。前两种在模拟环境里搭出来测过，见后面的“测试”。

#### 情况一：按进程属组打标

机器上的做法是：隧道写了 `Table = off`，不接管默认路由；nft 按进程属组给新连接打标，`ip rule` 按标记查表走隧道，
表里有 unreachable 兜底，另有规则丢掉带标却不走隧道的包；某个源地址（下面以 10.90.0.1 为例）的连接不打标，
SNAT 后从备线出。

```yaml
exits:
  resi:
    gid: tunnel1              # 和上游进程同一个属组。找不到组名时写数字（getent group tunnel1 查）
    expect_interface: wgt1   # 流量应当从这块网卡出去，不是就不连
    route_mark: 0x101        # 防火墙给这个属组打的标记，核对去向时用
    stats_interface: wgt1    # 隧道网卡，用来算带宽占用率
  dc:
    local_addr: 10.90.0.1    # 沿用现有的“这个源地址不打标、SNAT 后从备线出”
```

这样防火墙对 tidegate 主线出口的连接和对上游进程的连接走的是同一条规则：打标、查表、unreachable 兜底、
防泄漏规则全部照旧生效，隧道断了固定类流量只会连不上，不会改从备线 IP 出去。

为什么不只写 `fwmark: 0x101`：那要看防火墙脚本怎么写。如果它在每个包上都先用连接标记覆盖包标记
（保存和恢复连接标记时很常见的写法），套接字自己打的标会被清掉，流量就不进隧道。属组方式不受这个影响。
两种情形模拟环境里都测了。

`gid` 和 `fwmark` 可以一起写（`fwmark` 填防火墙打的那个标记，这时 `route_mark` 不用写）。只写 `gid` 时，
流量进不进隧道全看防火墙的打标规则在不在；一起写的话套接字自己带着标记，打标规则哪天没装上（比如重载防火墙失败），
流量照样进隧道，防火墙覆盖包标记时又有属组规则把标记补回来。两种情形模拟环境里也都测了。需要 `NET_ADMIN` 能力，自带的单元已经给了。

以属组创建套接字需要 CAP_SETGID，自带的 systemd 单元已经给了。启动时会自检，权限不够直接报错退出。

**上游进程怎样连到 tidegate。** 上游进程带着这个属组，它连 `127.0.0.1:1080` 的连接同样会被打标。
防泄漏规则如果写成“带标且出口网卡不是隧道就丢”而没有放行回环，这条连接会被丢掉（模拟环境里按这种写法测，确实连不上）。
装好 tidegate 后先测一下：

```bash
sudo -g tunnel1 curl -s -m 3 -o /dev/null 127.0.0.1:9090/status && echo 回环可用 || echo 回环被挡
```

回环可用就什么都不用做。被挡的话三选一：

1. 让上游程序用源地址 10.90.0.1 去连 tidegate（多数程序的出站里可以指定源地址）。按现有规则这个源地址不打标，不用动防火墙。
2. 在打标的链和防泄漏的链最前面各加一条 `oifname "lo" accept`。
3. 把 tidegate 的 `listen` 改成 `10.90.0.1:1080`，上游程序出站里的地址跟着改。这时入口不在回环上，
   要确认这个地址只有本机能访问，或者给入口设 `username` 和 `password`。

也可以不写 `gid`，让整个 tidegate 以这个属组运行（systemd 单元里加 `Group=tunnel1`，不需要 CAP_SETGID）：
主线出口什么都不写，备线出口照样写 `local_addr: 10.90.0.1`。区别是 tidegate 的所有连接都带属组，
哪个出口走哪边全靠源地址那条规则来分，不如按出口写 `gid` 清楚。

#### 情况二：按源地址查表

机器上的做法是：隧道有自己的地址（下面以 10.60.0.25 为例），`ip rule add from 10.60.0.25 lookup <表>`，表里默认走隧道。

```yaml
exits:
  resi:
    local_addr: 10.60.0.25
    expect_interface: wgt3   # 流量应当从这块网卡出去，不是就不连
    stats_interface: wgt3
  dc: {}                     # 默认路由。机器有多个公网 IP 时可以写 local_addr 指定用哪个
```

隧道断开、表里的默认路由消失时，查表落空会回到主表，包带着隧道的源地址从默认网卡发出去；
机器上要是有一条宽泛的 NAT 规则，它就成了从备线的地址出去。`expect_interface` 拦的就是这种情况。
另外建议给那张表补上兜底路由，让内核自己也不放行，两道防线互不依赖：

```bash
ip route add unreachable default metric 4278198272 table <表>
```

`local_addr` 只管 IPv4。这个出口要走 IPv6 的话，把 `ipv6` 打开并写上 `local_addr6`（同样要有对应的 `ip -6 rule`）；
只打开 `ipv6` 不写 `local_addr6`，IPv6 连接就没有任何引流设置，这样的配置启动时直接报错。

绑定源地址时，tidegate 把选本地端口推迟到连接那一刻（IP_BIND_ADDRESS_NO_PORT），
所以同一个源地址上的并发连接数不受“两三万个本地端口”的限制。

#### 情况三：隧道是一块独立网卡，没有别的规则

主线出口写 `bind_interface: wg0`。内核需要一条规则：绑定到 wg0 的连接查一张单独的路由表，这张表的默认路由指向隧道。
建议写进 `wg0.conf` 的 `PostUp`：

```bash
ip route add default dev wg0 table 100
ip rule add oif wg0 table 100
```

同时确认 `wg0.conf` 里对端的 `AllowedIPs` 包含 `0.0.0.0/0`，否则隧道不会放行发往公网的包。

#### 情况四：wg-quick 接管了整机默认路由

主线出口不用写任何引流方式，反而是备线出口需要绕开隧道：wg-quick 会放行带有它自己 fwmark 的包，
用 `wg show wg0 fwmark` 查到这个值（通常是 51820），填到备线出口上：

```yaml
exits:
  resi:
    expect_interface: wg0    # wg-quick 被关掉、默认路由回到物理网卡时，主线出口拒绝连接
    stats_interface: wg0
  dc:
    fwmark: 51820
```

#### 核对去向

写了 `expect_interface` 的出口，每次要往外发东西之前（TCP 拨号、UDP 流的第一个包、这个出口自己的域名解析、链路探测），
先向内核问一句“按现在的路由规则，这个包会从哪块网卡出去”，和 `ip route get` 是同一个查询，不需要特权。
答案不是这块网卡，或者根本没有路由，就拒绝，一个包也不发：

- 固定类连不上，不会改从备线出去（`pinned_when_down: fallback` 时改走备线，和链路断开时一样）。
- 弹性类改走备线。
- 状态页的 `routes` 一栏、指标 `tidegate_exit_route_ok` 和日志里的 `exit route check failed` 会显示出来，
  被拒绝的次数记在 `route_refused`。

网卡、地址、路由、`ip rule` 有变化时内核会通知，tidegate 收到后立刻重新核对（模拟环境里约 0.1 秒），
另外每个探测间隔再核对一遍。发现去向不对时，这个出口上已有的连接会被立刻断开，因为它们后续的包同样会走错。

按属组引流时要多写一项 `route_mark`：内核第一次选路时还没有标记，是防火墙打标之后才重新选的路，
核对时要用这个标记把第二次选路模拟出来。`fwmark`、`local_addr`、`bind_interface` 不需要它。
用 `bind_interface` 的出口由内核保证只从那块网卡出去，可以不写 `expect_interface`。

它看的是路由表，以下情况不在它的能力范围内：

- 防火墙规则的变化。打标规则被清掉、NAT 规则被改，路由表并没有变。按属组引流时把 `fwmark` 一起写上可以防住前一种；
  机器上原有的防泄漏规则和兜底路由请继续保留。
- 从路由变化到发现之间的那一小段时间里，已有连接上的包可能已经按新的路由发出去。
- 断开已有连接时，内核会为每条连接发一个不带数据的 RST，它同样按新的路由走（带着隧道的源地址）。

#### 自检

几种情况都建议把反向路径过滤设成宽松模式，否则从隧道回来的包可能被丢弃：

```bash
sysctl -w net.ipv4.conf.all.rp_filter=2
```

配好之后运行自检。它先检查两个出口的设置在本机能不能生效（网卡在不在、源地址是不是本机的、能不能切换属组），
列出每个出口到各个探测目标的去向，再经两个出口各连一次探测目标，并查出口 IP：

```bash
tidegate check -c /etc/tidegate/config.yaml
```

看到“两个出口都可用，且出口 IP 不同”才算配对了。提示两个出口 IP 相同，说明主线出口的流量没有真正进隧道。
主线出口既没有绑定网卡也没有写 `expect_interface` 时，自检会提示补上。
以后每次改动机器上的路由或防火墙脚本，都再跑一遍。

#### 一台机器多条线

每条主线跑一个实例，各有各的配置、端口和压力值，互不影响：

```bash
sudo bash deploy/install.sh line1   # 生成 /etc/tidegate/line1.yaml，服务名 tidegate@line1
sudo bash deploy/install.sh line2   # 生成 /etc/tidegate/line2.yaml，服务名 tidegate@line2
```

每个实例的配置里 `listen` 和 `admin` 的端口要各不相同（比如 1081 和 9091、1082 和 9092），
`exits.resi` 写各自那条线的引流方式。然后把每个上游进程的出站指向它那条线的实例。

几条线接在同一台主线机器上、而那台机器按整机限制同时连接数时，让这几个实例互相报数，见“连接数上限”。

### 2. 把上游程序的出站指向 tidegate

上游程序用 SOCKS5 连 `listen` 里写的地址（默认 `127.0.0.1:1080`），TCP 和 UDP 都走它。
原先由上游程序自己选线路的那部分设置（绑定网卡、指定源地址、策略路由等）要去掉，选出口的事交给 tidegate。
目标是域名时把域名原样传过来，不要先在上游程序里解析成 IP。

#### tidegate 怎么拿到域名

- 上游程序传来的目标是域名：直接按域名分类。
- 目标是纯 IP 的 TCP：从首包里取 TLS SNI 或 HTTP Host（80、443、8080、8443 端口）。
- 目标是纯 IP 的 UDP：如果是 QUIC 握手包，解开它取 SNI。握手拆成两个包、次序打乱都能处理。
- 都取不到：按 IP 规则和默认类处理。例外是 443 端口上看起来是 QUIC 却取不到域名的 UDP，默认丢弃，
  客户端会回落到 TCP 再被正确分类；443 端口上不是 QUIC 的 UDP（视频会议用的 STUN 等）照常转发。
- 不靠域名的归类：UDP 数据报是不是 STUN 请求（WebRTC 用它探测出口地址）、目标端口是多少，都可以写进规则，
  见“分类和优先级”。示例配置把 STUN 和 DNS 固定在主线。

发往本机、内网、链路本地地址的请求默认拒绝，域名解析到这些地址的也一样（`private_targets`）。
本机网卡上配着的地址（包括公网 IP）也算在内，网卡和地址有变化时自动更新。
这是因为 tidegate 后面是本机自己和主线一侧的内网，不拦的话任何一个用户都能经它访问本机上只对本机开放的端口。

### 3. 先观察，再生效

示例配置默认 `dry_run: true`：照常探测和计算，但所有流量仍走主线，不做任何切换。
让它跑一两个高峰时段，看日志里的 `pressure raise` 出现在什么时候、当时的 `infl_ms`（延迟升高了多少毫秒）
和 `loss` 是多少，再对照下面的“阈值怎么调”。确认判断合理后把 `dry_run` 改成 `false` 并重启。

## 日常使用

```bash
curl -s 127.0.0.1:9090/status           # 当前压力值、探测数据、主线上的连接数、各类流量、最近的动作、最大的连接
curl -s 127.0.0.1:9090/metrics          # Prometheus 指标
curl -s "127.0.0.1:9090/classify?host=youtube.com"     # 某个域名现在走哪个出口

tidegate classify -c /etc/tidegate/config.yaml example.com youtube.com   # 离线查分类
tidegate classify -c /etc/tidegate/config.yaml 8.8.8.8:53/udp            # 带端口：主机:端口，后面可以加 /udp 或 /tcp
tidegate classify -c /etc/tidegate/config.yaml -protocol stun 203.0.113.9:19302/udp   # 假设内容是 STUN

# 人工干预：压力值固定为 1（可卸载流量全部走备线）持续 2 小时；clear=1 取消
curl -s -X POST "127.0.0.1:9090/override?pressure=1&ttl=2h"
curl -s -X POST "127.0.0.1:9090/override?clear=1"

# 更新 geosite.dat / geoip.dat 并让运行中的服务重新加载（规则重载不断开现有连接）
tidegate fetch-geo -c /etc/tidegate/config.yaml && systemctl reload tidegate

tidegate geo -c /etc/tidegate/config.yaml                    # geosite.dat 里有哪些分类
tidegate geo -c /etc/tidegate/config.yaml netflix            # 某个分类的内容
tidegate geo -c /etc/tidegate/config.yaml -find netflix.com  # 某个域名在哪些分类里

journalctl -u tidegate -f               # 日志
```

配置里写了 `admin_token` 时，管理接口的每个请求都要带上它，否则返回 401：

```bash
curl -s -H "Authorization: Bearer $TOKEN" 127.0.0.1:9090/status
```

管理接口能改压力值、重载规则，还能看到每条连接的目标。机器上有别的用户或程序能连到回环地址时建议设令牌；
`admin` 写的不是回环地址时必须设，否则启动报错。

日志里值得关注的几种行：

| 日志 | 含义 |
| --- | --- |
| `pressure raise from=0 to=0.4 cause=rtt` | 判定拥塞，上调压力。cause 为 rtt（延迟）、loss（丢包）、util（带宽占用）、conns（连接数）或 down（断线） |
| `pressure lower from=0.4 to=0.3` | 持续畅通，回切一步 |
| `evicted flows from residential exit flows=5 mbps=38` | 把 5 条大流量连接从主线迁走 |
| `flap=true` | 回切后很快又拥塞，已撤销这一步并进入退避 |
| `residential link state changed state=down` | 探测连续全部失败，判定主线断线 |
| `exit route check failed ... flows_closed=12` | 这个出口的流量不会从 `expect_interface` 出去。已拒绝新连接，并断开了 12 条已有连接 |
| `exit route check passed again` | 去向恢复正常 |
| `connection count level changed from=enter to=shed_all conns=903 limit=1000` | 主线上的连接数升到或降到了另一级，见“连接数上限” |

## 它是怎么决定的

**压力值** p 在 0 到 1 之间，由控制器维护。每一类可卸载流量在压力轴上有一段卸载区间，
区间按优先级从低到高依次排开。示例配置是四档，各占四分之一：

| 档 | 类 | 优先级 | 卸载区间 | 内容 |
| --- | --- | --- | --- | --- |
| 最先卸载 | `bulk` | 10 | 0 到 0.25 | 下载、系统更新、测速、网盘 |
| 第二 | `media` | 30 | 0.25 到 0.5 | 视频、直播、音乐 |
| 第三 | `general` | 50 | 0.5 到 0.75 | 没有归入其他类的所有流量 |
| 最后才动 | `important` | 80 | 0.75 到 1 | 工作、邮件、开发、金融、购物 |
| 不参与 | `signal`、`ai`、`social`、`verify`、`region` | 固定 | 无 | 示例里的五个固定类 |

p=0.125 时下载类卸载了一半；p=0.25 时下载类全部走备线，影音类刚要开始；p 要升到 0.75 以上才会碰到重要类。
压力回落时顺序相反，重要类最先全部回到主线。怎样改这几档见下面的“分类和优先级”。

**按站点粘性**：每个站点（YouTube、Netflix 这类服务按整个服务算）被哈希到 0 到 1 之间的一个固定位置，
某类流量当前留在主线的比例是 f，位置小于 f 的站点走主线，其余走备线。这样同一个站点同一时刻只从一个出口出去，
压力变化时只有边缘上的少数站点换出口。

**拥塞判定**用三个信号，任一个超过进入阈值并持续 6 秒即判定拥塞：

| 信号 | 进入阈值 | 退出阈值 | 说明 |
| --- | --- | --- | --- |
| 延迟升高 | 比基线高 60 ms | 高出不到 25 ms | 经主线出口对锚点做 TCP 建连，取最近 5 轮中位数；基线是 6 小时内的最低值 |
| 探测丢包 | 8% | 3% | 最近 15 轮探测的失败比例 |
| 带宽占用 | 85% | 65% | 隧道网卡流量 ÷ `capacity_mbps` |

主线的实际带宽缩水时，“带宽占用”看起来并不高，靠的是延迟和丢包这两个信号。
线路限制的是同时连接数时，这三个信号都不灵，另有第四个信号，见下面的“连接数上限”。

**防抖**有四层：进入和退出用两组阈值（滞回）；拥塞要持续 6 秒、畅通要持续 60 秒才动作；
卸载快（每步 0.2，严重时 0.4）回切慢（每步 0.1，间隔 30 秒）；回切后 3 分钟内又拥塞就撤销这一步，
并在一段时间内不再往下试探，这个时间从 2 分钟起每次翻倍，最长 30 分钟。
另外回切前会估算要回来多少流量，主线装不下就不回切。

**驱逐**：只改新连接的去向见效太慢，因为视频和下载连接往往持续几分钟。压力上调时，
仍在主线上、按新压力值该走备线、速率超过 1 Mbps 的连接会被主动断开，客户端重连后走备线。
标了 `evict: false` 的类（示例里的重要类）不做这件事：压力升到它的区间时只有新连接改走备线，已经连上的不打断。

## 连接数上限

有些主线线路限制的不是带宽，而是**整台机器同时能有多少条连接**：超过之后，新连接的握手包被丢掉，
要等一两秒后的重传才连得上，更多时干脆连不上。这时延迟、丢包、带宽占用都还正常，上面三个信号要等探测自己也被丢包才有反应。
遇到这种线路，在配置里写上它的上限：

```yaml
connections:
  limit: 950          # 线路允许的同时连接数，比实际的上限低一些
```

tidegate 自己数主线出口上的连接，按“连接数 ÷ `limit`”分四级处理，比例都可以改：

| 连接数 | 默认比例 | 做什么 |
| --- | --- | --- |
| 到 `enter` | 80% | 算作拥塞，原因记为 `conns`：压力值按步上调，弹性类按优先级依次改走备线，同一个站点一起切换 |
| 到 `shed_all` | 90% | 弹性类的新连接立刻全部改走备线，不等控制循环；压力值直接升到 1 |
| 到 `overflow` | 95% | 固定类里写了 `overflow: true` 的，新连接也改走备线 |
| 降到 `exit` | 65% | 降到这个数或更少才开始回切；回切前先估算会回来多少条连接，装不下就先不回切 |

- **没写 `overflow: true` 的固定类任何时候都走主线**，`overflow` 到 `limit` 之间的名额就是留给它们的。
  哪些固定类可以在名额用完时让一让，由你在类上逐个决定；示例配置里一个都没打开。
- **只决定新连接的去向**。已经连上的连接不会因为连接数被断开（这种拥塞也不触发驱逐），名额要等它们自己结束才腾出来。
  所以长连接多的时候，连接数是慢慢降下来的。
- **`limit` 要比线路实际的上限低一些。** tidegate 只数得到经过它的连接；这条线上不经过它的连接、
  它自己的探测和域名解析同样占名额。先不写 `limit` 跑一段时间，`/status` 的 `conns` 一栏照样显示它数到的连接数，
  和线路那边看到的数对一对，差多少就留多少余量。
- **默认只数 TCP 连接。** 线路把 UDP 也算进去时打开 `count_udp`，UDP 流就和 TCP 连接一样计数、一样让位。
- **观察模式下只看不动**：级别变化照常写日志和事件，去向不变。

`tidegate check` 会把各级换算成条数列出来。运行中看 `/status` 的 `conns` 一栏（`total`、`level`）和
`counters` 里的 `conn_shed`、`conn_overflow`（因为连接数改走备线的弹性连接数和固定类连接数）；
`/metrics` 里对应 `tidegate_conns`、`tidegate_conn_limit`、`tidegate_conn_shed_total`、`tidegate_conn_overflow_total`。
`/classify` 的结果里出现 `conn_limited: true`，说明这个目标按分类本该走主线，只是此刻连接数到了上限。

写了 `overflow: true` 的固定类溢出时，同一个站点会同时有连接从两个出口出去（已有的在主线，新的在备线）。
对出口地址敏感的站点（查询出口地址的站点、人机验证、支付）不要打开它。

### 几个实例共用一台主线机器

上限是按整台主线机器算的、这台机器上又接了几条线（每条线一个实例）时，单个实例只看得到自己那一部分。
让它们互相报数：每个实例的 `limit` 都写整台机器的上限，`peers` 写其他实例的管理接口地址。

```yaml
# line1.yaml（管理接口 127.0.0.1:9091）
connections:
  limit: 950
  peers: ["127.0.0.1:9092", "127.0.0.1:9093"]
```

每个实例每个探测间隔查一次其他实例的 `/conns`，把大家的数加在一起和 `limit` 比，于是各实例看到的是同一个总数，
到了哪一级一起让位。某个实例暂时查不到时沿用它上一次的数，超过 15 秒仍查不到就不再把它算进来（`/status` 的 `conns.peer_list` 里标 `stale`）。
管理接口设了令牌时，查询带的是 `peer_token`；不写就用自己的 `admin_token`，几个实例用同一个令牌时什么都不用加。

## 分类和优先级

每一类写在配置的 `classes` 里，自上而下匹配，**先命中的生效**，都没命中的进 `default`。
所以范围小的类写前面、范围大的写后面：YouTube 在 `geosite:google` 里也有，但影音类排在重要类前面，它就归影音类。

```yaml
classes:
  - name: media
    policy: elastic
    priority: 30            # 1 到 100，数字越大越重要，不写是 50
    rules:
      - geosite:youtube
      - geosite:category-entertainment
  - name: important
    policy: elastic
    priority: 80
    evict: false            # 已经连上的连接不因为拥塞被断开
    rules:
      - geosite:google
      - geosite:category-finance
      - my-bank.example     # 也可以直接写域名
```

- **优先级怎么变成卸载顺序**：没有写 `shed` 的弹性类按 `priority` 从低到高分档，平分压力轴；优先级相同的类同一档，一起进退。
  加一档、删一档、改数字，区间都会自动重排。想让某一档占得更宽或更窄，给它写 `shed: [起点, 终点]`，写了就以它为准。
  `tidegate check -offline -c 配置文件` 会列出最终的卸载顺序。
- **规则写法**：`geosite:分类名`、`geoip:分类名`，以及域名（含子域名）、`full:`、`keyword:`、`regexp:`、`ip:`。
  `geosite:google@cn` 只取带 `cn` 属性的条目，`geosite:google@!cn` 取不带的。任何一种前面加 `exclude:` 表示从这一类里排除。
  规则多的时候可以放进 `rules_dir` 下的清单文件，用 `lists: [文件名]` 引用，语法相同。
- **按端口和协议**：`port:53` 匹配目标端口（TCP 和 UDP 都算），`tcp:25`、`udp:443` 只算一种；
  端口可以写范围和多项，如 `port:3478-3479,5349`。`protocol:stun` 匹配内容是 STUN / TURN 的 UDP 数据报，不管端口。
  一个类里的规则是“或”的关系；类与类之间仍然只看先后，前面的类靠域名命中了，后面的类写了它的端口也轮不到。
  所以要按端口或协议固定的类（示例里的 `signal`）写在最前面。
  线路只放行少数几个端口时，可以在最前面放一个 `datacenter` 类，把其余端口写进去
  （只放行 80 和 443 就是 `port:1-79,81-442,444-65535`），这些端口的流量就始终走备线。
- **数据文件**：`geodata.geosite` 和 `geodata.geoip` 指向 `geosite.dat`、`geoip.dat`。可以用随源码的那份，
  也可以直接指向机器上已有的同格式文件。v2fly 和 Loyalsoldier 两种发行版都能读。
  分类名写错、文件里没有这个分类，启动和重载时会直接报错（重载失败时继续用旧规则）。
- **`geoip:` 只对目标是 IP 的连接生效**（有些客户端不用域名、直连 IP）。目标是域名时 tidegate 在选好出口之后才解析，
  分类那一刻还没有 IP。仓库里没有附带 `geoip.dat`，要用的话在配置里写上路径再运行 `tidegate fetch-geo`。
- **同一个服务一起进退**：命中 `geosite:` 的域名，按“包含它的最小分类”归组。`youtube.com`、`googlevideo.com`、`ytimg.com`
  都属于 `youtube` 这个分类，它们同一时刻从同一个出口出去，不会页面走主线、视频走备线。
  `tidegate geo -find 域名` 能看到一个域名归在哪个组。没有归组的域名按可注册域名（`example.com`）算一个站点。
- **改完怎么确认**：`tidegate classify -c 配置文件 域名...` 列出每个域名的类别、优先级、在压力多大时被卸载。

## 阈值怎么调

- **误判拥塞太多**（主线明明不挤却在卸载）：调高 `rtt_enter_ms`。主线到锚点的延迟本身抖动大时常见。
- **拥塞了却没反应**：调低 `rtt_enter_ms`，或检查 `capacity_mbps` 是不是填得比实际带宽高。
- **来回切换**：加大 `clear_after`、`lower_cooldown`，或调低 `rtt_exit_ms` 让回切更保守。
- **主线常年跑不满**：调低各类的卸载区间终点没有用，应该检查是不是固定类之外的流量太少；
  也可以调高 `ceiling_margin`（最大 1）让回切更积极。
- **压力到 1 了固定类还是慢**：说明固定类流量自己就把主线占满了。分流帮不上忙，需要限速或加线路。

## 测试

单元测试：

```bash
go vet ./... && go test ./...
```

另外两套测试在网络命名空间里跑，需要 root、iproute2 和 nft，不改动宿主机的网络配置：

```bash
go build -o /tmp/tidegate ./cmd/tidegate && go build -o /tmp/tbhelper ./testbed/tbhelper
sudo bash testbed/run.sh a /tmp/run-control  control  fast    # 负载模拟：有分流
sudo bash testbed/run.sh b /tmp/run-baseline baseline fast    # 对照组：全部走主线
sudo python3 testbed/steer.py                                 # 引流方式
```

- `testbed/run.sh` 用三个网络命名空间搭出“本机、主线对端、互联网”，用 tbf 给主线限速，产生三类流量并在中途
  把主线带宽从 30 Mbps 砍到 8 Mbps。结果在输出目录的 `load.csv`（各类流量的延迟和速率）和 `status.csv`（压力值和探测数据）。
  去掉 `fast` 就是用默认控制参数跑完整的 17 分钟。
- `testbed/steer.py` 按第 1 步里的情况一和情况二各搭一遍策略路由和防火墙，然后看 tidegate 的连接实际是从哪个 IP
  到达“互联网”的，包括隧道断开、去掉兜底路由、防火墙不放行回环、缺少 CAP_SETGID 这些情形。
  第三部分测“核对去向”：清空隧道的路由表、删掉 `ip rule`、关掉网卡，对照写和不写 `expect_interface` 的两个实例，
  并数从默认网卡出去的包；另外在真实的选路和防火墙规则下过一遍端口规则、协议规则和 UDP 改判。
  第四部分测“连接数上限”：在主线对端上用 nft 的连接计数模拟“最多 50 条同时连接，超过就丢握手包”，
  先看不设 `connections.limit` 时新连接卡多久，再看设了之后各级怎样让位、对端还丢不丢握手包，
  以及同一台主线机器上的两个实例合起来算。

两套环境里的隧道都用虚拟网卡对代替，防火墙规则是按常见写法写的。规则的细节（标记怎么保存和恢复、
防泄漏规则放不放行回环）每台机器可能不同，真机上以 `tidegate check` 和第 1 步里那条回环测试的结果为准。

## 已知限制

- 优先级是按站点分的，不是按用户。上游程序不会把“是哪个用户”传过来，所以粘性也是按站点而不是按用户加站点。
- 分类的准确程度取决于 `geosite.dat`。它由社区维护，个别站点可能归错类或者没有收录；
  在意的站点用 `tidegate classify` 查一下，有出入就在对应的类里直接写域名，或者用 `exclude:` 排除。
- `geoip:` 规则只对目标是 IP 的连接生效，见“分类和优先级”。
- `gid` 方式需要 CAP_SETGID（或者让整个进程以那个属组运行）。有了这项能力，进程可以把自己的属组换成任意一个组，
  用不到 `gid` 时可以从 systemd 单元里删掉它。
- 压力变化时，边缘站点会换出口 IP。少数网站会因此要求重新登录或重新验证；对 IP 敏感的站点请加进固定类。
- 被驱逐的连接是硬断开的。视频播放器和支持断点续传的下载器会自动恢复，浏览器里的普通文件下载可能需要手动点继续。
- 固定类流量本身占满主线时无能为力，见“阈值怎么调”的最后一条。
- 没有做按用户限速。需要的话在上游程序或主线对端上做。
- 连接数上限只数经过 tidegate 的连接，也只决定新连接的去向：线路上不经过它的连接要靠 `limit` 留余量；
  长连接把名额占满之后，只能等它们自己结束。不可溢出的固定类自己就把名额占满时，新连接仍然会撞上线路的上限。
- `connections` 一段只在启动时读取，改了要重启。各类的 `overflow` 和分类规则一样，`reload` 就生效。
- 状态页和指标默认没有鉴权，监听在 127.0.0.1 上。要鉴权就设 `admin_token`；监听在别的地址时必须设。
  经 tidegate 访问本机和内网地址默认被拒绝（`private_targets`）。
- 本机的公网 IP 不在网卡上时（云主机的弹性 IP、上一级路由器做的端口映射），程序看不出那是本机，
  需要自己加一个 `reject` 类把它写进去，示例配置里有写法。
- “核对去向”看的是路由表，看不到防火墙规则的变化，也拦不住发现之前那一小段时间里已有连接上的包，见第 1 步的“核对去向”。
- `protocol:stun` 只认 UDP 上的 STUN / TURN。TCP 上的 TURN 认不出内容，靠 `port:3478-3479,5349` 这样的端口规则。
  语音、视频通话的数据和 STUN 在同一条流里，把 STUN 固定在主线，通话也就跟着走主线。
- 出口同时写了 `local_addr` 和 `local_addr6` 时，这个出口的 UDP 只走 IPv4（每个出口只有一个 UDP 套接字），IPv6 的 UDP 会被拒绝。
- 用了 ECH（加密的 ClientHello）的连接，读到的是外层的公共名字而不是真实域名，会按那个名字或默认类分类。
- QUIC 只认 v1、v2 和 draft-29。别的版本（如 Facebook 自己的 mvfst）取不到域名，在 443 端口上会被丢弃，客户端回落到 TCP。
- 同一个 UDP 关联里发往同一个地址和端口的包沿用第一个包的判断，直到这条流空闲超时。两种情况会重新判断：
  已经走备线的流上出现 STUN 请求或一条新的 QUIC 连接的握手包时，按它重新分类，该走主线就把整条流改到主线
  （只往主线改，不往备线改）；被丢弃的流每 5 秒重新判断一次。除此之外，同一条流里后来的包内容变了不会被发现。
- 测试环境里没有真实的 WireGuard 隧道和 systemd，也没有 IPv6：`local_addr6` 和 IPv6 的去向核对只有单元测试，没有端到端跑过。
  上线前先用观察模式跑，并以 `tidegate check` 的结果为准。

## 从 0.4.x 升级

配置格式向后兼容。不写 `connections.limit` 时行为和 0.4.0 完全一样。新加的都是可选项：

- `connections` 一段（`limit`、`enter`、`exit`、`shed_all`、`overflow`、`count_udp`、`peers`、`peer_token`）。
- 固定类的 `overflow: true`。
- `/status` 多了 `conns` 一栏和 `conn_shed`、`conn_overflow` 两个计数；事件多了 `conn-level`；
  管理接口多了 `/conns`（这个实例自己在主线出口上的连接数，供同一台主线机器上的其他实例查询）；
  `/classify` 的结果可能带 `conn_limited`。

## 从 0.3.x 升级

配置格式向后兼容，原来的配置文件可以直接用，新加的项都是可选的。有三种写法以前能启动、现在会报错，都是因为它们会让流量走错出口：

- 出口只按源地址引流（只写了 `local_addr`）又打开了 `ipv6`：把 `ipv6` 关掉，或者写上 `local_addr6`。
- `local_addr` 写的是 IPv6 地址：挪到 `local_addr6`。
- `admin` 没有监听在回环地址又没有 `admin_token`：设上令牌。

建议做的事：主线出口没有绑定网卡的，写上 `expect_interface`（按属组引流时再加 `route_mark` 或 `fwmark`）；
在分类的最前面加上示例配置里的 `signal` 类；然后跑一遍 `tidegate check`。

行为上的变化：目标是本机网卡上的公网地址时现在会被拒绝；被丢弃的 UDP 流 5 秒后会重新判断；
`/status` 多了 `routes` 一栏和 `route_refused`、`udp_reroutes` 两个计数，其中的计数器和活跃连接数现在是实时值。
