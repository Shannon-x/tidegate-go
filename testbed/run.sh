#!/usr/bin/env bash
# 用网络命名空间搭一个“本机 + 主线对端 + 互联网”的小环境，模拟高峰，验证 tidegate 的分流效果。
# 需要 root、iproute2（ip、tc）和 nft（可选）。不会改动宿主机的网络配置。
#
# 用法： run.sh <标签> <输出目录> <control|baseline> [fast]
#   control   正常运行，tidegate 按拥塞程度分流
#   baseline  观察模式（dry_run），所有流量始终走主线，作为对照
#   fast      用加速的控制参数和压缩的时间线做快速自检（约 4 分钟）；
#             不加则使用生产默认参数（约 17 分钟）
set -euo pipefail

TAG=${1:?标签}; OUT=${2:?输出目录}; MODE=${3:-control}; SPEED=${4:-full}
TG=${TG:-/tmp/tidegate}; HELPER=${HELPER:-/tmp/tbhelper}
HERE=$(cd "$(dirname "$0")" && pwd)
DC=tg-dc-$TAG; RESI=tg-resi-$TAG; INET=tg-inet-$TAG
mkdir -p "$OUT"

cleanup() {
  for ns in $DC $RESI $INET; do
    ip netns pids $ns 2>/dev/null | xargs -r kill 2>/dev/null || true
  done
  sleep 0.3
  for ns in $DC $RESI $INET; do ip netns del $ns 2>/dev/null || true; done
}
trap cleanup EXIT
cleanup

for ns in $DC $RESI $INET; do
  ip netns add $ns
  ip -n $ns link set lo up
  ip netns exec $ns sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done

# wg0 <-> wgr：代替本机和主线对端之间的 WireGuard 隧道
ip link add wg0 netns $DC type veth peer name wgr netns $RESI
ip -n $DC addr add 10.60.0.1/30 dev wg0;        ip -n $DC link set wg0 up
ip -n $RESI addr add 10.60.0.2/30 dev wgr;      ip -n $RESI link set wgr up
# eth0 <-> dci：本机自己的上联
ip link add eth0 netns $DC type veth peer name dci netns $INET
ip -n $DC addr add 198.51.100.1/30 dev eth0;    ip -n $DC link set eth0 up
ip -n $INET addr add 198.51.100.2/30 dev dci;   ip -n $INET link set dci up
# rwan <-> ri：主线的宽带线路
ip link add rwan netns $RESI type veth peer name ri netns $INET
ip -n $RESI addr add 203.0.113.1/30 dev rwan;   ip -n $RESI link set rwan up
ip -n $INET addr add 203.0.113.2/30 dev ri;     ip -n $INET link set ri up
# “互联网”上的服务器地址
for a in 192.0.2.10 192.0.2.11 192.0.2.12; do ip -n $INET addr add $a/32 dev lo; done

# 本机：默认路由走自己的上联；绑定到 wg0 的套接字查 100 号表，走隧道。
# 真实部署里对应的就是这两条命令（WireGuard 没有网关，写成 default dev wg0）。
ip -n $DC route add default via 198.51.100.2
ip -n $DC rule add oif wg0 table 100
ip -n $DC route add default via 10.60.0.2 dev wg0 table 100
# 主线对端：转发并做 NAT
ip -n $RESI route add default via 203.0.113.2
ip netns exec $RESI sysctl -qw net.ipv4.ip_forward=1
if ! ip netns exec $RESI nft -f - 2>/dev/null <<'NFT'
table ip nat { chain post { type nat hook postrouting priority 100; oifname "rwan" masquerade; } }
NFT
then
  # 内核没有 NAT 支持时退而求其次：不做地址转换，让“互联网”知道回程路由
  ip -n $INET route add 10.60.0.0/30 via 203.0.113.1
fi

# 主线线路的带宽：上行（经隧道回本机的方向）和下行都用 tbf 限速，300ms 的队列模拟缓冲膨胀
shape() {
  ip netns exec $RESI tc qdisc replace dev wgr root tbf rate ${1}mbit burst 64kb latency 300ms
  ip netns exec $INET tc qdisc replace dev ri  root tbf rate ${2}mbit burst 64kb latency 300ms
}
shape 30 60
# 本机上联限到 300Mbps，免得模拟时把 CPU 跑满
ip netns exec $INET tc qdisc replace dev dci root tbf rate 300mbit burst 256kb latency 50ms

ip netns exec $INET $HELPER serve > "$OUT/serve.log" 2>&1 &
sleep 0.5

DRY=false; [ "$MODE" = baseline ] && DRY=true
if [ "$SPEED" = fast ]; then
  TIMING='
  trip_after: 3s
  raise_cooldown: 5s
  clear_after: 20s
  lower_cooldown: 8s
  flap_window: 45s
  backoff_initial: 30s
  backoff_max: 4m
  ceiling_ttl: 2m'
  PROBE='
  interval: 1s
  timeout: 450ms'
  T_PEAK=20; T_DROP=90; T_BACK=150; T_END=190; T_TOTAL=320
else
  TIMING=''; PROBE=''
  T_PEAK=60; T_DROP=300; T_BACK=480; T_END=600; T_TOTAL=1020
fi

cat > "$OUT/config.yaml" <<YAML
listen: 127.0.0.1:1080
admin: 127.0.0.1:9090
dry_run: $DRY
exits:
  resi: {bind_interface: wg0, dns: ["192.0.2.10:53"]}
  dc:   {dns: ["192.0.2.10:53"]}
classes:
  - {name: pinned, policy: pinned, rules: ["ai.test"]}
  - {name: bulk, policy: elastic, shed: [0.0, 0.4], rules: ["keyword:video"]}
default: {name: general, policy: elastic, shed: [0.4, 1.0]}
probe:
  targets: ["192.0.2.11:443", "192.0.2.12:443"]$PROBE
control:
  capacity_mbps: 30$TIMING
YAML

ip netns exec $DC $TG check -offline -c "$OUT/config.yaml" > "$OUT/check.log"
ip netns exec $DC $TG run -c "$OUT/config.yaml" > "$OUT/tidegate.log" 2>&1 &
sleep 1
ip netns exec $DC python3 "$HERE/poll.py" 127.0.0.1:9090 "$OUT/status.csv" $T_TOTAL &

# 高峰时间线：容量先正常，然后骤降到 8Mbps，再恢复
( sleep $T_DROP; shape 8 8; echo "$(date +%T) capacity -> 8 Mbps" >> "$OUT/timeline.log"
  sleep $((T_BACK - T_DROP)); shape 30 60; echo "$(date +%T) capacity -> 30 Mbps" >> "$OUT/timeline.log" ) &

PHASES="[{\"at\":0,\"bulk\":0,\"web\":3},{\"at\":$T_PEAK,\"bulk\":8,\"web\":30},{\"at\":$T_END,\"bulk\":0,\"web\":3}]"
echo "phases=$PHASES drop=$T_DROP back=$T_BACK total=$T_TOTAL mode=$MODE speed=$SPEED" > "$OUT/params.txt"
ip netns exec $DC $HELPER load -phases "$PHASES" -duration $T_TOTAL -out "$OUT/load.csv" > "$OUT/load.log" 2>&1

ip netns exec $DC python3 - > "$OUT/final-status.json" <<'PY' || true
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:9090/status", timeout=2).read().decode())
PY
ip netns exec $DC python3 - > "$OUT/events.json" <<'PY' || true
import urllib.request
print(urllib.request.urlopen("http://127.0.0.1:9090/events", timeout=2).read().decode())
PY
echo "done: $OUT"
