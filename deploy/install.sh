#!/usr/bin/env bash
# 把 tidegate 安装到本机。在解压后的目录里以 root 运行：
#   sudo bash deploy/install.sh            单实例，配置在 /etc/tidegate/config.yaml
#   sudo bash deploy/install.sh line1       多实例中的一个，配置在 /etc/tidegate/line1.yaml，服务名 tidegate@line1
# 可以重复运行来升级：只替换程序，不会覆盖你改过的配置、自己维护的规则清单和已有的 geosite.dat。
set -euo pipefail

cd "$(dirname "$0")/.."

INSTANCE="${1:-}"
if [ -n "$INSTANCE" ] && ! [[ "$INSTANCE" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$ ]]; then
  echo "实例名只能用字母、数字、下划线和连字符：$INSTANCE" >&2
  exit 1
fi
if [ "$INSTANCE" = "config" ]; then
  echo "实例名不能叫 config（它是单实例配置的文件名）" >&2
  exit 1
fi

case "$(uname -m)" in
  x86_64)  ARCH=amd64 ;;
  aarch64) ARCH=arm64 ;;
  *) echo "不支持的架构：$(uname -m)，请用 go build ./cmd/tidegate 自行编译" >&2; exit 1 ;;
esac
BIN="dist/tidegate-linux-$ARCH"
[ -f "$BIN" ] || { echo "找不到 $BIN" >&2; exit 1; }

install -m 0755 "$BIN" /usr/local/bin/tidegate
install -d -m 0755 /etc/tidegate /etc/tidegate/rules /opt/tidegate
install -m 0644 README.md /opt/tidegate/README.md

# 规则清单：自己维护的文件（第一行带 tidegate:curated 标记）已存在就不动。
for f in rules/*; do
  name=$(basename "$f")
  dst="/etc/tidegate/rules/$name"
  if [ -f "$dst" ] && head -n1 "$dst" | grep -q '^# tidegate:curated'; then
    continue
  fi
  install -m 0644 "$f" "$dst"
done

# geosite.dat：已有就不动（用 tidegate fetch-geo 更新）。
if [ ! -f /etc/tidegate/geosite.dat ]; then
  install -m 0644 geodata/geosite.dat /etc/tidegate/geosite.dat
  echo "已安装 /etc/tidegate/geosite.dat（随源码附带的版本，见 geodata/SOURCE.md）。"
fi

if [ -n "$INSTANCE" ]; then
  CONF="/etc/tidegate/$INSTANCE.yaml"
  UNIT="tidegate@$INSTANCE"
else
  CONF="/etc/tidegate/config.yaml"
  UNIT="tidegate"
fi

if [ ! -f "$CONF" ]; then
  install -m 0644 deploy/config.example.yaml "$CONF"
  if [ -n "$INSTANCE" ]; then
    # 每个实例有自己的状态目录。
    sed -i "s#^state_file: .*#state_file: /var/lib/tidegate-$INSTANCE/state.json#" "$CONF"
  fi
  echo "已生成 $CONF（观察模式）。请先按注释修改标了【必改】的项。"
else
  echo "保留现有的 $CONF。"
fi

install -m 0644 deploy/tidegate.service /etc/systemd/system/tidegate.service
install -m 0644 "deploy/tidegate@.service" "/etc/systemd/system/tidegate@.service"
systemctl daemon-reload

cat <<MSG

安装完成。接下来：
  1. 编辑 $CONF：按机器上现有的引流方式填写 exits（见 README 的“配置三步”第 1 步）
MSG
if [ -n "$INSTANCE" ]; then
  cat <<MSG
     多实例时，每个实例的 listen 和 admin 端口要各不相同
MSG
fi
cat <<MSG
  2. tidegate check -c $CONF     # 确认两个出口都通，且出口 IP 不同
  3. systemctl enable --now $UNIT
  4. 把上游程序的出站指向这个实例的 listen 地址（见 README 的“配置三步”第 2 步）
  5. curl -s 127.0.0.1:9090/status      # 查看状态（端口以配置里的 admin 为准）
MSG
