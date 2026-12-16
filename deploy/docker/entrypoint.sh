#!/bin/sh
# 容器入口。/etc/tidegate 里缺少配置、规则清单或 geosite.dat 时，把随镜像带的那份复制过去
# （已有的文件一律不动），然后把全部参数交给 tidegate。
# 目录只读或者写不进去时跳过，不报错；之后 tidegate 自己会说缺什么。
set -u

SHARE=/usr/share/tidegate
ETC=/etc/tidegate

# 配置文件路径：取 -c 后面的参数，没有就用默认位置。
conf="$ETC/config.yaml"
prev=""
for arg in "$@"; do
  if [ "$prev" = "-c" ]; then conf="$arg"; fi
  prev="$arg"
done

seed() { # seed <随镜像的文件> <目标>
  [ -e "$2" ] && return 0
  mkdir -p "$(dirname "$2")" 2>/dev/null || return 0
  if cp "$1" "$2" 2>/dev/null; then
    echo "tidegate-entrypoint: 已放入 $2" >&2
  fi
}

case "${1:-}" in
  run|check|classify|geo|fetch-geo)
    case "$conf" in
      "$ETC"/*)
        if [ ! -e "$conf" ]; then
          seed "$SHARE/config.example.yaml" "$conf"
          [ -e "$conf" ] && echo "tidegate-entrypoint: 这是示例配置（观察模式），请按注释修改标了【必改】的项后重启" >&2
        fi
        seed "$SHARE/geosite.dat" "$ETC/geosite.dat"
        for f in "$SHARE"/rules/*; do
          seed "$f" "$ETC/rules/${f##*/}"
        done
        ;;
    esac
    ;;
esac

exec /usr/local/bin/tidegate "$@"
