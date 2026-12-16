# 容器镜像。按目标架构分别构建：
#   docker buildx build --platform linux/amd64 -t tidegate:amd64 .
#   docker buildx build --platform linux/arm64 -t tidegate:arm64 .
#
# 编译阶段在构建机自己的架构上运行，交叉编译出目标架构的程序；
# 运行阶段只有 COPY、没有 RUN，所以构建另一种架构的镜像不需要模拟器。
#
# 两个基础镜像都写死了版本和摘要，升级时两处一起改（摘要用 docker buildx imagetools inspect <镜像:标签> 查）。
ARG GO_IMAGE=docker.io/library/golang:1.27.5-alpine3.25@sha256:e721a25341dede69b3663852da9a94e5e0fba7441ec4408b562b50aff5a41523
ARG RUNTIME_IMAGE=docker.io/library/alpine:3.25.1@sha256:d9cf96350ec9866cddd85dd2e5aabdde338cd3171de5cac73f2d3f02f3eb21e6

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w" -o /out/tidegate ./cmd/tidegate

FROM ${RUNTIME_IMAGE}
COPY --from=build /out/tidegate /usr/local/bin/tidegate
# 随镜像带一份示例配置、规则清单和 geosite.dat；入口脚本在配置目录里缺少它们时复制过去。
COPY deploy/config.example.yaml /usr/share/tidegate/config.example.yaml
COPY rules/ /usr/share/tidegate/rules/
COPY geodata/geosite.dat /usr/share/tidegate/geosite.dat
COPY --chmod=0755 deploy/docker/entrypoint.sh /usr/local/bin/tidegate-entrypoint
ENTRYPOINT ["/usr/local/bin/tidegate-entrypoint"]
CMD ["run", "-c", "/etc/tidegate/config.yaml"]
