# syntax=docker/dockerfile:1
# CFData-WEB 多阶段镜像构建：前端 Vite 构建 → Go 静态编译 → 最小 Alpine 运行镜像。
#
# 运行基准目录约定（internal/runtimepath）：非 Android 平台以可执行文件所在目录为
# 基准目录，配置、缓存、资产、日志与导出均落在该目录。运行阶段不直接把二进制放在
# /data，而是放在只读镜像目录 /opt/cfdata，由入口脚本在启动时复制到 /data 并执行
# /data/cfdata：这样所有运行文件都落入可挂载的 /data 卷，卷不会覆盖原始二进制，且
# 镜像升级时会自动刷新 /data/cfdata。
#
# 基础镜像按 multi-arch manifest list digest 固定，保证同一 Dockerfile 在 amd64/arm64
# 上解析到可复现的镜像内容；更新方式见 docs/TECHNICAL.md §8.1：
#   docker buildx imagetools inspect <image:tag>
# 取输出顶层的 Digest 后替换下方对应 sha256，并重新验证双架构构建。

# 构建工具镜像：Node 24（当前受支持 LTS，满足依赖 engines）与仓库要求的 Go 1.27.4；
# 运行阶段使用受支持的 Alpine 3.25 最小镜像。
ARG NODE_IMAGE=node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f
ARG GO_IMAGE=golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280
ARG RUNTIME_IMAGE=alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# 前端阶段：产出 internal/webui/dist，供后端 go:embed 内嵌。
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS frontend
WORKDIR /src

# 先拷贝依赖清单以复用 Docker 层缓存，再安装依赖并构建。
COPY web/package.json web/package-lock.json ./web/
RUN cd web && npm ci
COPY web ./web
RUN cd web && npm run build

# 后端阶段：在构建平台原生运行 Go，并通过 TARGETOS/TARGETARCH 交叉编译目标架构。
# TARGETOS/TARGETARCH 必须由 BuildKit/buildx 按目标平台自动注入，禁止写默认值，
# 否则 `--platform linux/arm64` 会被默认值覆盖而编出 amd64 二进制。
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS backend
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src

# fetch-ca.sh 依赖 curl；镜像内不依赖系统 CA，但构建期下载内嵌根证书需要 ca-certificates。
RUN apk add --no-cache ca-certificates curl

# 先下载 Go 模块依赖以复用缓存；构建上下文已排除 .git，使用 -buildvcs=false 避免 VCS 探测。
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# internal/webui/dist 由 .dockerignore 排除，必须从 frontend 阶段复制重建产物。
COPY --from=frontend /src/internal/webui/dist ./internal/webui/dist
# 内嵌根证书包不入库，构建前强制获取，保证二进制内嵌最新 CA。
RUN ./scripts/fetch-ca.sh --force
# 显式断言目标平台参数非空，缺失时尽早失败并给出可读错误，避免 GOOS/GOARCH 为空。
RUN test -n "${TARGETOS}" && test -n "${TARGETARCH}"
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath -buildvcs=false \
    -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/cfdata ./cmd/cfdata

# 运行阶段：仅包含静态二进制、入口脚本与入库种子数据，使用非 root 用户运行。
FROM ${RUNTIME_IMAGE} AS runtime
ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE_URL=https://github.com/PoemMisty/CFData-WEB

# OCI 元数据标签，version/revision/source 由构建参数注入（本地构建使用默认值）。
LABEL org.opencontainers.image.title="CFData-WEB" \
      org.opencontainers.image.description="CF IP 测试与筛选工具（Web UI 与 CLI）" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.url="${SOURCE_URL}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="GPL-3.0-only"

# 固定非 root 用户（uid/gid 10001）；/data 作为运行基准目录与持久化卷挂载点。
RUN addgroup -S -g 10001 cfdata \
 && adduser -S -D -H -u 10001 -G cfdata -h /data cfdata \
 && mkdir -p /opt/cfdata/assets /data/assets \
 && chown -R cfdata:cfdata /data

COPY --from=backend /out/cfdata /opt/cfdata/cfdata
COPY assets/locations.json assets/ip.csv /opt/cfdata/assets/
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /opt/cfdata/cfdata /usr/local/bin/entrypoint.sh

WORKDIR /data
USER cfdata:cfdata
# 容器内固定监听 0.0.0.0:13335（见 CMD），映射到宿主机同端口即可访问。
EXPOSE 13335
VOLUME ["/data"]
# 健康检查使用 Alpine busybox wget；启用认证时根路径返回 302，wget 默认跟随重定向
# 到登录页（200），因此仍能正确判定服务可用。
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:13335/ || exit 1
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["web", "--addr", "0.0.0.0:13335"]
