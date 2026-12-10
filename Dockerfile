# =============================================================================
# certloop — 单二进制证书对账镜像
# =============================================================================
# 多阶段构建: golang:1.27.5-alpine3.25 (编译) → scratch (运行时)
# 最终镜像仅 ~42MB (静态二进制 ~42MB + CA 证书 ~0.2MB，时区由 time/tzdata 内嵌)
#
# 构建:
#   podman build -t certloop:latest .
# =============================================================================

# ── Builder ─────────────────────────────────────────────────────────────────
FROM swr.cn-north-4.myhuaweicloud.com/ddn-k8s/docker.io/library/golang:1.27.5-alpine3.25 AS builder

# 安装 TLS CA 根证书 (时区数据由 Go time/tzdata 内嵌提供，无需 tzdata 包)
RUN sed -i 's|dl-cdn.alpinelinux.org|mirrors.aliyun.com|g' /etc/apk/repositories \
    && apk add --no-cache ca-certificates

# 国内 Go 模块代理；GOTOOLCHAIN=local 禁止容器内自动下载工具链，
# go.mod 升级时需同步升级本镜像版本（可重复构建纪律）
ENV GOPROXY=https://goproxy.cn,direct \
    GOSUMDB=sum.golang.google.cn \
    GOTOOLCHAIN=local

WORKDIR /src

# 分层: 先复制依赖文件并下载 (变更不频繁，利用 Docker 层缓存 + 缓存挂载)
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download && go mod verify

# 分层: 再复制源码并编译 (源码变更时复用上面的缓存层)
# 注意: COPY 拷贝目录内容而非目录自身，必须分别指定目标子目录以保留 cmd/ internal/ 前缀
COPY cmd/ ./cmd/
COPY internal/ ./internal/
ARG VERSION=dev
# TARGETOS/TARGETARCH 由多平台构建自动注入；单架构构建回退 linux/amd64。
# builder 与构建机同架构、交叉编译目标架构，避免 QEMU 模拟慢速编译
ARG TARGETOS
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -ldflags="-s -w -buildid= -X main.version=${VERSION}" \
    -trimpath -o /certloop ./cmd/certloop/

# ── Runtime ─────────────────────────────────────────────────────────────────
# scratch: 零字节基础镜像，无 Shell/包管理器/用户态，攻击面最小
FROM scratch

# TLS 验证所需的 CA 根证书
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# 编译产物
COPY --from=builder /certloop /certloop

# 时区: Go 二进制通过 time/tzdata 内嵌 IANA 时区数据库，无需外部 zoneinfo 文件。
# TZ 环境变量告诉 Go 使用哪个时区作为 time.Local。
# K8s Deployment YAML 中也有同名 env 覆盖，确保部署一致性。
ENV TZ=Asia/Shanghai

EXPOSE 8080

# 非 root 运行；UID/GID 与 deploy/certloop.yaml 的
# securityContext.runAsUser/fsGroup 65532 对齐（K8s 中 securityContext
# 覆盖镜像 USER，此处兜底集群外运行）。scratch 无 /etc/passwd，必须数字 UID
USER 65532:65532

# 健康检查由 K8s httpGet probe 负责 (scratch 镜像无 Shell，不支持 Docker HEALTHCHECK)
# readinessProbe: GET /health :8080
# livenessProbe:  GET /health :8080

ENTRYPOINT ["/certloop"]
