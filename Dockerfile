# 第一阶段：在 Alpine 中编译纯静态 musl 单文件二进制
FROM rust:1.85-alpine AS builder
RUN apk add --no-cache musl-dev gcc
WORKDIR /src

# 先拷贝清单与依赖锁以复用构建缓存
COPY backend/Cargo.toml backend/Cargo.lock ./backend/
COPY frontend ./frontend
COPY backend/src ./backend/src

RUN TARGET="$(rustc -vV | awk '/^host:/{print $2}')" \
    && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --target "$TARGET" --manifest-path backend/Cargo.toml \
    && cp "backend/target/$TARGET/release/mirror-agent" /mirror-agent \
    && mkdir -p /rootfs/data/workspaces /rootfs/data/logs

# 第二阶段：极简 scratch 运行时镜像（解压约 7 MB，拉取传输约 2.1 MB）
FROM scratch
LABEL org.opencontainers.image.source="https://github.com/xikijinise/mirror-desk"
LABEL org.opencontainers.image.description="Mirror Desk lightweight single-binary download & AI workspace server"

COPY --from=builder /mirror-agent /mirror-agent
COPY --from=builder /rootfs/data /data

ENV MIRROR_AGENT_HOST=0.0.0.0 \
    MIRROR_AGENT_PORT=18120 \
    MIRROR_ROOT=/data/workspaces \
    MIRROR_LOG_ROOT=/data/logs

EXPOSE 18120
ENTRYPOINT ["/mirror-agent"]
