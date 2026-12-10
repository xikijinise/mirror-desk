# 第一阶段：在 Alpine 中编译纯静态 musl 单文件二进制
FROM rust:1.85-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /src

# 先拷贝清单与依赖锁以复用构建缓存
COPY backend/Cargo.toml backend/Cargo.lock ./backend/
COPY frontend ./frontend
COPY backend/src ./backend/src

RUN RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --manifest-path backend/Cargo.toml \
    && mkdir -p /rootfs/data/workspaces /rootfs/data/logs

# 第二阶段：极简 scratch 运行时镜像（仅 ~5 MB）
FROM scratch
COPY --from=builder /src/backend/target/release/mirror-agent /mirror-agent
COPY --from=builder /rootfs/data /data

ENV MIRROR_AGENT_HOST=0.0.0.0 \
    MIRROR_AGENT_PORT=18120 \
    MIRROR_ROOT=/data/workspaces \
    MIRROR_LOG_ROOT=/data/logs

EXPOSE 18120
ENTRYPOINT ["/mirror-agent"]
