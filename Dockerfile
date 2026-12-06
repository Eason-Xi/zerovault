# Stage 1: 编译静态链接（bundled SQLite）Release 二进制（锁定 Cargo.lock）
FROM rust:1-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates/zv-core/Cargo.toml crates/zv-core/
COPY crates/zv-wasm/Cargo.toml crates/zv-wasm/
COPY crates/zv-server/Cargo.toml crates/zv-server/
COPY crates/zv-cli/Cargo.toml crates/zv-cli/

# 仅复制服务端必需代码以利用 Docker 层缓存
COPY crates/zv-core crates/zv-core
COPY crates/zv-server crates/zv-server
COPY crates/zv-wasm/src crates/zv-wasm/src
COPY crates/zv-cli/src crates/zv-cli/src

RUN cargo build --locked --release --bin zv-server

# Stage 2: 极简安全运行时镜像（无 curl 等多余网络工具）
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/false zerovault \
    && mkdir -p /data && chown zerovault:zerovault /data

COPY --from=builder /app/target/release/zv-server /usr/local/bin/zv-server

USER zerovault
WORKDIR /data

ENV ZV_ENV=production \
    ZV_BIND=0.0.0.0:8080 \
    ZV_DB_PATH=/data/zerovault.db \
    ZV_ALLOW_REGISTRATION=true \
    ZV_RATE_LIMIT_PER_MIN=30

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/zv-server", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/zv-server"]
