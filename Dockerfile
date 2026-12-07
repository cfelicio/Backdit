# Backdit daemon + embedded Web UI container image
#
# Stage 1 builds the Vite Web UI bundle (Node 24).
# Stage 2 compiles the single self-contained Rust binary (Rust 1.100.0) embedding web/dist.
# Stage 3 packages a minimal non-root Debian bookworm-slim runtime image.

FROM node:24-alpine AS web-builder

WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web ./
RUN npm run build


FROM rust:1.100.0-bookworm AS rust-builder

# Build contexts exclude .git; release CI supplies immutable source provenance.
ARG BACKDIT_BUILD_COMMIT=unknown
ARG BACKDIT_BUILD_BRANCH=unknown
ARG BACKDIT_BUILD_DIRTY
ARG SOURCE_DATE_EPOCH
ENV BACKDIT_BUILD_COMMIT=${BACKDIT_BUILD_COMMIT} \
    BACKDIT_BUILD_BRANCH=${BACKDIT_BUILD_BRANCH} \
    BACKDIT_BUILD_DIRTY=${BACKDIT_BUILD_DIRTY} \
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY build.rs ./
COPY src ./src
COPY data/ip2asn.bin.zst ./data/ip2asn.bin.zst
COPY vendor ./vendor
COPY --from=web-builder /build/web/dist ./web/dist
RUN cargo fetch --locked
RUN cargo build --release --locked


FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 backdit \
    && useradd --system --uid 10001 --gid backdit --home-dir /data --shell /usr/sbin/nologin backdit \
    && mkdir -p /data /data/chunks \
    && chown -R backdit:backdit /data

COPY --from=rust-builder /build/target/release/backdit /usr/local/bin/backdit
COPY THIRD_PARTY_NOTICES.txt /usr/share/doc/backdit/THIRD_PARTY_NOTICES.txt
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER backdit:backdit
VOLUME ["/data"]

# P2P: TCP+UDP (9010), HTTP REST API + Embedded Web UI: TCP (9011)
EXPOSE 9010/tcp 9010/udp 9011/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${BACKDIT_API_PORT:-9011}/healthz" || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
