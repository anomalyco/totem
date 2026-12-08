# syntax=docker/dockerfile:1
#
# Totem hub image: the hub (totemd), CLI (totem), MCP server (totem-mcp) and web app.
#
# Build:
#   docker build -t totem .
# Run:
#   docker run -d --name totem -p 127.0.0.1:8787:8787 -v totem-data:/var/lib/totem totem
#   docker exec totem totemd token
#
# Or use compose.yaml. The hub listens on 8787 on every interface inside the container; the
# -p option above publishes it on this computer only. Data lives in the /var/lib/totem
# volume. No environment variables are needed: the access token and vault key are created
# in the volume on first start.

# Rust version: keep it equal to rust-toolchain.toml.
ARG RUST_VERSION=1.100.0

# ---------------------------------------------------------------------------
# Hub and command-line tool
# ---------------------------------------------------------------------------
FROM rust:${RUST_VERSION}-slim-bookworm AS hub

WORKDIR /build

# rustls uses ring and SQLite is built from its bundled sources, so the image's gcc and
# libc6-dev are all the native tooling the build needs. No OpenSSL.
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY examples ./examples

RUN cargo build --release --locked -p totem-daemon -p totem-cli -p totem-mcp \
    && strip target/release/totemd target/release/totem target/release/totem-mcp

# ---------------------------------------------------------------------------
# Web app
# ---------------------------------------------------------------------------
FROM rust:${RUST_VERSION}-slim-bookworm AS web

# build.sh reads the font location with python3.
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY rust-toolchain.toml Cargo.toml ./
COPY apps/totem-ui ./apps/totem-ui
# The app's path dependencies outside its own folder, and the root manifest they inherit from.
COPY crates/totem-routines ./crates/totem-routines

# The web build needs the wasm target and wasm-bindgen at the version in the app's Cargo.lock.
RUN rustup target add wasm32-unknown-unknown \
    && version=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/"/, "", $3); print $3; exit }' apps/totem-ui/Cargo.lock) \
    && cargo install wasm-bindgen-cli --version "$version" --locked \
    && apps/totem-ui/web/build.sh /build/ui

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="Totem" \
      org.opencontainers.image.description="Self-hosted home automation hub (totemd, totem, totem-mcp and web app)." \
      org.opencontainers.image.url="https://github.com/anomalyco/totem" \
      org.opencontainers.image.source="https://github.com/anomalyco/totem" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# CA roots for outbound TLS (cloud integrations). Nothing else is needed at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 totem \
    && useradd --system --uid 10001 --gid totem \
        --home-dir /var/lib/totem --shell /usr/sbin/nologin totem \
    && install -d -o totem -g totem -m 0700 /var/lib/totem \
    && install -d -o root -g root -m 0755 /etc/totem /usr/share/totem

COPY --from=hub /build/target/release/totemd /usr/local/bin/totemd
COPY --from=hub /build/target/release/totem /usr/local/bin/totem
COPY --from=hub /build/target/release/totem-mcp /usr/local/bin/totem-mcp
COPY --from=web /build/ui /usr/share/totem/ui
COPY --chmod=0644 deploy/docker/totem.toml /etc/totem/totem.toml

USER totem:totem
WORKDIR /var/lib/totem

EXPOSE 8787

VOLUME ["/var/lib/totem"]

# Asks the hub itself: healthy while /v1/health answers with a status ("ok" or "degraded",
# which means an integration is retrying but the hub works).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8787 && printf 'GET /v1/health HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -qE '\"status\":\"(ok|degraded)\"' <&3"]

ENTRYPOINT ["/usr/local/bin/totemd"]
CMD ["run"]
