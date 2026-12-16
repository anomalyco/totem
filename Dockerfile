# syntax=docker/dockerfile:1
#
# Wrath hub image: the hub (wrathd), CLI (wrath), MCP server (wrath-mcp) and web app.
#
# Build:
#   docker build -t wrath .
# Run:
#   docker run -d --name wrath -p 127.0.0.1:8787:8787 -v wrath-data:/var/lib/wrath wrath
#   docker exec wrath wrathd token
#
# Or use compose.yaml. The hub listens on 8787 on every interface inside the container; the
# -p option above publishes it on this computer only. Data lives in the /var/lib/wrath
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
COPY integrations ./integrations

RUN cargo build --release --locked -p wrath-daemon -p wrath-cli -p wrath-mcp \
    && strip target/release/wrathd target/release/wrath target/release/wrath-mcp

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
COPY apps/wrath-ui ./apps/wrath-ui
# The app's path dependencies outside its own folder, and the root manifest they inherit from.
COPY crates/wrath-routines ./crates/wrath-routines
COPY crates/wrath-traits ./crates/wrath-traits
COPY crates/wrath-core ./crates/wrath-core
COPY crates/wrath-alloc-counter ./crates/wrath-alloc-counter

# The web build needs the wasm target and wasm-bindgen at the version in the app's Cargo.lock.
RUN rustup target add wasm32-unknown-unknown \
    && version=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/"/, "", $3); print $3; exit }' apps/wrath-ui/Cargo.lock) \
    && cargo install wasm-bindgen-cli --version "$version" --locked \
    && apps/wrath-ui/web/build.sh /build/ui

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

ARG VERSION=dev
ARG REVISION=unknown

LABEL org.opencontainers.image.title="Wrath" \
      org.opencontainers.image.description="Self-hosted home automation hub (wrathd, wrath, wrath-mcp and web app)." \
      org.opencontainers.image.url="https://github.com/anomalyco/wrath" \
      org.opencontainers.image.source="https://github.com/anomalyco/wrath" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

# CA roots for outbound TLS (cloud integrations). Nothing else is needed at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 wrath \
    && useradd --system --uid 10001 --gid wrath \
        --home-dir /var/lib/wrath --shell /usr/sbin/nologin wrath \
    && install -d -o wrath -g wrath -m 0700 /var/lib/wrath \
    && install -d -o root -g root -m 0755 /etc/wrath /usr/share/wrath

COPY --from=hub /build/target/release/wrathd /usr/local/bin/wrathd
COPY --from=hub /build/target/release/wrath /usr/local/bin/wrath
COPY --from=hub /build/target/release/wrath-mcp /usr/local/bin/wrath-mcp
COPY --from=web /build/ui /usr/share/wrath/ui
COPY --chmod=0644 deploy/docker/wrath.toml /etc/wrath/wrath.toml

USER wrath:wrath
WORKDIR /var/lib/wrath

EXPOSE 8787

VOLUME ["/var/lib/wrath"]

# Asks the hub itself: healthy while /v1/health answers with a status ("ok" or "degraded",
# which means an integration is retrying but the hub works).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8787 && printf 'GET /v1/health HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -qE '\"status\":\"(ok|degraded)\"' <&3"]

ENTRYPOINT ["/usr/local/bin/wrathd"]
CMD ["run"]
