# syntax=docker/dockerfile:1
#
# Minimal multi-stage image for the Totem daemon (`totemd`).
#
# Build:
#   docker build -t totem-daemon .
# Run:
#   docker run --rm -it \
#     -v totem-state:/var/lib/totem \
#     -v "$PWD/totem.toml:/etc/totem/totem.toml:ro" \
#     --env-file totem.env \
#     -p 8080:8080 totem-daemon
#
# The daemon itself is pure Rust: TLS goes through rustls and SQLite is built
# from the bundled C sources by `rusqlite`. OpenSSL and a system SQLite are
# therefore never linked or installed.

# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------
FROM rust:1.90-slim-bookworm AS builder

# `rust:1.90-slim-bookworm` satisfies the MSRV of every crate in the locked graph
# (`uuid` 1.29.3 needs 1.89+, `time` 0.3.55 / `icu_*` 2.4.0 need 1.88+), and it already
# carries `gcc` and `libc6-dev`, which is all the builder needs: `ring` compiles a little
# assembly/C and `libsqlite3-sys` builds the bundled SQLite from C sources. Nothing else
# is installed here because `rustls` uses `ring` exclusively — there is no `aws-lc-sys`
# (which would need CMake, Make and Perl) and no OpenSSL (`libssl-dev` / `pkg-config` are
# not needed either).

WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY wit ./wit

# Reproducible locked build against the workspace Cargo.lock.
RUN cargo build --release --locked -p totem-daemon --bin totemd

# Drop debug symbols so the runtime layer carries only the daemon itself.
RUN strip target/release/totemd

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

# CA roots are required for outbound TLS (Hub/Edge federation peers, cloud
# Adapters). Nothing else is needed at runtime.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 totem \
    && useradd --system --uid 10001 --gid totem \
        --home-dir /var/lib/totem --shell /usr/sbin/nologin totem \
    && install -d -o totem -g totem -m 0700 /var/lib/totem \
    && install -d -o root -g totem -m 0750 /etc/totem

COPY --from=builder /build/target/release/totemd /usr/local/bin/totemd

USER totem:totem
WORKDIR /var/lib/totem

EXPOSE 8080

VOLUME ["/var/lib/totem", "/etc/totem"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /v1/health HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -q '200 OK' <&3"]

ENTRYPOINT ["/usr/local/bin/totemd"]
CMD ["run", "--config", "/etc/totem/totem.toml"]
