FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
COPY assets ./assets

RUN cargo build --release --no-default-features --locked

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --shell /usr/sbin/nologin scanner \
    && mkdir -p /scan \
    && chown scanner:scanner /scan

COPY --from=builder /app/target/release/download-guard /usr/local/bin/download-guard

LABEL org.opencontainers.image.source="https://github.com/bernardojeronimo/DownloadGuard" \
      org.opencontainers.image.description="Privacy-first static file security scanner CLI (DownloadGuard)" \
      org.opencontainers.image.licenses="MIT"

USER scanner
WORKDIR /scan

ENTRYPOINT ["download-guard"]
CMD ["--help"]
