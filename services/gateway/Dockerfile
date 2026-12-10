# syntax=docker/dockerfile:1.7
#
# Build context: services/gateway/.

FROM rust:1.88-bookworm AS local

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake curl \
    && rm -rf /var/lib/apt/lists/*

RUN cargo install cargo-watch --locked

COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src \
    && echo "" > src/lib.rs \
    && echo "fn main() {}" > src/main.rs \
    && cargo build --locked \
    && rm -rf src \
    && rm -f target/debug/deps/gateway* target/debug/deps/libgateway* \
    && mkdir -p src \
    && echo "" > src/lib.rs \
    && echo "fn main() {}" > src/main.rs

COPY src ./src

CMD ["cargo", "watch", "-x", "run"]

# ======================================================================
# Pinned cargo-chef planner & builder (rustls-tls, zero OpenSSL runtime dep)
FROM lukemathwalker/cargo-chef:0.1.78-rust-1.100.0-bookworm@sha256:9573268a2a874efc1c755a0094a50c25988b2c6a0b7a520ddb7fd08d868d1c43 AS chef
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake \
    && rm -rf /var/lib/apt/lists/*

COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --locked --release --recipe-path recipe.json

COPY Cargo.toml Cargo.lock ./
COPY src ./src
# The release this binary reports as service.version (option_env!("VERSION")); dev without one.
ARG VERSION=dev
RUN find src -name "*.rs" -exec touch {} + \
    && VERSION="${VERSION}" cargo build --locked --release

# ======================================================================
# Prod Stage (distroless cc nonroot, UID 65532)
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS prod

ARG VERSION=dev
ARG REVISION=unknown
ARG SOURCE=https://github.com/plat5dev/plat5

LABEL org.opencontainers.image.title="gateway" \
      org.opencontainers.image.description="Plat5 edge gateway" \
      org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /app/target/release/gateway /usr/local/bin/gateway

USER 65532:65532

EXPOSE 5001 8000

ENTRYPOINT ["/usr/local/bin/gateway"]
