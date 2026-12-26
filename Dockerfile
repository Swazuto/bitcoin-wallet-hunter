# Build stage
FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# Runtime stage
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /build/target/release/bitcoin_wallet_hunter /app/bitcoin-wallet-hunter
RUN mkdir -p /app/data
# DATABASE_URL (postgres://...), DISCORD_WEBHOOK_URL, SEEDS_PER_SECOND,
# HASHES_PER_SECOND, DESTINATION_WALLET, SWEEP_* come from the environment.
CMD ["/app/bitcoin-wallet-hunter", "--out", "/app/data"]
