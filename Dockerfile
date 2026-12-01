# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM node:24-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530 AS web-builder

WORKDIR /app/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM rust:1-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS builder

WORKDIR /app
ENV CARGO_NET_RETRY=10

# Cache crate dependencies before copying application sources.
COPY Cargo.toml Cargo.lock build.rs ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    mkdir -p src && \
    printf 'pub fn _placeholder() {}\n' > src/lib.rs && \
    printf 'fn main() {}\n' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src

# Copy embedded WebUI dist and OAuth assets before compiling (required by rust-embed).
COPY assets/oauth ./assets/oauth
COPY --from=web-builder /app/assets/settings/dist ./assets/settings/dist
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    rm -rf target/release/gramcp* target/release/deps/gramcp* target/release/deps/libgramcp* target/release/.fingerprint/gramcp-* && \
    find build.rs src assets -type f -exec touch {} + && \
    cargo build --release --locked && \
    install -d -m 0700 /stage/data /stage/data/outbox /stage/data/inbox && \
    chown -R 65532:65532 /stage/data

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

LABEL org.opencontainers.image.source="https://github.com/ilodezis/gramcp" \
      org.opencontainers.image.description="Multi-account Telegram MCP server in Rust (MTProto): 68 tools, embedded /settings web panel, OAuth 2.1, and prompt-injection guardrails" \
      org.opencontainers.image.licenses="MIT" \
      io.modelcontextprotocol.server.name="io.github.ilodezis/gramcp"

COPY --from=builder /app/target/release/gramcp /usr/local/bin/gramcp
COPY --from=builder --chown=65532:65532 /stage /

ENV GRAMCP_STATE_DB_PATH=/data/state.db \
    GRAMCP_SESSION_DB_PATH=/data/session.db \
    GRAMCP_OUTBOX_DIR=/data/outbox \
    GRAMCP_TRANSPORT=http \
    GRAMCP_HTTP_BIND=0.0.0.0:8020

WORKDIR /data
VOLUME ["/data"]
EXPOSE 8020

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/gramcp"]
CMD ["serve"]
