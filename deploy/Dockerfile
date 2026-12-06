# syntax=docker/dockerfile:1
# The ax-hub image, for development now and production in M8 (which pins
# both base images by digest).
# Build: docker build -f deploy/Dockerfile -t agentexchange/ax-hub .

# The owner web UI (ADR-0026): a static Vite build the hub serves.
FROM node:24-trixie-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# trixie: the prebuilt ONNX Runtime that fastembed links needs glibc 2.38+
# and GCC 13+ libstdc++.
FROM rust:1.94-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p ax-hub \
 && cp target/release/ax-hub /usr/local/bin/ax-hub

FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /var/lib/ax --create-home ax
COPY --from=build /usr/local/bin/ax-hub /usr/local/bin/ax-hub
COPY --from=web /web/dist /usr/share/ax-hub/web
USER ax
WORKDIR /var/lib/ax
# The signing key, the webhook key, and the model cache live in
# /var/lib/ax: mount a volume, and back up both keys.
ENV AX_BIND=0.0.0.0:8080 \
    AX_KEY_FILE=/var/lib/ax/hub.key \
    AX_WEBHOOK_KEY_FILE=/var/lib/ax/webhook.key \
    AX_MODEL_CACHE=/var/lib/ax/models     AX_WEB_DIR=/usr/share/ax-hub/web
EXPOSE 8080
ENTRYPOINT ["ax-hub"]
CMD ["serve"]
