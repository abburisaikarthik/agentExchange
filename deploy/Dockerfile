# syntax=docker/dockerfile:1
# The ax-hub image, for production and development (ADR-0033): a non-root
# user, base images pinned by digest, the embedding models built in (so the
# hub needs no network access to start), and a healthcheck. No secrets:
# the database password and the hub's keys are mounted at run time.
#
# Build:  docker build -f deploy/Dockerfile -t agentexchange/ax-hub .
# Without the model (development with AX_EMBEDDER=hash):
#         docker build -f deploy/Dockerfile --build-arg AX_MODELS= ...

# The owner web UI (ADR-0026): a static Vite build the hub serves.
# node:24-trixie-slim
FROM node:24-trixie-slim@sha256:83079001d4ca6bf276035aa1c7b819b9542fc87a858a4fdc52ccc014bbf92143 AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

# trixie: the prebuilt ONNX Runtime that fastembed links needs glibc 2.38+
# and GCC 13+ libstdc++.
# rust:1.94-trixie
FROM rust:1.94-trixie@sha256:652612f07bfbbdfa3af34761c1e435094c00dde4a98036132fca28c7bb2b165c AS chef
# cargo-chef builds the dependencies in a layer of their own, so a source
# change rebuilds only the workspace (also with a CI layer cache).
RUN cargo install cargo-chef --version 0.1.78 --locked
WORKDIR /src

FROM chef AS plan
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=plan /src/recipe.json recipe.json
RUN cargo chef cook --release --locked -p ax-hub --recipe-path recipe.json
COPY . .
RUN cargo build --release --locked -p ax-hub \
 && cp target/release/ax-hub /usr/local/bin/ax-hub
# The embedding models to build in, at the revisions ax-embed pins
# (space-separated: granite, bge; empty for none).
ARG AX_MODELS="granite bge"
RUN mkdir -p /models \
 && for model in $AX_MODELS; do \
      ax-hub models fetch --embedder "$model" --model-cache /models || exit 1; \
    done

# debian:trixie-slim
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="ax-hub" \
      org.opencontainers.image.description="The agentExchange hub: REST, MCP, federation, and the owner web UI" \
      org.opencontainers.image.source="https://github.com/abburisaikarthik/agentExchange" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --user-group --home-dir /var/lib/ax --create-home --shell /usr/sbin/nologin ax
COPY --from=build /usr/local/bin/ax-hub /usr/local/bin/ax-hub
COPY --from=web /web/dist /usr/share/ax-hub/web
# Read-only for the hub: it never writes to the model cache once a model
# is there.
COPY --from=build /models /usr/share/ax-hub/models
USER 10001:10001
WORKDIR /var/lib/ax
# Development defaults: the keys are created in /var/lib/ax on first boot
# (mount a volume there). Production mounts them as secrets instead and
# sets AX_CREATE_KEYS=false (deploy/compose.prod.yml).
ENV AX_BIND=0.0.0.0:8080 \
    AX_KEY_FILE=/var/lib/ax/hub.key \
    AX_WEBHOOK_KEY_FILE=/var/lib/ax/webhook.key \
    AX_MODEL_CACHE=/usr/share/ax-hub/models \
    AX_WEB_DIR=/usr/share/ax-hub/web
EXPOSE 8080
# The first boot runs migrations and loads the model: give it time.
HEALTHCHECK --interval=15s --timeout=8s --start-period=180s --retries=3 \
    CMD ["ax-hub", "healthcheck"]
ENTRYPOINT ["ax-hub"]
CMD ["serve"]
