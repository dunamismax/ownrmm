FROM rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07 AS binaries
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY .cargo .cargo
COPY .sqlx .sqlx
COPY crates crates
COPY licenses/rust-crates.md licenses/
COPY licenses/texts licenses/texts
COPY scripts scripts
ARG OWNRMM_REVISION
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    set -eu; export SQLX_OFFLINE=true; \
    cargo build --locked --release -p ownrmm-server -p ownrmm-cli --message-format=json-render-diagnostics > /build.jsonl; \
    mkdir /out; cp target/release/ownrmm-server target/release/ownrmm-cli /out/; \
    scripts/third-party-notices.sh --build-log /build.jsonl --target "$(rustc -vV | sed -n 's/^host: //p')" \
      --program "ownrmm-server and ownrmm-cli" --out /out/THIRD-PARTY-NOTICES.txt

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS proxy
WORKDIR /src
COPY deploy/docker/caddy .
COPY deploy/docker/proxy-notices.sh /usr/local/bin/
ENV GOTOOLCHAIN=local CGO_ENABLED=0
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -mod=readonly -trimpath -o /caddy . && go mod verify && \
    proxy-notices.sh > /CADDY-NOTICES.txt && /caddy list-modules | grep -Fx http.handlers.rate_limit

FROM node:26.13.1-trixie-slim@sha256:abe7e5a82b61a8ef67b315b85497c9e65173387ccf2f4a029248184b8e020be5 AS console
WORKDIR /src/web
COPY licenses/web-packages.md /src/licenses/
COPY web .
RUN npm install --global --ignore-scripts --no-audit --no-fund "$(node -p 'require("./package.json").packageManager')" && \
    pnpm install --frozen-lockfile && pnpm run build

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS base
COPY LICENSE licenses/docker/*.txt /usr/share/doc/ownrmm/

FROM base AS app
COPY --from=binaries /out/ /usr/local/bin/
COPY deploy/docker/app.sh /usr/local/bin/
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/app.sh"]

FROM base AS edge
COPY --from=proxy /caddy /usr/local/bin/
COPY --from=proxy /CADDY-NOTICES.txt /usr/share/doc/ownrmm/
COPY --from=proxy /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=console /src/web/build/ /srv/console/
COPY deploy/docker/Caddyfile /etc/caddy/
COPY deploy/docker/edge.sh /usr/local/bin/
ENV XDG_DATA_HOME=/data XDG_CONFIG_HOME=/data
RUN install -d -m 0700 -o 10002 -g 10001 /data
USER 10002:10001
ENTRYPOINT ["/usr/local/bin/edge.sh"]

FROM postgres:18.7@sha256:6ffe8a1f493d046f17c6ba72238347d9b9c63bf90d1dd385ecee394942eaf8bc AS provision
COPY deploy/docker/provision.sh deploy/docker/roles.sql /opt/kit/
ENTRYPOINT ["/opt/kit/provision.sh"]
