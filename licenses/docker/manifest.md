# Compose kit inputs and notices

The [Dockerfile](../../deploy/docker/Dockerfile) records the exact image index digests. The [Compose file](../../deploy/docker/compose.yaml) runs that same PostgreSQL image. The other images are built locally. Versions checked on 2026-12-31.

| Input | Use | License and source |
| --- | --- | --- |
| PostgreSQL 18.7, official trixie image | Initialization and database service | [PostgreSQL License](postgresql.txt) from [REL_18_7](https://github.com/postgres/postgres/blob/REL_18_7/COPYRIGHT) |
| Caddy v2.11.9 | HTTPS and static console | [Apache-2.0](caddy.txt) from [v2.11.9](https://github.com/caddyserver/caddy/blob/v2.11.9/LICENSE) |
| caddy-ratelimit v0.1.0 | Outer request limits | [Apache-2.0](caddy-ratelimit.txt) from [v0.1.0](https://github.com/mholt/caddy-ratelimit/blob/v0.1.0/LICENSE) |
| Debian trixie-slim | Server and proxy runtime | Per-package licenses in the image under /usr/share/doc, [Debian copyright information](https://www.debian.org/legal/licenses/) |
| Official Rust 1.99.1 trixie | Build only | [Rust, MIT or Apache-2.0](https://github.com/rust-lang/rust/blob/1.99.1/COPYRIGHT) |
| Official Node 26.13.1 trixie-slim and pnpm 12.18.0 | Build only | [Node, MIT and bundled licenses](https://github.com/nodejs/node/blob/v26.13.1/LICENSE), [pnpm, MIT](https://github.com/pnpm/pnpm/blob/v12.18.0/LICENSE) |
| Official Go 1.27.5 trixie | Build only | [Go, BSD-3-Clause](https://go.dev/LICENSE) |

Both application images include the three upstream texts and the project license in `/usr/share/doc/ownrmm/`. The Caddy image also carries `CADDY-NOTICES.txt` there. The [collector](../../deploy/docker/proxy-notices.sh) takes the Go license and each compiled module's root license and notice files under the [locked module graph](../../deploy/docker/caddy/go.mod). It fails if a module has no license text. Caddy runs as a separate executable.

The application image's `/usr/local/bin/THIRD-PARTY-NOTICES.txt` is computed from Cargo's actual build graph. The console's `/third-party-notices.txt` is computed from the static bundle. See the [Rust](../rust-crates.md) and [web](../web-packages.md) ledgers.
