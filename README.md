# Raahi

**An open-source, self-hosted reverse proxy and API gateway for HTTP, HTTPS, WebSocket, and TCP traffic.**

Raahi routes requests to healthy upstreams and handles TLS, load balancing, static hosting, authentication, rate limits, caching, traffic splitting, and request transforms in one process. Manage it through the web UI, the REST API, or YAML and HUML config files. Config and certificate changes apply live without restarting the proxy.

[Documentation](https://raahi.sarat.dev) · [Quick start](https://raahi.sarat.dev/start-here/quickstart/) · [API reference](https://raahi.sarat.dev/api-reference/) · [Releases](https://github.com/iamd3vil/raahi/releases)

[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![CI](https://github.com/iamd3vil/raahi/actions/workflows/ci.yml/badge.svg)](https://github.com/iamd3vil/raahi/actions/workflows/ci.yml)
[![Rust stable](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)
[![Documentation](https://img.shields.io/badge/docs-raahi.sarat.dev-72e6ae.svg)](https://raahi.sarat.dev)

<p align="center">
  <img src="site/src/assets/hero.svg" alt="A request passing through a Raahi route and its policies to healthy upstream targets" width="720">
</p>

> [!NOTE]
> Raahi is pre-1.0. The management API and configuration model may change between releases.

## What it does

- **HTTP, WebSocket, and TCP routing.** Match HTTP/1.1, HTTP/2, and opt-in experimental HTTP/3 traffic by exact or wildcard host, path prefix or regex, method, and header. Open raw TCP listeners for databases, Redis, and other non-HTTP services.
- **Static hosting.** Serve local directories on the same HTTP and HTTPS listeners, with index pages, SPA fallback, conditional requests, and byte ranges. See the [static sites guide](https://raahi.sarat.dev/guides/static-sites/).
- **Automatic TLS.** Pick certificates by SNI and swap them without dropping traffic. Issue and renew certificates through Let's Encrypt, ZeroSSL, or a custom ACME provider, including wildcards over Cloudflare DNS-01.
- **Load balancing and rollouts.** Route across healthy targets with round-robin, weighted, random, or client-IP hashing. Send a controlled share of traffic to a canary service with traffic splits.
- **Built-in traffic policy.** API keys, Basic auth, JWT, JWKS, ACLs, IP rules, rate limits, request size limits, redirects, CORS, caching, compression, request IDs, and header or body transforms.
- **Multi-instance clustering (optional).** Run standalone with zero extra config, or scale horizontally with encrypted UDP gossip (`chitchat`), lock-free distributed rate limiting (`pingora-limits`), Primary-to-Worker config/TLS/WASM snapshot sync, ACME TLS-ALPN-01 propagation barriers, and cluster-wide metrics — with no shared database. See the [clustering guide](https://raahi.sarat.dev/guides/clustering/).
- **Custom WASM plugins.** Run request and response hooks inside a per-call fuel limit.
- **Live observability and backups.** Inspect recent requests, latency percentiles, and target health in the UI, scrape Prometheus at `/metrics`, and export or restore the full config as JSON.

## Quick start

Run the multi-architecture container image:

```bash
docker run --rm \
  -p 8080:8080 \
  -p 8443:8443 \
  -p 127.0.0.1:9080:9080 \
  -v raahi-data:/data \
  ghcr.io/iamd3vil/raahi:latest
```

Default listeners:

- HTTP proxy on `0.0.0.0:8080`
- HTTPS proxy on `0.0.0.0:8443`
- Admin UI and API on `http://127.0.0.1:9080`

> [!IMPORTANT]
> Management authentication stays off until you create a user or admin token. Keep the admin listener on loopback until you configure authentication and network restrictions.

Prebuilt Linux archives for amd64 and arm64 live on [GitHub Releases](https://github.com/iamd3vil/raahi/releases). Follow the [installation guide](https://raahi.sarat.dev/start-here/installation/) for checksum verification and source builds, then the [quick-start guide](https://raahi.sarat.dev/start-here/quickstart/) to create your first admin and route.

## How it works

Raahi models traffic with four objects: **services** define an upstream app or static directory, **targets** are the backend servers behind a service, **routes** match incoming requests to a service, and **plugins** attach auth, limits, caching, or transforms.

```text
request -> route -> plugins -> load balancer -> healthy target
```

The proxy and management API share one binary, backed by SQLite. Each successful change compiles a new configuration and swaps it into the running proxy before the API responds. Raahi is built on [Pingora](https://github.com/cloudflare/pingora), Axum, and Svelte.

Configure Raahi however fits your workflow:

- **Config files** in YAML, HUML, or JSON — boot directly with `raahi --config raahi.yaml`, apply live with `raahi apply -f raahi.yaml`, or dump with `raahi dump`. Covers listeners, static sites, upstreams, routes, plugins, WASM modules, ACME credentials, certificates, users, and SSO. See the [config files guide](https://raahi.sarat.dev/guides/config-files/).
- **REST API** under `/api/v1`, with `/docs`, `/openapi.yaml`, `/healthz`, `/readyz`, and `/metrics` served by every instance. See the [API guide](https://raahi.sarat.dev/api/overview/) and [OpenAPI spec](docs/openapi.yaml).
- **Web UI** (optional) at `http://127.0.0.1:9080` for day-to-day changes and live inspection.

```yaml
raahi_config: 1

services:
  - name: website
    kind: static
    root: /srv/www/site
    spa_fallback: true
  - name: orders
    health_path: /healthz
    targets:
      - { host: 10.0.0.5, port: 8080 }
      - { host: 10.0.0.6, port: 8080 }
    plugins:
      - { type: rate-limit, config: { limit: 100, window_secs: 1 } }

routes:
  - { name: website, service: website, hosts: [example.com], paths: [/] }
  - { name: orders-api, service: orders, hosts: [api.example.com], paths: [/orders] }
```

Run `raahi --help` or check the [configuration reference](https://raahi.sarat.dev/operations/configuration/) for startup flags and environment variables.

## Current limits

- Multi-instance clustering uses a static Primary role for configuration writes (no automatic leader election or Primary failover).
- Does not proxy gRPC traffic yet.
- Adding, removing, or rebinding a TCP stream listener requires a restart. Retargeting an existing listener applies live.

## Development

Prerequisites: latest stable Rust, Node.js 22.12+, `cmake` and a C compiler, [`just`](https://just.systems/), and pnpm or npm.

```bash
git clone https://github.com/iamd3vil/raahi.git
cd raahi
just setup
just run-seed   # proxy on :8080, admin API on :9080, demo route seeded
just ui-dev     # Svelte dev server on http://localhost:5173, run in a second terminal
```

Before opening a pull request, run `just fmt-check`, `just clippy-strict`, `just test`, and `just ui-check`. See the [development guide](https://raahi.sarat.dev/contributing/development/) for the repository layout and release build recipes.

## Contributing

Issues and pull requests are welcome. For larger changes, open an issue first so we can agree on the approach and config model before you write code.

## License

Copyright © 2026 Sarat Chandra. Licensed under the [GNU General Public License v3.0](LICENSE).
