# Raahi {{ meta.tag }}

Raahi now supports multi-instance clustering without an external database, boots directly from declarative config files with `raahi --config`, and covers the entire control plane in YAML, HUML, or JSON config files.

Standalone mode is unchanged: running `raahi` without cluster flags opens no gossip socket, needs no cluster secret, and mounts no internal cluster routes.

## What's new

- **Multi-instance clustering (Primary + Workers and peer-only gossip).** Replicate coherent routing config, TLS certificates, WASM modules, and management auth from one Primary to read-only Workers over HTTPS and SSE, with an AEAD-encrypted offline snapshot cache (`--snapshot-cache`) so Workers survive Primary restarts.
- **Distributed rate limiting with `pingora-limits` and encrypted Chitchat gossip.** Rate limiting stays completely local on the request hot path (exact hot-key counters with Count-Min Sketch fallback) and synchronizes per-epoch deltas over AEAD-encrypted UDP gossip (`--gossip-addr`). Proxy-cache purges (`POST /api/v1/cache/purge`) also broadcast across the cluster.
- **Cluster-wide auth, ACME, and observability.** Cluster session cookies and stateless OIDC SSO work across nodes; Primary replicates ACME TLS-ALPN-01 validation certificates with a peer acknowledgment barrier (`--acme-alpn-min-peers`); `/api/v1/metrics` and `/api/v1/requests` scatter-gather across peers (`?local=true` for a single node); `/readyz` and `/api/v1/cluster/status` expose readiness, listener drift, and sync state.
- **Single-command config startup (`raahi --config <FILE>`).** Boot directly from a YAML, HUML, or JSON config file (`-c` / `--config` / `RAAHI_CONFIG`) with `${VAR}` expansion and idempotent reconciliation before listeners bind.
- **Full config-file parity.** Declarative config files now support `settings` (listeners, `http3_enabled`, `default_lb`, `active_certificate`), `acme` (Cloudflare token and EAB credentials), `wasm_modules` (local `.wasm`/`.wat` `file` paths, `wasm_base64`, or `wat`), and `auth` (`admin_token`, OIDC `sso`, and `users`), alongside `services` (proxy and static), `routes`, `stream_routes`, `plugins`, `consumers`, and `certificates`.

## Upgrading

Standalone upgrades require no configuration or database changes. Existing SQLite databases migrate automatically.

For clustered deployments, see the [multi-instance clustering guide](https://raahi.sarat.dev/guides/clustering/) for required flags (`--cluster-secret-file`, `--gossip-addr`, `--primary-url`), HTTPS requirements, and readiness checks (`/readyz`).

## Assets

- Native Linux archives for `amd64` and `arm64` with SHA-256 `checksums.txt`
- Multi-architecture container image at `ghcr.io/iamd3vil/raahi:{{ meta.version }}` and `ghcr.io/iamd3vil/raahi:latest`

## Install

Download the archive for your architecture and `checksums.txt`, then verify and extract it:

```bash
archive=raahi-{{ meta.tag }}-linux-amd64.tar.gz
curl -LO "https://github.com/iamd3vil/raahi/releases/download/{{ meta.tag }}/$archive"
curl -LO "https://github.com/iamd3vil/raahi/releases/download/{{ meta.tag }}/checksums.txt"
checksum_line="$(grep -F "$archive" checksums.txt)"
expected="${checksum_line#*$'\t'}"
echo "$expected  $archive" | sha256sum -c -
tar xzf "$archive"
cd "${archive%.tar.gz}"
./raahi --help
```

Or run the container (add `-e RAAHI_HTTP3=true` before the image name to enable HTTP/3).

```bash
docker run --rm \
  -p 8080:8080 \
  -p 8443:8443 \
  -p 8443:8443/udp \
  -p 127.0.0.1:9080:9080 \
  -v raahi-data:/data \
  ghcr.io/iamd3vil/raahi:{{ meta.version }}
```

**Full changelog:** https://github.com/iamd3vil/raahi/compare/v0.7.0...{{ meta.tag }}

Raahi is pre-1.0. The management API and configuration model may change between releases.
