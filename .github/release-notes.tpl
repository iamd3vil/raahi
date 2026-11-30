# Raahi {{ meta.tag }}

Raahi now supports opt-in experimental HTTP/3 (QUIC) built on `quinn` and `h3` over Raahi's existing `rustls` (`ring`) TLS stack, keeping builds free of BoringSSL and other C TLS libraries.

## What's new

- **Experimental HTTP/3 listener (`quinn` + `h3`).** Enable `http3_enabled` in Settings (or pass `--http3` / `RAAHI_HTTP3=true`) to bind a UDP QUIC listener on `proxy_https_addr`. HTTP/3 requests flow directly into Pingora's `HttpProxy` via `ServerSession::new_custom`, so route matching, plugins, WASM modules, static hosting, response caching, metrics, and upstream pooling all work identically across HTTP/1.1, HTTP/2, and HTTP/3.
- **Shared `rustls` SNI certificates.** The QUIC endpoint reuses Raahi's live `CertHandle` and `SniResolver`. Uploading or renewing certificates through ACME or the admin UI takes effect immediately for both TCP HTTPS and UDP HTTP/3 without restarting.
- **Automatic `Alt-Svc` advertisement.** When HTTP/3 is active, HTTPS responses (proxied, static, and short-circuit) advertise `Alt-Svc: h3=":<port>"; ma=86400` so browsers upgrade to HTTP/3 automatically.
- **RFC 9114 compliance.** HTTP/1.1 hop-by-hop headers (`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`, `upgrade`, `te`) are stripped from HTTP/3 responses, malformed HTTP/3 request streams reset cleanly with `H3_MESSAGE_ERROR`, and timed-out writes abort cleanly.
- **Settings, OpenAPI, and Admin UI.** Added `http3_enabled` (default `false`) to `Settings`, the `GET`/`PUT /api/v1/settings` and export/import endpoints, `docs/openapi.yaml`, and the **Settings** page in the admin UI.
- **Container UDP port.** The container image now exposes `8443/udp` alongside `8443/tcp`. Publish `-p 8443:8443/udp` when running with HTTP/3 enabled.

## Upgrading

This release includes SQLite migration `0013_http3.sql`, which adds `http3_enabled INTEGER NOT NULL DEFAULT 0` to `settings`. Existing configurations remain on HTTP/1.1 and HTTP/2 until you opt in. Toggling `http3_enabled` in Settings requires a restart to bind or unbind the UDP socket.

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

Or run the container (add `-p 8443:8443/udp` and `--http3` to enable HTTP/3):

```bash
docker run --rm \
  -p 8080:8080 \
  -p 8443:8443 \
  -p 8443:8443/udp \
  -p 127.0.0.1:9080:9080 \
  -v raahi-data:/data \
  ghcr.io/iamd3vil/raahi:{{ meta.version }}
```

**Full changelog:** https://github.com/iamd3vil/raahi/compare/v0.5.2...{{ meta.tag }}

Raahi is pre-1.0. The management API and configuration model may change between releases.
