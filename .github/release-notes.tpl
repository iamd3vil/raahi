# Raahi {{ meta.tag }}

Raahi now prefers hybrid post-quantum key exchange and generates ECDSA P-384 keys for ACME certificates.

## What's new

- **Hybrid TLS key exchange.** On supported CPUs, Raahi prefers `X25519MLKEM768` for HTTPS, HTTP/3 and TLS connections to upstreams. Clients and upstreams that lack hybrid support can still use classical key exchange.
- **P-384 certificates.** Raahi generates a fresh ECDSA P-384 key whenever it requests or renews an ACME certificate.

## Fixes

- HTTP/1 and HTTP/2 proxy error summaries now omit query strings, keeping tokens in URLs out of those log messages.
- SQLite write transactions now wait for concurrent writers up to the configured busy timeout and explicitly roll back on errors.
- Updated `rustls`, `quinn-proto` and related dependencies to address TLS and QUIC security issues.

## Upgrading

No configuration changes or database migrations are required. Existing ACME certificates switch to P-384 at their next renewal. Uploaded certificates stay unchanged.

Raahi logs a warning and uses classical key exchange when the CPU lacks the required instructions. See the [TLS guide](https://raahi.sarat.dev/guides/tls-and-acme/#post-quantum-key-exchange) for CPU requirements.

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

**Full changelog:** https://github.com/iamd3vil/raahi/compare/v0.6.0...{{ meta.tag }}

Raahi is pre-1.0. The management API and configuration model may change between releases.
