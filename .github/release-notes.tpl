# Raahi {{ meta.tag }}

A maintenance release focused on `basic-auth` performance, a Pingora 0.9.1 update, and cleaner documentation.

## Highlights

- **Faster `basic-auth` for repeat requests.** Browser apps behind Basic auth no longer pay ~150 ms of bcrypt hashing on every request. Raahi now caches successful checks in memory per process for five minutes, keyed by a salted SHA-256 of the stored hash, username, and password with a random per-process salt. Failed attempts are never cached, so password guessing still pays full bcrypt cost, and rotating a credential invalidates the cached entry immediately.
- **Pingora 0.9.1.** Updated `pingora` and `pingora-limits` from 0.9.0 to 0.9.1, along with the updated `zstd` dependency.
- **Documentation cleanup.** Simplified the README with Docker quick start first and a declarative YAML example, and moved the full static-hosting reference and confinement notes to a dedicated [Static sites guide](https://raahi.sarat.dev/guides/static-sites/).

## Upgrading

No database migrations or breaking changes from v0.5.1. Drop in the new binary or pull the updated container image and restart.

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

Or run the container:

```bash
docker run --rm \
  -p 8080:8080 \
  -p 8443:8443 \
  -p 127.0.0.1:9080:9080 \
  -v raahi-data:/data \
  ghcr.io/iamd3vil/raahi:{{ meta.version }}
```

Raahi is pre-1.0. The management API and configuration model may change between releases.
