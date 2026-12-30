---
title: Static sites
description: Serve local directories and single-page apps directly from Raahi's HTTP and HTTPS listeners.
sidebar:
  order: 7
---

A static service serves files from a local directory on the Raahi host without running a separate web server or opening another port. Existing services remain proxy services by default, and static services need no targets.

## Create a static site

This example serves `docs.example.com` over HTTPS on port `443` and redirects HTTP requests on port `80` to HTTPS. Replace `docs.example.com` throughout with your hostname and save this [config file](/guides/config-files/) as `raahi.yaml`:

```yaml
raahi_config: 1
settings:
  proxy_http_addr: "0.0.0.0:80"
  proxy_https_addr: "0.0.0.0:443"
certificates:
  - name: docs
    sni: [docs.example.com]
    cert_pem: "${DOCS_CERT_PEM}"
    key_pem: "${DOCS_KEY_PEM}"
services:
  - name: docs
    kind: static
    root: /srv/www/docs
    spa_fallback: false
routes:
  - name: docs.example.com
    service: docs
    hosts: [docs.example.com]
    paths: [/]
    plugins:
      - type: redirect
        config:
          status: 308
          location: https://docs.example.com
          preserve_path: true
          http_only: true
```

Load the certificate chain and private key for your hostname, then start Raahi. The process needs permission to bind ports `80` and `443`. For automatic certificate issuance and renewal, see [TLS and ACME](/guides/tls-and-acme/).

```bash
export DOCS_CERT_PEM="$(cat /path/to/fullchain.pem)"
export DOCS_KEY_PEM="$(cat /path/to/privkey.pem)"
raahi --config raahi.yaml
```

Test both listeners locally. The first request should return `308` with `Location: https://docs.example.com/guide?lang=en`. The second should serve `/srv/www/docs/index.html` without another redirect.

```bash
curl -I --resolve docs.example.com:80:127.0.0.1 'http://docs.example.com/guide?lang=en'
curl --resolve docs.example.com:443:127.0.0.1 https://docs.example.com/
```

The listeners are shared across all routes. The redirect applies only to HTTP requests for this site. If you apply this file to a running instance with `raahi apply -f raahi.yaml`, omit `settings` to keep the existing listeners. Listener changes take effect on restart.

You can also manage the site through the REST API or the optional web UI (**Services** -> **Static site**).

The Raahi process must have read access to the directory. Use a dedicated site directory instead of a home directory. In container deployments, mount the files into the container and set `root` to the path inside the container.

## Serving behavior

Files stream directly through Pingora with conditional requests and byte ranges.

- **Directory indexes.** Directories serve `index.html`. Requests to a directory without a trailing slash redirect to the trailing-slash form.
- **Subpath mounting.** To mount a site under a prefix such as `/docs`, set `paths: [/docs]` and `strip_path: true` on the route.
- **SPA fallback.** Set `spa_fallback: true` for client-side routing. Missing extensionless paths serve the root `index.html`, while missing assets such as `.js` and `.css` still return `404`.
- **Unsupported features.** Raahi does not generate directory listings, accept file uploads, or execute scripts.

## Plugins and caching

Route [plugins](/concepts/plugins/) apply to static sites, including authentication, redirects, response headers, compression, body transforms, and request logging.

- Partial responses are neither compressed nor transformed.
- When body transformation is enabled, Raahi serves the full representation without the original file's validators.
- The `proxy-cache` plugin caches static responses for its configured TTL and does not watch the filesystem. Purge the cache after deploying new files, or leave it disabled on static routes.

## Converting a proxy service

Declarative apply can convert a proxy service to a static service in one transaction, removing its targets and discovery sources first.

Any [TCP stream routes](/concepts/tcp-stream-routes/) owned by that service must be removed or moved to a proxy service in the same document's `stream_routes` section. Omitting `stream_routes` preserves existing stream routes and blocks conversion if any still reference the service.

## Paths, symlinks, and confinement

Confinement runs when Raahi opens files, in addition to URL validation.

- Raahi decodes each request path once and rejects malformed escapes, dot-prefixed segments, traversal segments, backslashes, and control characters.
- Relative symlinks work only when they resolve inside the root. Absolute symlinks and links pointing outside the root are rejected.
- All file, directory-index, and SPA-fallback lookups use the same root directory handle, so replacing a symlink between a metadata check and an open cannot redirect the open outside that root.
- The configured `root` itself may be a deployment symlink. Raahi opens `root` per request, so switching that symlink publishes new files atomically.
- Non-regular files, including devices, sockets, and FIFOs, are rejected before opening for read, and a post-open check prevents streaming a file replaced with a non-regular file during lookup. Read opens use nonblocking mode and cannot acquire a controlling terminal.

## Permissions and trust boundary

Creating, editing, converting, or deleting a static service requires the **Admin** role. Editors can still manage proxy services.

Choosing a static root grants HTTP read access to that directory's contents. CRUD endpoints, declarative apply, and config import reject `/`, roots under `/proc`, `/sys`, or `/dev`, and roots that contain Raahi's database directory, including resolved symlink aliases.

:::caution
Root restrictions and path confinement are HTTP traversal safeguards, not an OS sandbox. Keep the configured root, its parent directories, and any deployment symlink under trusted administrative control, and run Raahi as a dedicated unprivileged user with read access only to the files it serves.
:::

Specifically:

- Treat the entire site tree as public, including any in-root symlink targets.
- Configuration-time root checks do not prevent a local administrator from later redirecting a deployment symlink to a sensitive directory, or local users from exposing files inside the root through hard links or mounts.
- Because the metadata check and read open are separate, untrusted local users must not be able to place device nodes inside the site tree.

## Local end-to-end check

After running `cargo build`, you can run the isolated static-hosting test suite:

```bash
python3 scripts/test-static-hosting.py
```

It requires Python 3 and OpenSSL and runs against a temporary database on loopback rather than your live instance.
