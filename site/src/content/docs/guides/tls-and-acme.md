---
title: TLS and ACME
description: Serve HTTPS for many domains and renew their certificates automatically.
sidebar:
  order: 2
---

Raahi can terminate HTTPS for many domains on one listener. It selects a certificate from the requested hostname and can replace that certificate while traffic continues.

## Enable HTTPS

Set `proxy_https_addr` in Settings or pass a startup override:

```bash
raahi --https-addr 0.0.0.0:8443
```

On Linux, port 443 requires root or `CAP_NET_BIND_SERVICE`.

## Post-quantum key exchange

Raahi prefers the hybrid key exchange `X25519MLKEM768` on HTTPS and HTTP/3. It combines X25519 with ML-KEM-768, so traffic recorded today can't be decrypted later by someone with a quantum computer. Current Chrome, Firefox and Safari offer it. Clients that don't get X25519, P-256 or P-384 as before.

The ML-KEM code comes from [Graviola](https://github.com/ctz/graviola), which needs AES-NI, AVX2, ADX, BMI2 and PCLMULQDQ on x86_64, or the ARMv8 crypto extensions on arm64. Most x86_64 CPUs from 2014 on have them. A Raspberry Pi 4 doesn't. On a CPU without them, Raahi uses classical key exchange only and logs a warning at startup. Look for this line to confirm which one you got:

```
TLS key exchange: X25519MLKEM768 (hybrid post-quantum) preferred
```

Raahi also offers `X25519MLKEM768` on TLS connections to upstreams. Upstreams that don't support it pick X25519 without an extra round trip.

Certificates still use classical signatures. Public CAs, including Let's Encrypt, don't issue post-quantum certificates yet.

## HTTP/3 (experimental)

HTTP/3 over QUIC is off by default. Enable `http3_enabled` in Settings, or pass `--http3` or set `RAAHI_HTTP3=true` at startup.

Raahi binds the HTTP/3 UDP listener on `proxy_https_addr`. If `proxy_https_addr` is unset, Raahi skips HTTP/3 at startup. When running in Docker, publish the UDP port alongside TCP:

```bash
docker run --rm \
  -p 8080:8080 \
  -p 8443:8443/tcp \
  -p 8443:8443/udp \
  -p 127.0.0.1:9080:9080 \
  -v raahi-data:/data \
  ghcr.io/iamd3vil/raahi:latest \
  --http3
```

When HTTP/3 is active, HTTPS responses advertise `Alt-Svc: h3=":<port>"; ma=86400` so clients can upgrade. If the HTTP/3 UDP socket fails to bind, Raahi suppresses the `Alt-Svc` header and reports `http3_bind_failed: true` on `/readyz` and `/api/v1/cluster/status`. The QUIC listener runs on `rustls` and shares the live SNI certificate store with the HTTPS listener, so certificate updates apply without a restart. Toggling `http3_enabled` itself requires a restart.

## Select a certificate by hostname

Raahi loads every issued certificate and matches the client's Server Name Indication value against exact or wildcard names. `*.example.com` matches subdomains but not `example.com` itself.

If nothing matches, Raahi uses the active default certificate.

Adding, replacing, removing, or changing the default certificate does not require a restart. Raahi skips a certificate with invalid key material instead of rejecting the rest of the certificate set.

## Upload an existing certificate

Provide:

- A name
- One or more hostnames
- A PEM certificate chain
- The matching PEM private key

Raahi checks the certificate and key before saving them.

## Issue a certificate automatically

Raahi generates a fresh ECDSA P-384 key for each new ACME certificate and each renewal. Existing P-256 certificates stay in use until renewal. Uploaded certificates are unaffected.

| Challenge | Use it for | Requirements |
| --- | --- | --- |
| TLS-ALPN-01 | A non-wildcard certificate issued directly through Raahi | Public DNS points to Raahi and port 443 reaches it |
| Cloudflare DNS-01 | Wildcard or non-wildcard certificates for a Cloudflare DNS zone | A Cloudflare API token with DNS edit access |

Wildcard certificates require DNS-01. Raahi rejects a wildcard configured with TLS-ALPN-01.

## Choose an ACME provider

`directory_url` accepts:

- `production` or `letsencrypt`
- `staging` or `letsencrypt-staging`
- `zerossl`
- A custom HTTPS ACME directory URL

Let's Encrypt production is the default. Use staging while testing certificate setup to avoid production rate limits.

ZeroSSL requires External Account Binding credentials and uses DNS-01 in Raahi. Save the EAB key ID and base64url HMAC key before registering the account.

## Renewal schedule

Raahi tries to issue missing certificates when it starts. It then checks every six hours and renews certificates with fewer than 30 days left. The HTTPS listener uses the new certificate without restarting.

In a [multi-instance cluster](/guides/clustering/), only the Primary runs ACME issuance and renewal. For `tls-alpn-01` challenges, Primary replicates the temporary validation certificate to gossip peers and waits for peer acknowledgments (at least `--acme-alpn-min-peers` when set) before asking the CA to validate, so any node behind a load balancer can answer the challenge. Every peer answering TLS-ALPN-01 challenges must have HTTPS enabled. Once issued, the renewed certificate propagates to all Workers via snapshot sync.

## Protect certificate secrets

Raahi stores private keys, ACME account credentials, Cloudflare tokens, and EAB credentials in its database. Ordinary API responses omit them. An export with `include_secrets=true` includes them.

:::caution
Give Raahi a Cloudflare API token that can edit DNS only for the required zone. Do not use a global API key.
:::
