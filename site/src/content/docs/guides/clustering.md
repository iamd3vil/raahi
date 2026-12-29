---
title: Multi-instance clustering
description: Run multiple Raahi instances with shared rate limits, live config and certificate sync, and zero shared-database overhead.
sidebar:
  order: 8
---

Raahi can run as a single standalone node or as a multi-instance cluster. Clustering keeps the hot proxy path completely local — no shared database or per-request network calls — while synchronizing configuration, TLS certificates, rate-limit counters, sessions, cache purges, and metrics across instances.

Standalone mode is completely unchanged. If you start `raahi` with no cluster flags, it opens no gossip socket, requires no cluster secret, and never mounts internal cluster routes.

## Topologies

Choose the topology that fits how you manage configuration:

| Topology | Roles | What it shares |
| --- | --- | --- |
| **Primary + Workers** | One `--cluster-role=primary` + any number of `--cluster-role=worker` nodes | Config, TLS certificates, WASM modules, auth/sessions/SSO, ACME TLS-ALPN-01 challenges, rate limits, cache purges, and cluster-wide metrics/requests |
| **Peer-only gossip** | `--cluster-role=standalone` (default) + `--gossip-addr` + `--cluster-secret` | Rate-limit counters, cache purges, and scatter-gather metrics/requests (each node keeps its own local config/SQLite) |

Passing `--primary-url` automatically selects `--cluster-role=worker` unless you set `--cluster-role` explicitly.

## Quick start (Primary + Workers)

### 1. Create a shared cluster secret

Every node in the cluster must share the same secret. Store it in a file with `0600` permissions rather than passing it on the command line:

```bash
openssl rand -hex 32 > /etc/raahi/cluster.secret
chmod 600 /etc/raahi/cluster.secret
```

The secret authenticates encrypted Chitchat UDP gossip (AEAD), derives domain-separated tokens for internal RPC and telemetry endpoints, seals cluster session and SSO cookies, and encrypts the Worker offline snapshot cache.

### 2. Start the Primary

The Primary owns the SQLite database, runs active service discovery and ACME certificate renewals, and publishes snapshots to Workers.

```bash
raahi \
  --cluster-role primary \
  --cluster-node-id primary-1 \
  --cluster-id prod \
  --cluster-secret-file /etc/raahi/cluster.secret \
  --gossip-addr 0.0.0.0:7946 \
  --gossip-advertise-addr 10.0.0.10:7946 \
  --admin-addr 0.0.0.0:9080 \
  --peer-admin-url https://primary-1.internal:9080 \
  --http-addr 0.0.0.0:8080 \
  --https-addr 0.0.0.0:8443
```

### 3. Start one or more Workers

Workers pull coherent snapshots from the Primary (over HTTPS, SSE notifications, and ETag polling), join the gossip mesh, and never require their own SQLite configuration.

```bash
raahi \
  --cluster-role worker \
  --cluster-node-id worker-1 \
  --cluster-id prod \
  --cluster-secret-file /etc/raahi/cluster.secret \
  --primary-url https://primary-1.internal:9080 \
  --gossip-addr 0.0.0.0:7946 \
  --gossip-advertise-addr 10.0.0.11:7946 \
  --cluster-seed 10.0.0.10:7946 \
  --admin-addr 0.0.0.0:9080 \
  --peer-admin-url https://worker-1.internal:9080 \
  --snapshot-cache /var/lib/raahi/snapshot.cache \
  --http-addr 0.0.0.0:8080 \
  --https-addr 0.0.0.0:8443
```

:::caution[HTTPS is required for non-loopback cluster URLs]
Non-loopback `--primary-url` and `--peer-admin-url` addresses must use `https://` so credentials and snapshots are never sent in plaintext. For local testing or traffic already protected by an encrypted private mesh (such as WireGuard or Tailscale), pass `--allow-insecure-cluster-http` (`RAAHI_ALLOW_INSECURE_CLUSTER_HTTP=true`).
:::

## What is shared across the cluster

### Distributed rate limiting

Rate limiting runs in-process using `pingora-limits` (exact counters for hot keys plus a Count-Min Sketch fallback) and exchanges compact per-epoch deltas over encrypted Chitchat UDP gossip (`--gossip-interval-ms`, default `200`).

- Zero network latency on the request hot path.
- Peer counts are merged locally and deduplicated across partitions and restarts using per-sender instance IDs and epoch numbers.
- Works in both Primary + Workers and peer-only gossip topologies.

### Coherent config, certificate, and WASM replication

When configuration, certificates, WASM modules, or auth settings change on the Primary:

1. Primary commits the change to SQLite, swaps its own live runtime, and publishes a single coherent snapshot.
2. Primary notifies Workers over `/internal/cluster/events` (SSE) and advertises the new `config_version` and `cert_version` via gossip.
3. Workers fetch `/internal/cluster/snapshot` with `If-None-Match` (`ETag`), atomically apply the routing config, SNI certificates, WASM modules, and auth state, and receive `304 Not Modified` when nothing changed.

### Encrypted offline snapshot cache

If you configure `--snapshot-cache` (`RAAHI_SNAPSHOT_CACHE`), Workers write each received snapshot to disk in an AEAD-encrypted binary format (`0600` permissions) bound to the cluster secret, cluster ID, and Primary URL.

If a Worker restarts while the Primary is temporarily unreachable, it boots from the cached snapshot as long as the cache is younger than `--snapshot-cache-max-age-secs` (default `86400`, 24 hours).

### Admin authentication, sessions, and OIDC SSO

- Cluster session cookies are sealed with a key derived from the cluster secret and verified against Primary-authoritative session state.
- Signing in on a Worker (`POST /api/v1/auth/login` or OIDC SSO callback) delegates credential verification, user provisioning, and durable session minting to the Primary.
- Signing out (`POST /api/v1/auth/logout`) or resetting a password invalidates the session cluster-wide via Primary SQLite, snapshots, and gossip revocations.
- Workers enforce an authorization freshness deadline (`--worker-auth-max-staleness-secs`, default `300`). If a Worker cannot confirm live auth state with the Primary within that window, protected admin endpoints fail closed with `503 Service Unavailable`. Setting `0` disables age-based expiry while still failing closed on cold start before initial sync.
- When the admin listener sits behind a reverse proxy or load balancer, pass `--trusted-proxies` (`RAAHI_TRUSTED_PROXIES`) so login throttling extracts the real client IP from `X-Forwarded-For` safely.

### ACME TLS-ALPN-01 propagation barrier

Only the Primary runs ACME certificate issuance and renewal. When validating a `tls-alpn-01` challenge behind a load balancer:

1. Primary generates the ephemeral validation certificate and broadcasts it over gossip.
2. Workers install the challenge certificate into their live TLS store and send a gossip acknowledgment.
3. Primary waits for live peers (and at least `--acme-alpn-min-peers`, if configured) to acknowledge before signaling the ACME CA to validate.
4. Once issued, the final certificate replicates to every Worker via snapshot sync.

Every peer participating in the gossip mesh for an ACME TLS-ALPN-01 cluster should run an HTTPS listener (`--https-addr` or `proxy_https_addr`) so any node receiving the CA's validation probe can answer it. Setting `--acme-alpn-min-peers` above `0` requires `--gossip-addr`.

### Cache purges and observability

- `POST /api/v1/cache/purge` clears the local proxy cache and broadcasts a purge generation over gossip (`"broadcast": true` in the response) so all peers evict their caches too.
- `GET /api/v1/metrics` and `GET /api/v1/requests` automatically scatter-gather across live peers with an advertised `--peer-admin-url` and merge the results. Pass `?local=true` to inspect only the queried node. If any peer fails to respond, the response still succeeds and includes the `x-raahi-cluster-peers-failed` header.

## Using the Admin UI and API in a cluster

You can open the web UI or query the API on **any** node:

- **Primary** serves the full read/write control plane, configuration changes, users, backups, ACME, and discovery management.
- **Workers** serve read-only proxy state, cluster-wide metrics and recent requests, `/api/v1/cluster/status`, `/api/v1/cache/purge`, and sign-in/sign-out.

If you send a write request (or a Primary-only database read such as `/api/v1/users`, `/api/v1/export`, `/api/v1/config/current`, `/api/v1/acme/*`, `/api/v1/discovery-sources`, `*/credentials`, or `/api/v1/wasm-modules`) to a Worker, it returns **`409 Conflict`** with the Primary's address:

```json
{
  "error": "read-only worker node; send writes to the primary",
  "primary_url": "https://primary-1.internal:9080"
}
```

Use the Primary for `raahi apply`, `raahi dump`, and all day-to-day configuration changes.

## Readiness and monitoring

Use `/readyz` (unauthenticated) for load balancer and Kubernetes readiness probes, and `GET /api/v1/cluster/status` (authenticated) for detailed cluster diagnostics.

`/readyz` returns `200 OK` when the node is ready and `503 Service Unavailable` if any of these conditions hold:

- A Worker has not yet loaded its initial snapshot (`snapshot_ready: false`).
- Gossip transport is unhealthy (`gossip_healthy: false`).
- Startup listeners drifted from the Primary's listener settings or stream route bindings (`listener_restart_required: true`, with details in `listener_drift_reasons`).
- HTTP/3 was enabled but failed to bind its UDP socket (`http3_bind_failed: true`).
- Five or more consecutive snapshot sync attempts failed (`consecutive_sync_failures >= 5`).
- A Worker's authorization state exceeded `--worker-auth-max-staleness-secs` (`auth_stale: true`).

## Operational notes and limits

- **Static Primary role.** Raahi does not perform automatic leader election or Primary failover. While the Primary is down for maintenance or restart, Workers continue serving proxy traffic from their active runtime config (and can restart using `--snapshot-cache`), while admin mutations pause until the Primary returns.
- **Listener changes still require restarts.** Adding or removing a TCP stream listener, changing `proxy_http_addr`/`proxy_https_addr`, or toggling `http3_enabled` cannot be applied hot; Workers flag the mismatch in `/readyz` and `/api/v1/cluster/status` until restarted.
- **Internal endpoints.** `/internal/cluster/*` routes are mounted only when clustering or gossip is enabled and are protected by tokens derived from the cluster secret. Keep the admin listener on a private network or behind strict firewall rules.
- **Rolling upgrades.** The rate-limit gossip wire schema (`rl:<plugin_id>:<sender_instance>:<epoch>`) is the v1 clustering contract. During pre-1.0 releases, upgrade all nodes in a cluster together when gossip schema changes are noted in release notes.
