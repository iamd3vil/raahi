---
title: Configuration
description: Set listener addresses, worker threads, logging, and the database location.
sidebar:
  order: 1
---

Routes, upstreams, plugins, users, and certificates live in the Raahi database. You change them through the admin UI, the API, or `raahi apply` with a [config file](/guides/config-files/). Startup options select the database, admin UI files, listener overrides, and worker count.

## Startup options

| Option | Environment variable | Purpose |
| --- | --- | --- |
| `--db <URL>` | `RAAHI_DB` | SQLite URL. Default: `sqlite://raahi.db` |
| `-c, --config <FILE>` | `RAAHI_CONFIG` | Apply a YAML, HUML, or JSON [config file](/guides/config-files/) on startup before serving traffic |
| `--config-format <FMT>` | `RAAHI_CONFIG_FORMAT` | Override `--config` format (`yaml`, `huml`, or `json`; default: from file extension) |
| `--seed` | | Create the demo service and route when no service exists |
| `--http-addr <ADDR>` | | Override the stored HTTP listener |
| `--https-addr <ADDR>` | | Override the stored HTTPS listener |
| `--http3 [true\|false]` | `RAAHI_HTTP3` | Override the stored `http3_enabled` setting |
| `--admin-addr <ADDR>` | | Override the stored management listener |
| `--ui-dir <DIR>` | `RAAHI_UI_DIR` | Built admin UI directory. Default: `ui/build` |
| `--threads <N>` | `RAAHI_THREADS` | Proxy worker threads. Default: available CPU cores |
| `--trusted-proxies <IPS>` | `RAAHI_TRUSTED_PROXIES` | Comma-separated or repeated reverse-proxy IPs trusted to supply `X-Forwarded-For` on admin auth throttling |

## Clustering options

All clustering options are optional. Leave them unset to run a standard standalone instance. See the [multi-instance clustering guide](/guides/clustering/) for topologies and examples.

| Option | Environment variable | Purpose |
| --- | --- | --- |
| `--cluster-role <ROLE>` | `RAAHI_CLUSTER_ROLE` | Node role: `standalone`, `primary`, or `worker`. Defaults to `worker` when `--primary-url` is set, otherwise `standalone` |
| `--cluster-node-id <ID>` | `RAAHI_CLUSTER_NODE_ID` | Unique node identifier within the cluster |
| `--cluster-id <ID>` | `RAAHI_CLUSTER_ID` | Logical cluster name for Chitchat gossip membership. Default: `raahi` |
| `--gossip-addr <ADDR>` | `RAAHI_GOSSIP_ADDR` | UDP bind address for encrypted Chitchat gossip |
| `--gossip-advertise-addr <ADDR>` | `RAAHI_GOSSIP_ADVERTISE_ADDR` | Advertised UDP gossip address. Defaults to `--gossip-addr` |
| `--cluster-seed <ADDR>` | `RAAHI_CLUSTER_SEEDS` | Comma-separated or repeated gossip seed addresses |
| `--cluster-secret <SECRET>` | `RAAHI_CLUSTER_SECRET` | Shared cluster secret (required whenever clustering or gossip is enabled) |
| `--cluster-secret-file <PATH>` | `RAAHI_CLUSTER_SECRET_FILE` | File containing the shared cluster secret (preferred over `--cluster-secret`) |
| `--primary-url <URL>` | `RAAHI_PRIMARY_URL` | Primary admin base URL (required for workers; must use `https://` unless loopback or `--allow-insecure-cluster-http`) |
| `--peer-admin-url <URL>` | `RAAHI_PEER_ADMIN_URL` | Reachable admin URL advertised to peers for scatter-gather metrics and requests |
| `--snapshot-cache <PATH>` | `RAAHI_SNAPSHOT_CACHE` | AEAD-encrypted disk cache (`0600`) for Worker snapshots |
| `--snapshot-cache-max-age-secs <N>` | `RAAHI_SNAPSHOT_CACHE_MAX_AGE_SECS` | Maximum accepted age for an offline Worker snapshot cache. Default: `86400` |
| `--worker-auth-max-staleness-secs <N>` | `RAAHI_WORKER_AUTH_MAX_STALENESS_SECS` | Maximum age before Worker admin auth fails closed (`0` disables age expiry). Default: `300` |
| `--allow-insecure-cluster-http` | `RAAHI_ALLOW_INSECURE_CLUSTER_HTTP` | Allow plaintext `http://` for non-loopback cluster URLs. Default: `false` |
| `--acme-alpn-min-peers <N>` | `RAAHI_ACME_ALPN_MIN_PEERS` | Minimum live gossip peers that must acknowledge an ACME TLS-ALPN-01 challenge before CA validation (`0` waits for all live peers). Requires `--gossip-addr` when `> 0` |
| `--gossip-interval-ms <N>` | `RAAHI_GOSSIP_INTERVAL_MS` | Chitchat gossip sync interval in milliseconds. Default: `200` |

## Client commands

The same binary also talks to a running instance through its management API. Without a subcommand, `raahi` starts the server.

| Command | Purpose |
| --- | --- |
| `raahi apply -f <FILE> [--dry-run]` | Apply a YAML, HUML, or JSON [config file](/guides/config-files/) |
| `raahi dump [--format yaml\|huml\|json]` | Print the running configuration as a config file |

`--url` sets the management URL. It falls back to `RAAHI_URL`, then `http://127.0.0.1:9080`. `--token` sets the admin token and falls back to `RAAHI_TOKEN`. Both commands need the `admin` role.

## Logging

Use `RUST_LOG` to select log levels. Raahi logs at `info` by default.

```bash
RUST_LOG=raahi_proxy=debug,raahi_api=info raahi
```

## Default listeners

A new database contains these values:

| Setting | Default |
| --- | --- |
| HTTP proxy | `0.0.0.0:8080` |
| HTTPS proxy | `0.0.0.0:8443` |
| HTTP/3 (`http3_enabled`) | `false` |
| Management API | `127.0.0.1:9080` |
| Default load balancing | `round_robin` |
| Active certificate | none |

Startup flags override stored listener settings for that process.

## Changes that apply without a restart

Changes to services, targets, HTTP routes, plugins, consumers, credentials, and certificates apply while Raahi continues serving traffic. Changing a certificate also updates the active HTTPS listener.

## Changes that require a restart

- Enable or disable HTTP/3 (`http3_enabled`).
- Add or remove a TCP stream listener.
- Change a stream route's `listen_addr`.
- Change the proxy worker count.
- Change a listener address when the process must bind a different socket.

Pointing an existing stream route at another service does not require a restart.

:::caution
PUT endpoints replace the complete resource. Include every field that you want to keep.
:::
