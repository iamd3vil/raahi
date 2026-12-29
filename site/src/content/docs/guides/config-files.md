---
title: Config files
description: Keep your entire Raahi configuration in a YAML, HUML, or JSON file and boot with raahi --config or apply live with raahi apply.
sidebar:
  order: 6
---

You can keep your entire Raahi configuration in a file, commit it, and either boot directly from it (`raahi --config raahi.yaml`) or apply changes live (`raahi apply -f raahi.yaml`). Everything you can configure in the API or web UI works in the config file. The UI stays optional and works alongside config files. Raahi reads YAML, [HUML](https://huml.io), and JSON.

## Write a file

The file refers to everything by name. A route names its service, and plugins sit under the service or route they apply to.

```yaml
raahi_config: 1

services:
  - name: orders
    health_path: /healthz
    targets:
      - { host: 10.0.0.5, port: 8080 }
      - { host: 10.0.0.6, port: 8080 }
    plugins:                   # apply to every route on this service
      - { type: rate-limit, config: { limit: 100, window_secs: 1 } }

routes:
  - name: orders-api
    service: orders
    hosts: [api.example.com]
    paths: [/orders]
    plugins:                   # apply to this route only
      - { type: key-auth }

plugins:                       # global
  - { type: request-id }

consumers:
  - username: ci
    groups: [internal]
    credentials:
      - { type: key-auth, identifier: "${CI_API_KEY}" }

certificates:
  - name: api
    sni: [api.example.com]
    acme_config: { challenge: dns-01, email: ops@example.com }
```

The same service in HUML:

```
raahi_config: 1
services::
  - ::
    name: "orders"
    health_path: "/healthz"
    targets::
      - ::
        host: "10.0.0.5"
        port: 8080
```

Each entry takes the same fields as the API's request body, with names where the API wants IDs.

| Section | Entries | Notes |
| --- | --- | --- |
| `settings` | Listeners and defaults | `proxy_http_addr`, `proxy_https_addr`, `admin_addr`, `default_lb`, `active_certificate` (by name), `http3_enabled`. Every field is optional |
| `acme` | ACME provider secrets | `cloudflare_api_token` and `eab` credentials (`directory_url`, `key_id`, `hmac_key`) |
| `wasm_modules` | Custom WASM modules | Keyed by `name`; supply `file` (local `.wasm` or `.wat`), `wasm_base64`, or `wat` |
| `auth` | Management auth | `admin_token`, `sso` (OIDC), and `users` (keyed by email) |
| `services` | Proxy or static services | Nest `targets`, `discovery` sources, and service `plugins` inside each one |
| `routes` | HTTP routes | `service` and each `splits[].service` take a service name |
| `stream_routes` | TCP listeners | `service` takes a service name |
| `plugins` | Global plugins | |
| `consumers` | Consumers | Nest `credentials` inside each one |
| `certificates` | Certificates | `acme_config` for ACME, or `cert_pem` and `key_pem` for an uploaded certificate |

Raahi rejects unknown fields. A typo, or an export-style `service_id`, fails with the field name and line number instead of being ignored.

:::caution
Quote wildcard hosts in YAML. A bare `*.example.com` is YAML alias syntax and fails to parse. Write `hosts: ["*.example.com"]`.
:::

## Start from a file or apply live

To boot directly from a config file — applying listeners, static sites, routes, certificates, WASM modules, and auth before serving traffic — pass `--config` (`-c` / `RAAHI_CONFIG`):

```bash
raahi --config raahi.yaml
```

Re-running with the same file is idempotent and preserves IDs, issued ACME certificates, and discovered targets. Listener and `stream_routes` settings in `--config` take effect immediately on startup. (`--config` cannot be used on read-only cluster Workers; apply config on the Primary.)

To update a running instance without restarting, use `raahi apply`. It reads the management URL from `RAAHI_URL` and the admin token from `RAAHI_TOKEN`. The URL defaults to `http://127.0.0.1:9080`. Start with a dry run:

```
$ raahi apply -f raahi.yaml --dry-run
+ service orders
+ target 10.0.0.5:8080 in orders
+ target 10.0.0.6:8080 in orders
+ certificate api
+ route orders-api
+ plugin request-id (global)
+ plugin rate-limit on service orders
+ plugin key-auth on route orders-api
+ consumer ci
+ credential key-auth for ci
Dry run: 10 changes planned, nothing applied.
```

`+` creates, `~` updates, and `-` deletes. Drop `--dry-run` to apply. Run the same file again and it prints `No changes.`

Raahi picks the format from the file extension, which can be `.yaml`, `.yml`, `.huml`, or `.json`. Pass `--format` to override it, or `-f -` to read from stdin.

Applying needs the `admin` role.

## Start from a running instance

If you set Raahi up through the UI, dump the current state and use that as your first file:

```bash
raahi dump > raahi.yaml
raahi dump --format huml > raahi.huml
```

The dump has every section and no secrets. Apply it unchanged and Raahi prints `No changes.`

:::caution
A dump still contains key-auth API keys, plugin configs, and discovery configs. Replace the keys with `${VAR}` references before you commit the file.
:::

## How apply changes things

Raahi compares the file with the database and changes only what differs, in one transaction. If any part fails, nothing changes.

- Services, routes, stream routes, consumers, and certificates match by name. Renaming one deletes it and creates a new one.
- Targets match by host and port within their service.
- Plugins match by type, in order, among the plugins of the same service, route, or global list.
- Anything that matches keeps its database ID. Its discovered targets, health state, and issued certificate stay too.

Changes take effect without a restart. The exception is adding, removing, or rebinding a stream listener, and apply prints a note when that happens.

## Leave sections out

Raahi leaves a section alone if the file doesn't have it. If the file has the section, even as `[]`, Raahi deletes every entry in it that the file doesn't list.

So you can put part of the configuration in a file and leave the rest to the UI. Start with services and routes. A bad edit there breaks traffic, so they gain the most from review. Consumers and certificates can move later, or never.

Raahi refuses to delete a service that a route outside the file still uses:

```
service 'billing' is not in the file but route 'billing-api' still uses it
```

:::danger
Inside a section the file has, the file wins. If the file has a `routes` section, the next apply deletes any route someone added through the UI. Run `--dry-run` before applying.
:::

## Run it from CI

Store the admin token as a CI secret and expose it as `RAAHI_TOKEN`. On pull requests, run `raahi apply --dry-run` so reviewers see the planned changes next to the diff. After merge, run `raahi apply`. A dry run runs the same checks and the same transaction as a real apply, then rolls back. Invalid plugin configs, unknown services, and name conflicts all fail at the dry run.

## Keep secrets out of the file

`raahi apply` replaces `${NAME}` in any string with the value of the environment variable `NAME`, then sends the file. An unset variable stops the apply. Write `$${` for a literal `${`.

```yaml
consumers:
  - username: billing
    credentials:
      - { type: basic-auth, identifier: billing, secret: "${BILLING_PASSWORD}" }
      - { type: jwt, identifier: billing-issuer, secret: "${BILLING_JWT_SECRET}", algorithm: HS256 }
```

The values come from the machine that runs `raahi apply`. The server never expands variables.

If you leave out the `secret` of a basic-auth or jwt credential that already exists, Raahi keeps the stored one. A new credential needs its secret. Raahi stores basic-auth passwords as bcrypt hashes. If the password in the file still matches, it keeps the old hash, so the credential doesn't show up as changed.

## Certificates

An ACME certificate needs `name`, `sni`, and `acme_config`. Raahi requests it after the apply and renews it like any other ACME certificate. If you change its `sni` or `acme_config`, Raahi requests a new certificate and keeps serving the old one until the new one arrives. Set up the ACME provider first, as described in [TLS and ACME](/guides/tls-and-acme/).

An uploaded certificate needs `cert_pem` and `key_pem`, usually from variables:

```yaml
certificates:
  - name: internal
    sni: [internal.example.com]
    cert_pem: "${INTERNAL_CERT_PEM}"
    key_pem: "${INTERNAL_KEY_PEM}"
```

If an uploaded certificate already exists and you leave out both PEMs, Raahi keeps the stored ones.

## Listeners, ACME, WASM modules, and management auth

All control-plane settings can live in the same config file:

```yaml
raahi_config: 1

settings:
  proxy_http_addr: "0.0.0.0:80"
  proxy_https_addr: "0.0.0.0:443"   # set "" to disable HTTPS
  admin_addr: "127.0.0.1:9080"
  http3_enabled: true
  active_certificate: api

acme:
  cloudflare_api_token: "${CF_API_TOKEN}"
  eab:
    - directory_url: zerossl
      key_id: "${ZEROSSL_EAB_KID}"
      hmac_key: "${ZEROSSL_EAB_HMAC}"

wasm_modules:
  - name: add-trace
    description: "injects a request header"
    file: ./plugins/add-trace.wasm   # .wasm or .wat, resolved relative to this file

auth:
  admin_token: "${RAAHI_ADMIN_TOKEN}"
  sso:
    issuer: https://accounts.google.com
    client_id: "${OIDC_CLIENT_ID}"
    client_secret: "${OIDC_CLIENT_SECRET}"
    label: Google
    auto_provision_role: viewer
    allowed_domains: [example.com]
  users:
    - email: admin@example.com
      name: Admin
      role: admin
      password: "${ADMIN_PASSWORD}"
```

- **Secrets stay omitted in dumps.** `raahi dump` omits `cloudflare_api_token`, EAB `hmac_key`, `admin_token`, SSO `client_secret`, user `password`, credential secrets, certificate PEMs, and WASM payloads. Omitting those secret fields on an existing entry keeps the stored value, so dumping and re-applying is always a no-op.
- **Clearing secrets or disabling SSO.** Set `cloudflare_api_token: ""` or `admin_token: ""` to clear them, or `sso: { enabled: false }` to disable SSO.
- **Last-admin protection.** If admin users exist, `auth.users` must keep at least one `admin`. Changing a user's password invalidates that user's active sessions.
- **WASM `file` paths.** `raahi --config` and `raahi apply` read `wasm_modules[].file` (`.wasm` or `.wat`) on the local machine and send compiled/base64 bytes. When calling `POST /api/v1/config/apply` directly over HTTP, pass `wasm_base64` or `wat` instead.
- **Listener changes.** Listener fields in `settings` apply immediately on startup with `raahi --config`, and take effect on the next restart when changed via live `raahi apply`.

For a complete binary backup including issued ACME account keys and secrets, use [backup and restore](/operations/backup-and-restore/).

## Use the API directly

`raahi apply` and `raahi dump` call two endpoints. You can call them with curl, but the server won't fill in `${VAR}` references. It stores them as literal text.

```bash
curl -X POST 'http://127.0.0.1:9080/api/v1/config/apply?dry_run=true' \
  -H "Authorization: Bearer $RAAHI_TOKEN" \
  -H 'content-type: application/yaml' \
  --data-binary @raahi.yaml

curl 'http://127.0.0.1:9080/api/v1/config/current?format=huml' \
  -H "Authorization: Bearer $RAAHI_TOKEN"
```

`POST /api/v1/config/apply` accepts `application/yaml`, `application/huml`, or `application/json` and returns the list of changes. `GET /api/v1/config/current` takes `format=yaml`, `huml`, or `json`. Both need the `admin` role. The [API reference](/api-reference) has the full schema.
