# ApiCoreX

A **multi-tenant API gateway** with a language-agnostic HTTP plugin
system. Core handles authentication, routing, streaming, and resilience; your
business logic lives in plugins written in **any language**.

- **No domain data in Core** — it resolves device tokens (via Identity), routes, and proxies. The only thing it stores is operator config (plugin database connections, commands) in a local SQLite file; see [Config store](#config-store).
- **Any-language plugins** — a plugin is just an HTTP server. No SDK required (Go, Python, Java, Node…). See [PLUGIN_GUIDE.md](./PLUGIN_GUIDE.md).
- **Streaming first** — file upload/download, SSE, and WebSocket all work (HTTP reverse proxy, not gRPC).
- **Multi-tenant** — an opaque bearer device token is introspected against Identity per request; Core injects the resolved tenant/branch/user context as trusted headers.
- **Production-ready** — Prometheus metrics, OpenTelemetry tracing, structured logs, rate limiting, circuit breaker, bulkhead, config-driven limits, plugin allowlist + signed tokens.

---

## Architecture

```
                       ┌──────────────────────────────────────────┐
  CONTROL PLANE        │              CORE (:8080)                 │   DATA PLANE
  ────────────         │                                          │   ──────────
  POST /_core/register │  per request:                            │
  POST /_core/heartbeat│   strip spoofed headers                  │
       (Core pulls      │   resolve device token (introspect via   │
        the manifest)   │   Identity) → inject X-ApiCoreX-* headers│
                       │   firewall → ratelimit → bulkhead → CB    │
  client ─HTTP/WS─────►│   httputil.ReverseProxy (streaming) ──────┼──► plugin (any language)
                       │   or WebSocket hijack proxy               │
                       │  /health /plugins /docs /metrics          │
                       └──────────────────────────────────────────┘
```

- **Control plane** — plugins register over HTTP; Core pulls each plugin's manifest from `GET {base_url}/_apicorex/manifest`.
- **Data plane** — the client sends an opaque bearer device token (`zdt_...`); Core hashes it and calls Identity's `POST /internal/introspect` (cached ~30s in-memory per token, so not a network hop on every request) to resolve tenant/branch/user/role/permissions, injects that as `X-ApiCoreX-*` headers, and streams the request to the plugin. Core never parses, signs, or stores tokens.
- **Identity** — authentication, tenant registration, and device-token issuing live in a separate plugin: [apicorex-identity](https://github.com/msrsiddik/apicorex-identity). Core only *introspects* tokens against it.

> **Why device tokens instead of JWTs?** The primary use case is a shared
> device (e.g. one POS terminal with several staff clocking in/out on it). A
> user-bound JWT stays locally valid until expiry even after a shift change —
> risking a stale token reused as the wrong user. A device token is bound to
> the device; Identity resolves the *acting* user fresh on every introspect
> call, so removing/suspending a user locks them out immediately, independent
> of the token's own lifetime. See [apicorex-identity's README](https://github.com/msrsiddik/apicorex-identity#readme) for detail.

---

## Official plugins

Core ships no business logic — these standalone plugins provide it. Each is its
own repo with its own database, migrations, and lifecycle:

| Plugin | Repo | What it does |
|--------|------|--------------|
| **Identity** | [apicorex-identity](https://github.com/msrsiddik/apicorex-identity) | Authentication, multi-tenant registration, device-token issuing, per-tenant plugin install/migrations |
| **Sync** | [apicorex-sync](https://github.com/msrsiddik/apicorex-sync) | Offline-first data sync (push/pull, last-write-wins, tombstones) for any app |
| **Zumo POS** | [zumo-pos](https://github.com/msrsiddik/zumo-pos) | POS domain plugin for offline-first point-of-sale (Bangladesh micro-business: grocery, pharmacy, cosmetics, clothing, hardware) |
| **Medicine Catalog** | [medicine-catalog](https://github.com/msrsiddik/medicine-catalog) | Read-only Bangladesh medicine/drug catalog (shipped SQLite reference data) for pre-filling product-create forms |

Want your own? A plugin is just an HTTP server in any language — see
[PLUGIN_GUIDE.md](./PLUGIN_GUIDE.md).

---

## Quickstart

Requires Go 1.25+. (Identity additionally needs PostgreSQL.) Clone Core and the
plugins you want as siblings:

```bash
git clone https://github.com/msrsiddik/apicorex.git
git clone https://github.com/msrsiddik/apicorex-identity.git
git clone https://github.com/msrsiddik/apicorex-sync.git
```

```bash
# 1. Start Core
cd apicorex
PLUGIN_API_KEY=dev-key go run ./cmd/apicorex
# Core listens on :8080

# 2. Start the Identity plugin (separate repo; needs DATABASE_URL)
cd ../apicorex-identity
DATABASE_URL=postgres://... PLUGIN_API_KEY=dev-key \
  CORE_URL=http://localhost:8080 PLUGIN_BASE_URL=http://localhost:50051 \
  go run ./cmd/identity

# 3. Register a tenant, log in, call an authenticated route
curl -XPOST localhost:8080/auth/register -H 'Content-Type: application/json' \
  -d '{"slug":"acme","name":"Acme","plan":"starter","email":"o@acme.com","password":"secret123"}'

TOK=$(curl -s -XPOST localhost:8080/auth/login -H 'Content-Type: application/json' \
  -d '{"slug":"acme","email":"o@acme.com","password":"secret123"}' | jq -r .token)

curl localhost:8080/me -H "Authorization: Bearer $TOK"
```

Open **http://localhost:8080/docs** for the Scalar UI (Core + all plugin routes).

> For hot reload during development, run `air` in each repo (config in `.air.toml`).

### With Docker

This repo's `docker-compose.yml` brings up Core + a shared Postgres (the
plugins' database — Core itself has no DB). Each plugin repo ships its own
standalone `docker-compose.yml` that points at this same shared Postgres
(exposed on the host at `15432`) and a running Core to register with:

```
GolandProjects/
├── apicorex/            ← run `docker compose up --build` here first
├── apicorex-identity/   ← then `docker compose up --build` here
└── apicorex-sync/       ← and here
```

```bash
docker compose up --build         # Core + Postgres
# in each plugin repo:
docker compose up --build         # plugin + connects to the shared Postgres above
```

Core listens on `:9999` in this compose stack (`HTTP_PORT` is overridden from
the `:8080` binary default — see [Configuration](#configuration)).

---

## Writing a plugin

A plugin is an HTTP server that serves a manifest + health endpoint and registers
with Core. No SDK, any language. Full guide with Go / Python / Java examples:
**[PLUGIN_GUIDE.md](./PLUGIN_GUIDE.md)**.

Minimal contract:
- `GET /_apicorex/manifest` → JSON describing routes, public paths, migrations, OpenAPI spec
- `GET /_apicorex/health` → `{"status":"ok"}`
- `POST {CORE_URL}/_core/register` on boot (with retry); then heartbeat

Inside a handler, read the context Core injected after resolving the device
token (via Identity's introspection endpoint):
`X-ApiCoreX-Tenant-ID`, `X-ApiCoreX-Tenant-Slug`, `X-ApiCoreX-Schema`,
`X-ApiCoreX-Branch-ID`, `X-ApiCoreX-Branch-Slug`, `X-ApiCoreX-User-ID`,
`X-ApiCoreX-User-Type`, `X-ApiCoreX-Roles`, `X-ApiCoreX-Permissions`.

**Authorization.** A manifest route may declare a `permission`
(`"resource:action"`, with `*` wildcards). Before proxying, Core checks the
caller's `permissions` claim against it (wildcard-aware) and returns `403` if it
is missing — so a plugin gets authorization at the gateway for free, and can
re-check the header for defense-in-depth.

---

## Configuration

All via environment variables (secrets never hardcoded):

| Var | Default | Purpose |
|-----|---------|---------|
| `HTTP_PORT` | `:8080` | HTTP listen address |
| `PLUGIN_API_KEY` | — | Shared key plugins present on register; also authenticates Core to Identity's `/internal/introspect` (unset disables auth — dev only) |
| `PLUGIN_ALLOWLIST` | empty | Comma-separated plugin names allowed to register (empty = allow any, dev) |
| `APICOREX_SECRET` | empty | Login key for the embedded gateway dashboard (`/dashboard`) and `/docs`; unset disables the login form (dev only — open access) |
| `CORS_ALLOWED_ORIGINS` | empty | Comma-separated browser origins (`scheme://host[:port]`) allowed to call Core from another site, with credentials; `*` lets any site read, never with credentials. Empty = no cross-origin browser access. The dashboard (API keys → Browser origins) adds more without a restart; these stay fixed. Plugins' own `Access-Control-*` headers are dropped — CORS is Core's alone |
| — | — | Security headers (nosniff, no framing, referrer and permissions policies, COOP, and HSTS on https) are always sent. The Content-Security-Policy is nonce-based and starts report-only; the dashboard (API keys → Content-Security-Policy) shows what browsers report, switches to enforce, and sets the HSTS value (default `max-age=63072000; includeSubDomains`). See PLUGIN_GUIDE.md, "Browser security headers" |
| `TRUSTED_PROXY_HOPS` | `0` | Proxies in front of Core (Caddy = 1). Core reads the caller's address that many places from the right of `X-Forwarded-For` (0 = the socket), sends it to plugins signed as `X-ApiCoreX-Client-IP`, and limits anonymous requests and wrong dashboard keys per address (dashboard: API keys → Address limits). Too low and every caller looks like the proxy — the dashboard says so and the anonymous limit stands aside; too high and a caller picks their own address |
| `TRUSTED_PROXIES` | empty | Peers allowed to name the caller: comma-separated private addresses or CIDRs (the cloudflared container, a Caddy on Core's network). Set, Core reads `CF-Connecting-IP` (Cloudflare's edge writes it; cloudflared passes it on), else `X-Forwarded-For` by `TRUSTED_PROXY_HOPS`, only from those peers; any other peer is its socket, whatever headers it sends. A public address, a range wider than /8, or anything unparsable stops start-up. `docker-compose.tunnel.yml` runs cloudflared at a fixed address and sets this. Never list the docker gateway: every connection to the published port comes from it |
| `ASN_DB_PATH` | empty (`/asn/ip2asn-combined.tsv.gz` in compose) | An iptoasn.com address-to-network file (`make asn`, public domain), re-read when it changes; plugins get the caller's network as `X-ApiCoreX-Client-ASN`. Missing = no ASN |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | empty | Enables OpenTelemetry tracing (e.g. Jaeger) |
| `CONFIG_FILE` | empty | YAML for per-plugin rate/limit overrides — see [config.example.yaml](./config.example.yaml). Copied into the store once per plugin; after that the dashboard decides |
| `STORE_PATH` | `data/core.db` (`/data/core.db` in the image) | The config store's SQLite file |
| `CORE_MASTER_KEY` | empty | 32 random bytes, base64 (`openssl rand -base64 32`). Seals secrets in the config store, including the key Core signs plugin headers with (PLUGIN_GUIDE.md, "Signed headers"); unset means the dashboard cannot save any, and the signing key lives in memory and changes on every restart |
| `STORE_SNAPSHOT_INTERVAL` | `24h` | How often the store snapshots itself into `snapshots/` beside the file; `0` turns it off |
| `STORE_SNAPSHOT_KEEP` | `7` | Snapshots kept on the server (this environment's). At least 1: `0` or less is raised to 1, with a warning |
| `CORE_ENVIRONMENT` | `default` | This deployment's name — `prod`, `staging` — put into every store snapshot's file name (`core-<environment>-<time>.db`). Pruning, here and on the remote, only ever touches this environment's copies, so deployments sharing one `STORE_BACKUP_REMOTE` path do not prune each other's. Give each deployment its own. 1–32 lowercase letters, digits, inner hyphens; anything else is lower-cased and hyphenated with a warning |
| `STORE_BACKUP_REMOTE` | empty | rclone `remote:path` snapshots are copied to (30 daily, 12 monthly kept there), e.g. `gdrive-crypt:core-store` |
| `STORE_RCLONE_CONF_B64` | empty | The rclone config, base64 (`base64 -w0 rclone.conf`). Needed with `STORE_BACKUP_REMOTE` |
| `SEED_DATABASE_URL` | empty | Sets the default plugin database connection once, on a store that has none; ignored afterwards |

Protection limits (rate, bulkhead, circuit breaker, request timeout) are
managed per plugin from the dashboard and kept in the config store. Each field
resolves on its own: the plugin's own value, then the dashboard's default for
every plugin, then Core's environment — `RATE_PER_SEC`, `BULKHEAD_MAX`,
`CB_THRESHOLD`, `CB_RESET_TIMEOUT`, `REQUEST_TIMEOUT` — and `CONFIG_FILE`'s
`default:`. So an env var still decides any field nobody has set in the
dashboard. A save applies to the next request, with no restart; requests
already in flight keep their bulkhead slot.

A request that finds a plugin's bulkhead full waits in line, in order, for up
to 2 seconds before it is refused. The line is as long as the bulkhead limit;
past that the refusal is immediate. When Core turns a request away itself (no
room, rate or address limit, breaker open, plugin or Identity down,
maintenance, timeout) an API client gets JSON, and a browser that accepts
`text/html` a small page in Bangla (`internal/refusal`), with `Retry-After`
where the wait is known.

The breaker opens on silence: a plugin that cannot be reached, hangs up or runs
past its request timeout, `CB_THRESHOLD` times in a row. An answer closes it,
whatever its status. A plugin's own 500 or 503 says that one request failed,
not that the plugin is down, and anybody could draw five of them from a public
route. A caller who leaves while waiting counts neither way.

A plugin that stops (a deploy, a restart) is expected back: for 10 minutes, or
until it registers again, its routes answer 503 with `Retry-After` and the code
`updating`, before anyone's session is looked at. They must not answer 401,
which an app takes for the end of its session. After Core's own start every
path it does not know is answered so for a minute, while the plugins register.
Removing a plugin on the dashboard drops its routes at once.

A 401 from Core has a `code`. `invalid_token` and `membership_revoked` are
Identity's word that the session is over. `place_closed` is its word that the
token is good but its place is closed for an unpaid plan, with `closed_at` and,
for someone who may see to the plan, `renew_url`, each when known; the same
token works again within seconds of the payment, and until then opens only the
two sign-out calls and, in the browser session of someone who may renew the
plan, the one page Identity names for it (`SCHOOL_PLAN_URL` there), with
`X-ApiCoreX-Place-Closed: 1` and leave to see the plan (`billing:view`) and
nothing else. `not_signed_in` and `unknown_token`
say only that Core was given no token, or none it knows. When Identity cannot
be asked, or refuses Core's own call, the answer is 503. That holds on a public
route too, for a request that carries a session: a panel that shares its
prefix with its login page would otherwise send a signed-in person there. Only
a page's styles, scripts, pictures and fonts pass.

`CONFIG_FILE`'s per-plugin entries are copied into the store at startup for a
plugin that has never had limits there. Once a plugin has, the file no longer
decides it, and Core logs a warning when the two differ. The per-tenant rate
sub-limit (`tenant_rate_per_sec`, `tenant_rate_burst` — caps one tenant's share
of a plugin's overall budget) has no env-var form. `HEALTH_INTERVAL` is set by
env only.

`REQUEST_TIMEOUT` (default `120s`) bounds how long a plugin may take to *start*
answering — to send its response headers — counted from when the request body
has been sent. A plugin that misses it gets the caller a `504`. Once headers
arrive the clock stops, so downloads, server-sent events and slow uploads are
not cut; WebSocket upgrades are exempt.

See [docker-compose.example.yml](./docker-compose.example.yml) for every var
with its default spelled out. `docker-compose.yml` itself reads each one as
`${VAR:-default}`, so it runs unchanged with nothing set — export a var, or
put it in a `.env` file next to the compose file, to override just that one.
The Jenkins pipeline exposes the same vars as build parameters (blank =
compose default) for changing a deploy (e.g. the port) without touching code.

### Config store

What an operator sets from the gateway dashboard is kept in a SQLite file at
`STORE_PATH`, on the `coredata` volume in Docker. It is SQLite rather than a
table in Postgres because it has to work before Postgres is reachable — the
address of Postgres is one of the things it can hold.

Secrets in it are sealed with `CORE_MASTER_KEY` (AES-256-GCM). Keep a copy of
the key somewhere other than the server: a store, or a backup of one, cannot
be read without it.

A database connection saved on the dashboard reaches running plugins on their
next heartbeat (about 15 seconds), and a plugin on Core's config swaps its
pool without a restart — so a change of the default's connection string
moves every plugin without one of its own, and whatever they write from then
on lands in the new database. A save (`PUT /_core/admin/db-config/:plugin`)
or override removal (`DELETE`) that would move a plugin to a different
database is refused with `400` and `"code": "confirm_switch_required"`,
listing `affected_plugins`, unless it carries `"confirm_switch": true` (for
`DELETE` also `?confirm_switch=true`). Keeping the connection string, or
setting the one already in use, needs no confirmation. The dashboard shows
the list and asks first.

Backups:

- **Snapshots** are taken on a schedule into `snapshots/` next to the file,
  and on demand from the dashboard's *Store backups* screen, which lists and
  downloads them. On the volume alone they protect against a bad change or a
  corrupt file, not against losing the volume — so with
  `STORE_BACKUP_REMOTE` and `STORE_RCLONE_CONF_B64` set, each is also copied
  off the server through rclone (a crypt remote over Google Drive, say), and
  the screen shows which copies got there. Keep `CORE_MASTER_KEY` and the
  rclone config somewhere other than that remote.
  Names carry `CORE_ENVIRONMENT` (`core-prod-20261225T020000Z.db`), and each
  deployment prunes only its own: the newest `STORE_SNAPSHOT_KEEP` on the
  server, and on the remote the newest of each of the last 30 days and 12
  months that have one. Every retention count is at least 1. Copies named the
  older way, without an environment (`core-20261225T020000Z.db`), may belong
  to any deployment that shared the remote, so none is ever deleted
  automatically — remove them by hand once newer copies cover them.
- **On demand**, from a shell: `docker compose exec core /app/apicorex store
  backup /data/manual.db`. The copy is consistent even while Core is running.
  Copy it off the server for a backup that survives losing the volume.

To restore, with the same `CORE_MASTER_KEY`:

1. Stop Core.
2. Delete `core.db-wal` and `core.db-shm` beside `STORE_PATH`, if they are
   there. After a kill or a power cut they hold the last changes to the *old*
   store, and SQLite would write them into the copy: the change you are going
   back from would return.
3. Put the copy in place of `STORE_PATH`, owned by uid 10001, the user Core
   runs as.
4. Start Core.

With compose, `core-….db` in the current folder:

```sh
docker compose stop core
docker compose run --rm --no-deps -u 0 -v "$PWD:/restore:ro" --entrypoint sh core -c \
  'rm -f /data/core.db-wal /data/core.db-shm && cp /restore/core-….db /data/core.db && chown 10001 /data/core.db && chmod 600 /data/core.db'
docker compose start core
```

One instance of Core per store file. Running several replicas against
separate files would give each its own config.

---

## Endpoints

| Path | Auth | Description |
|------|------|-------------|
| `GET /health` | no | Liveness |
| `GET /plugins` | no | Registered plugins |
| `GET /dashboard/*` | dashboard session | Embedded gateway dashboard (plugin registry, route table, breaker/bulkhead state, two gated operator actions) |
| `GET /plugin` | none | Redirects to `/dashboard/plugin`, the plugins screen's old address |
| `GET /docs` | dashboard session | Scalar UI — log in via `/dashboard` first |
| `GET /docs/openapi.json` | dashboard session | Merged OpenAPI (Core + plugins) |
| `GET /metrics` | no | Prometheus metrics |
| `* /_core/*` | api key (register/heartbeat) or dashboard session (`/_core/admin/*`) | Control plane (register/heartbeat/deregister, dashboard login + operator actions) |
| everything else | device token* | Proxied to the owning plugin (*unless the route is public) |

> `/docs` and the dashboard share one login: `POST /_core/admin/login` with
> `APICOREX_SECRET` issues a signed session (cookie for browser navigation,
> bearer token for the SPA's own API calls). Unset `APICOREX_SECRET` and both
> are open — the default for local dev.

---

## Project structure

```
cmd/apicorex/      entrypoint + embedded dashboard
  admin/           gateway dashboard: Next.js SPA, statically exported and
                    embedded into the binary (served at /dashboard)
internal/
  auth/            device-token introspection client (calls Identity)
  config/          config-driven protection limits
  controlplane/    HTTP register/heartbeat + signed plugin tokens + dashboard login
  dispatcher/      reverse proxy + WebSocket + tracing + metrics (data plane)
  manifest/        plugin manifest types
  middleware/      auth + CORS + tenant-header injection (anti-spoofing)
  openapi/         OpenAPI spec merge for Scalar UI
  protection/      firewall, rate limit, bulkhead, circuit breaker, health, metrics, logs
  registry/        in-memory plugin store
  tracing/         OpenTelemetry setup
server/            HTTP server wiring
```

Browse the API docs with `go doc ./internal/<pkg>`.
```
