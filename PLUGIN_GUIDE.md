# ApiCoreX — Plugin Authoring Guide

An ApiCoreX plugin can be written in **any language** (Go, Node, Python, Rust, Java...). A plugin is an ordinary HTTP server. Core is a reverse proxy: it verifies the bearer device token by introspecting it with Identity, injects tenant context as headers, and streams the request through to your plugin.

**There is no SDK** — following the HTTP contract below is all it takes. Any framework (Gin, Echo, Flask, Express, Spring...) or a stdlib HTTP server will do.

---

## What a plugin must do (four things)

1. Run an HTTP server (on any port).
2. Serve `GET /_apicorex/manifest` → JSON describing the plugin.
3. Serve `GET /_apicorex/health` → `{"status":"ok"}`.
4. Tell Core once at boot: `POST {CORE_URL}/_core/register`.
   (Optional but recommended) `POST {CORE_URL}/_core/heartbeat` every ~15s.

Then write your actual routes (`/invoices`, `/hello`, whatever) as ordinary HTTP endpoints. Core proxies them.

---

## 1. Manifest — `GET /_apicorex/manifest`

After registration Core **pulls** this endpoint to learn about the plugin. Return this:

```json
{
  "name": "billing",
  "version": "1.0.0",
  "description": "Billing & invoices",
  "plugin_type": "internal",
  "routes": [
    { "method": "POST", "path": "/invoices",        "public": false, "summary": "Create invoice", "tags": ["billing"] },
    { "method": "GET",  "path": "/invoices/:id",     "public": false },
    { "method": "POST", "path": "/webhooks/stripe",  "public": true  },
    { "method": "GET",  "path": "/my/results",       "public": false, "accounts": true }
  ],
  "public_paths": ["/webhooks/stripe"],
  "openapi_spec": { },
  "features": [
    { "key": "invoicing", "label": "Invoicing", "group": "Finance" }
  ],
  "migrations": [
    {
      "version": "20260101_001",
      "name": "create invoices",
      "up_sql":   "CREATE TABLE IF NOT EXISTS invoices (id SERIAL PRIMARY KEY, amount INT)",
      "down_sql": "DROP TABLE IF EXISTS invoices"
    }
  ]
}
```

| Field | Meaning |
|-------|---------|
| `name` | Unique plugin name. Used for route ownership and to identify the plugin in the registry. |
| `version` | Plugin version (shown in the docs). |
| `plugin_type` | `"internal"` (1000 req/s) or `"public"` (100 req/s rate limit). |
| `routes[]` | Only these routes are proxied by Core. `:param` is a gin-style segment. |
| `routes[].public` | `true` makes Core **skip** device-token auth on that route. |
| `public_paths[]` | An alternative to `routes[].public: true` — mark paths public by listing them. |
| `openapi_spec` | (optional) A full OpenAPI 3 JSON object, for schema docs in the Scalar UI. Without it routes still work, but the docs show paths only. |
| `migrations[]` | (optional) Tenant-scoped DB migrations. Identity runs them in every tenant schema when the plugin is installed. |
| `permissions[]` | (optional) The permissions this plugin enforces. Identity offers them in the role editor's picker. See [Declaring permissions and roles](#declaring-permissions-and-roles). |
| `roles[]` | (optional) Default role templates, seeded as custom roles in each tenant when the plugin is installed. |
| `features[]` | (optional) This plugin's user-visible modules, so they can be sold in a plan. **Not** permissions — see [Declaring modules (features)](#declaring-modules-features--so-they-can-be-sold-in-a-plan). |

**Important:** Core forwards only the paths declared in `routes[]`. Anything not in the manifest gets a 404 from Core.

---

## 2. Health — `GET /_apicorex/health`

```json
{ "status": "ok" }
```

Core checks this endpoint every 30s. A non-200 or an unreachable plugin is marked "unhealthy" and its circuit breaker opens. It goes live again once it recovers.

---

## 3. Register — `POST {CORE_URL}/_core/register`

Once the plugin has booted and its HTTP server is ready, call Core once:

```json
POST http://localhost:8080/_core/register
Content-Type: application/json

{
  "base_url": "http://billing:8081",
  "api_key":  "your-shared-secret"
}
```

- `base_url` — the URL Core uses to reach your plugin (to pull the manifest and to proxy requests). In Docker/k8s this is the service URL, not the bind address — binding to `:0` still needs a resolvable advertised URL.
- `api_key` — must match Core's `PLUGIN_API_KEY` env var. A mismatch is a 401.

Core responds:
```json
{ "plugin_id": "billing-3f2a9c11", "plugin_token": "eyJ...signed..." }
```

Save **both** the `plugin_id` and the `plugin_token`. The token is a signed credential you must send with every heartbeat and with deregistration, and Core verifies it. Right after registration Core pulls `GET {base_url}/_apicorex/manifest` itself to learn your routes.

> **Allowlist:** if Core has `PLUGIN_ALLOWLIST` set (e.g. `identity,billing`), only plugins with those names may register. Empty (the dev default) allows everything.

> **Important:** your HTTP server must be **fully ready before** you call register, because Core immediately pulls `{base_url}/_apicorex/manifest`. Put registration in a **retry loop** until the server is up. If Core cannot pull the manifest during registration it returns `502`.

---

### A key of its own

The shared `PLUGIN_API_KEY` lets whoever holds it register under any name.
An operator can instead issue each plugin a key of its own from the gateway
dashboard (API keys); it arrives in your environment as `CORE_API_KEY`.
Send it as `api_key` wherever the shared key went — register, the config
fetches, maintenance — and prefer it to `PLUGIN_API_KEY` when both are set.

With its own key a plugin can register only under its own name, fetch only
its own config (the `plugin` field may be left out; naming another plugin is
refused with `403`), and open a maintenance window only on itself. Once every
plugin has one, the operator turns the shared key off for these calls. It
still authenticates plugins to each other's `/internal/*` routes and Core to
Identity; that is unchanged.

---

## 4. Heartbeat (recommended) — `POST {CORE_URL}/_core/heartbeat`

```json
{ "plugin_id": "billing-3f2a9c11", "plugin_token": "eyJ...signed..." }
```

`plugin_token` is the token you got at registration. Send this every ~15s. Skipping it is survivable — the 30s health check keeps you live — but the heartbeat is faster. An invalid token gets a `401`.

**Deregister (graceful shutdown):**
```json
POST {CORE_URL}/_core/deregister
{ "plugin_id": "billing-3f2a9c11", "plugin_token": "eyJ...signed..." }
```

---

## Database connection from Core (optional)

An operator can set each plugin's Postgres connection and pool size in the
gateway dashboard instead of in every deployment's environment. A plugin that
wants this asks Core for its config **before it opens its pool** — so before
it registers:

```json
POST {CORE_URL}/_core/config/db
{ "api_key": "<PLUGIN_API_KEY>", "plugin": "billing" }
```

`200` returns:

```json
{
  "dsn": "postgres://user:pass@host:5432/db?sslmode=disable",
  "max_open": 10, "max_idle": 10,
  "conn_max_lifetime_s": 1800, "conn_max_idle_s": 300,
  "version": 7
}
```

`404` means nothing is configured for you yet, `401` a wrong key, `403` a name
not in Core's allowlist, `503` that Core cannot open stored secrets (it was
started without its master key). Retry `503` and connection errors with
backoff, as you do for registration. Never log the `dsn`.

If your own environment sets `DATABASE_URL`, use that and do not ask Core.
Either way, say which on every heartbeat, so the dashboard can show whether a
change has reached you:

```json
POST {CORE_URL}/_core/heartbeat
{ "plugin_id": "...", "plugin_token": "...", "db_source": "core", "db_version": 7 }
```

`db_source` is `"core"` (with the `version` you are running) or `"env"`. Leave
both out if you have no database.

### What the heartbeat answers

```json
{ "acknowledged": true, "config_version": 8, "command": { "id": 42, "kind": "reload" } }
```

- **`config_version`** — the current version of your database config. If you
  run with `db_source: "core"` and it differs from the version you are
  running, fetch `/_core/config/db` again and swap pools: open the new one,
  check it with a ping, switch to it, then close the old one. If the new one
  fails, keep the old one — a mistyped DSN in the dashboard must not take a
  running plugin down.
- **`command`** — at most one, delivered once. `reload` means re-fetch and
  swap now, as above; a plugin that cannot swap its pool in place may restart
  instead. `restart` means finish in-flight requests and exit, so your
  process supervisor (`restart: unless-stopped` in Docker) starts you again.
  You need not deregister on the way out: Core keeps your routes either way
  and answers `503` with `Retry-After` until you register again (after a
  deregister for up to ten minutes). Report the outcome **before** exiting —
  that report is what opens the window:

```json
POST {CORE_URL}/_core/commands/42/result
{ "plugin_id": "...", "plugin_token": "...", "ok": true, "message": "restarting" }
```

A command waits at most ten minutes for its heartbeat; after that it expires
rather than running whenever you next come back.

---

## Settings from the dashboard (optional)

Anything your plugin reads from its environment can instead be set per
deployment in the gateway dashboard. Declare each one in the manifest:

```json
"settings": [
  { "key": "PDF_MAX_CONCURRENT", "type": "int", "default": "3",
    "description": "Documents rendering at once" },
  { "key": "BUSINESS_TZ", "type": "string", "default": "Asia/Dhaka" },
  { "key": "MODE", "type": "enum", "enum": ["simple", "full"], "default": "simple" }
]
```

`key` is the environment variable you already read. `type` is one of
`string`, `int`, `bool` (`true`/`false`), `duration` (Go syntax: `30s`,
`5m`), `time` (`HH:MM`), `url` (absolute), or `enum`. The dashboard builds
its form from this and refuses values that do not fit.

Declare a secret with `"secret": true`. Core seals it, never shows it again
once saved, and sends it **only when you authenticate with your own key**
(`CORE_API_KEY`); with the shared key the response leaves secrets out and
says how many in `secrets_withheld`. Add `"set_once": true` to a value your
data depends on — an encryption or signing key — and the dashboard asks for
an explicit confirmation before replacing or clearing it once set.

At startup, before you use any of them, ask Core for what is set:

```json
POST {CORE_URL}/_core/config/settings
{ "api_key": "<PLUGIN_API_KEY>", "plugin": "billing" }
```

```json
{ "values": { "PDF_MAX_CONCURRENT": "5" }, "version": 12 }
```

An empty `values` with `200` is the normal state for a plugin nobody has
configured. A `404` from an older Core means it has no settings: carry on
with your environment and defaults. Retry connection errors with backoff, as
for registration.

For each key, use **a non-empty environment variable if there is one, else
the value from Core, else your declared default.** The environment stays the
way back.

Report on every heartbeat what you loaded:

```json
{ "plugin_id": "...", "plugin_token": "...",
  "settings_loaded": true, "settings_version": 12,
  "settings_from_env": ["PUBLIC_BASE_URL"] }
```

`settings_from_env` lists the keys your environment overrides, so the
dashboard can show that a value saved there is not in effect. The heartbeat
reply carries `settings_version`; when it differs from yours, settings have
changed. Fetch them again; a key you declared `"live": true` — one you read
where you use it — applies at once. Report the new version only if every key
that changed is live; otherwise keep reporting the old one, and the dashboard
offers a restart for the rest.

Bounds and risk are declared too, and Core enforces them on every save:

```json
{ "key": "OTP_MAX_TRIES", "type": "int", "default": "5", "min": "3", "max": "10",
  "unit": "tries", "risk": "security", "safer": "lower", "live": true }
```

`min`/`max` bound an `int` or `duration` (inclusive, written like the value);
`allowed` lists what a `string` may hold (each item of a comma-separated value
is checked); `unit` is shown beside the number. Clamp an environment value to
the same bounds yourself — Core never sees it. `"risk": "security"` marks a
setting whose change can weaken security: a change the unsafe way (`safer`
names the safe direction — for a `bool`, `true` is higher; without `safer`,
any change) waits on the dashboard for a second admin's approval. Every
change carries a reason; a change may be temporary, in which case Core puts
the earlier value back when it ends — you see that as one more version.

## Kill switches (optional)

A platform admin can stop things at once from Identity's console — new
sign-ups, OTP sending, payments, live join, a product's writes — or show a
maintenance banner. Identity keeps them; a plugin that acts on one follows
them by long-polling Identity with its own key:

```
GET {IDENTITY_URL}/internal/switches?after=<version>&wait=25&enforces=payments,live_join
X-Plugin-Key: <this plugin's key, listed in Identity's PLUGIN_KEYS>
```

```json
{ "version": 42,
  "switches": { "payments": { "paused": true, "until": "2026-12-21T18:00:00Z" },
                "maintenance_banner": { "paused": true, "message_bn": "…", "message_en": "…" } } }
```

With `after` equal to the current version Identity holds the request until a
switch changes or `wait` seconds pass, so a change arrives within about a
second; ask again with the version you got. Start with `after=-1`. `paused`
means stopped (for the banner: shown); a pause with `until` ends by itself
then — treat it as resumed once that time has passed. `enforces` names the
switches you act on: the console shows a switch nobody enforces as doing
nothing. If Identity cannot be reached, keep the last state you had and retry
with backoff — and before the first answer, pause nothing. A paused route
answers `503 {"code":"paused","switch":"<key>"}`. plugin-go does all of this:
`FollowSwitches`, `SwitchPaused`, `PauseGate`.

The same answer carries the console's recent **mass sign-outs** (the last 90
days), for a plugin that keeps sessions of its own — sessions Identity cannot
see, such as a school portal's guardians:

```json
"signouts": [ { "id": 7, "scope": "everyone", "at": "2026-12-21T02:10:00Z" },
              { "id": 8, "scope": "tenant", "tenant_id": "…", "tenant_slug": "demo-school",
                "at": "2026-12-21T02:15:00Z" },
              { "id": 9, "scope": "app_version", "below": "1.4.0", "at": "…" } ]
```

End the sessions each one covers that were issued before its `at`: every
session (`everyone`), the institution's (`tenant`), or those of apps that
reported a version older than `below` (`app_version`; a session with no
version is not older). The version moves when one is added, so a held request
returns with it. Applying must be safe to repeat — the whole list comes back on
every change. Staff sessions, which are Identity's, are ended by Identity
itself. plugin-go: `SwitchesConfig.OnSignOuts`, `SignOuts`, `OlderVersion`.

### Minimum app versions

The console also sets, per app, the oldest version still served and the one
to recommend. Core enforces them, so a plugin does nothing: a request whose
`X-App-Id` names such an app and whose `X-App-Version` is older than the
minimum (or missing, or not a version) is answered by Core, before auth, with

```json
426 { "code": "update_required", "app": "edukorno-android", "minimum": "1.4.0",
      "latest": "1.6.0", "update_url": "https://…", "message_bn": "…", "message_en": "…" }
```

A request without `X-App-Id` (a browser) is never refused for its version. An
app below the recommended version is served, with `X-App-Update: recommended`
on the response. Core reads the versions from Identity every 30 seconds and
keeps the last ones while Identity cannot be reached. An app reads its own,
public, at start: `GET /app/versions/<app>` — reachable even when too old.

---

## Tenant context — injected headers

After resolving the device token (by calling Identity's `/internal/introspect`), Core injects **trusted headers** into the request. A client cannot spoof them: Core strips every client-supplied `X-ApiCoreX-*` header on every request, then sets the real values from the introspection result.

| Header | Meaning |
|--------|---------|
| `X-ApiCoreX-Tenant-ID` | Tenant ID (e.g. `t_acme`) |
| `X-ApiCoreX-Tenant-Slug` | Tenant slug (e.g. `acme`) |
| `X-ApiCoreX-Schema` | **Your plugin's** Postgres schema for this tenant (e.g. `tenant_acme__billing`) — see below |
| `X-ApiCoreX-User-ID` | Authenticated user ID |
| `X-ApiCoreX-User-Type` | `platform` \| `customer` \| `both` |
| `X-ApiCoreX-Branch-ID` | Branch the device token is scoped to |
| `X-ApiCoreX-Branch-Slug` | Branch slug (e.g. `main`) |
| `X-ApiCoreX-Roles` | Comma-separated roles (e.g. `owner,admin`) |
| `X-ApiCoreX-Permissions` | Comma-separated permissions of the acting **user** |
| `X-ApiCoreX-Features` | Comma-separated modules the **tenant** has, as `plugin:key` |
| `X-ApiCoreX-Request-ID` | Per-request trace ID |
| `X-ApiCoreX-Step-Up-At` | When the session's owner last proved who they are, unix seconds — see below. Absent when there is no proof to report |
| `X-ApiCoreX-Place-Closed` | `1` when the place is closed for an unpaid plan and this is its plan page (below). Absent otherwise |

Do not confuse the last two — the whole module system rests on the difference:

- **Permissions** = what *this user* may do. Per user.
- **Features** = whether *this institution* has the module at all. Per tenant —
  identical for every user of that tenant.

On a public route these headers are absent when the caller is not signed in — check for empty values in your handler. When
Core cannot ask Identity who a session belongs to, it answers 503 itself and your handler is not called.

**Device-bound tenant tokens.** A tutor or staff member signed in to the app
once (Identity's `POST /auth/session`) switches into each place they work with
`POST /auth/switch`. The token it gets (`zdt_…`) is bound to the app's device
key and goes as `Authorization: DPoP zdt_…` with a DPoP proof, exactly as an
account's below; once Core has checked the proof the request is an ordinary
tenant request with the headers above. Such a token sent as `Bearer` is
refused (`401`), and one that is not bound is refused with `DPoP`. Nothing
changes for a plugin: it sees the same headers either way. The token ends when
the app session does.

### Student and guardian accounts — `"accounts": true`

Students and guardians sign in with a phone code to Identity and get an
**account**, outside any institution. Their access token (`zat_…`, 15 minutes)
is bound to a key on their device and goes as

```
Authorization: DPoP zat_…
DPoP: <proof>
```

The proof is a JWT (RFC 9449) the device signs for every request: header
`{"typ":"dpop+jwt","alg":"ES256","jwk":{EC P-256 public key}}`, claims `jti`
(unique, at most 128 characters), `htm` (the method), `htu` (the URL the client
called — host and path are compared, not the scheme or query), `iat` (within 60
seconds of Core's clock) and `ath` (base64url SHA-256 of the token). Core
resolves the token through Identity, which names the key it is bound to, and
refuses the request (`401`, `WWW-Authenticate: DPoP error="invalid_dpop_proof"`
or `error="invalid_token"`) unless the proof is by that key, for this request,
fresh and not seen before. `Bearer zat_…` is refused.

While a place is closed for an unpaid plan, its people's requests to routes
that need a sign-in do not reach a plugin: Core answers `401 place_closed`
itself. On a public route they are nobody. There are two exceptions. A sign-out
(`POST …/auth/logout` or `…/auth/logout-all`) is sent on with the user and the
token hash but no tenant, role or permission. And the plan page, the one path
Identity names (`SCHOOL_PLAN_URL`), opens to someone who may renew the plan:
with the tenant's headers, `X-ApiCoreX-Permissions: billing:view`, no role or
module, and `X-ApiCoreX-Place-Closed: 1`. Draw it without the rest of the panel:
every other path, and every call made with that session, is refused.

An account reaches **only the routes whose manifest entry says
`"accounts": true`** (and public ones). Every other route answers it
`403 not_for_accounts` at the gateway — a staff route with no permission
declared would otherwise take any signed-in caller, and a student is one. A
route open to accounts that also declares a permission still needs it, and an
account has none.

For an account Core sends no tenant, branch, role, permission or feature
headers — only:

| Header | Meaning |
|--------|---------|
| `X-ApiCoreX-User-Type` | `account` |
| `X-ApiCoreX-User-ID` | The account ID (`ac_…`), the same as below |
| `X-ApiCoreX-Account-ID` | The account ID |
| `X-ApiCoreX-Account-Kind` | `student` or `guardian` |
| `X-ApiCoreX-Step-Up-At` | When the device last proved it is the person (below); absent if never |
| `X-ApiCoreX-Request-ID` | Per-request trace ID |

Signed like the rest. A route open to both staff and accounts tells them apart
by `X-ApiCoreX-User-Type`. Identity's `GET /accounts/whoami` is such a route,
for an app to check its token and proofs work through the gateway.

### `X-ApiCoreX-Step-Up-At` guards sensitive actions

A session lives for weeks, so the actions that would hurt most in the wrong
hands — adding or removing a guardian, changing a phone, paying, approving a
join request, revoking a device, deleting an account — should ask for proof
given in the last ten minutes rather than trust the session alone.

The header is that proof's time. Signing in sets it; after that the person
confirms with a code through Identity (`GET /auth/step-up` for the session's
state, `POST /auth/step-up/start` for a code, `POST /auth/step-up/verify` to
confirm). Refuse a sensitive action when the header is missing or older than
your window, with `403` and `{"code": "step_up_required", "max_age_seconds":
600, "step_up": "/auth/step-up"}`; the client confirms and repeats the request.
Core drops its cached introspection when a confirmation succeeds, so the repeat
carries the new time.

For an account the proof is the device's: signing in with a code sets it, then
its step-up key (a Keystore key behind the fingerprint or screen lock) or a code
to the account's phone, through Identity's `/accounts/step-up` (`GET` for the
state, `POST …/challenge` and `POST …/verify` with the key's signature, or
`POST …/code` then `…/verify` with the code). `RequireStepUp` points an account
there (`"step_up": "/accounts/step-up"`).

Trust it only with header
signatures verified (below) — reached directly, a caller could claim any time.

### `X-ApiCoreX-Schema` is yours alone

Set your `search_path` from this header and never construct a schema name
yourself. It is not the tenant's schema — it is *your* schema for that tenant,
`tenant_<slug>__<your plugin name>`, and every plugin proxied the same request
receives a different one.

Two things follow, and the second is the point:

- **Your tables are yours.** Your migrations run there; nothing else is in it.
- **Another plugin's tables are unreachable.** Not discouraged — unreachable.
  A deployment that has created the per-plugin database roles gives your
  connection no `USAGE` on any other schema, so a query naming one is refused by
  Postgres. There is no arrangement under which you read another plugin's tables;
  if you need its data, that is a contract it has to expose, or a sign the module
  boundary is in the wrong place.

Deriving the name yourself will appear to work in a single-plugin deployment and
break in the next one. Read the header.

### The caller's address is **not** in that trusted set

`X-ApiCoreX-*` headers are safe because Core strips them and writes them itself.
`X-Forwarded-For` is the opposite: Core cannot strip it — appending to it is how
an address reaches you at all — so what arrives is *whatever the caller sent*,
with the address Core's socket saw **appended on the right**.

    X-Forwarded-For: 1.2.3.4, 9.9.9.9, <what Core saw>
                     └─ the caller wrote these ─┘

Read the chain from the right, not the left, and count back only as many hops as
your deployment actually has in front of Core:

- **Rightmost entry** — written by Core. This is the caller, when nothing sits in
  front of Core.
- **One further left per proxy in front of Core** — a TLS terminator, an
  ingress. Deployment knowledge; make it configuration.
- **Chain shorter than that** — the request did not come through the proxies it
  should have. Fall back to the socket address; do not reach further left.

Most HTTP frameworks get this wrong by default, and quietly: several trust every
proxy and hand you the **leftmost** entry, which is the one furthest from you
and entirely the sender's to choose. Anything you count per address — an OTP, a
login attempt, a public form — is then counting a number the sender picks, with
no error and nothing in a log.

If a framework offers a trusted-proxy setting, the safe configuration is to
trust none of them, so its own accessor reports the socket, and to read the
chain yourself as above. Go plugins using `apicorex-plugin-go` get this from
`plugin.ClientIP(c)`; every other plugin has to do it itself.

**Simpler, where the signature is checked:** Core does that arithmetic itself
(it is told the number of proxies in front of it, `TRUSTED_PROXY_HOPS`, and
which peers may name the caller, `TRUSTED_PROXIES` — Cloudflare's
`CF-Connecting-IP` is read from those alone) and
sends the result in two signed headers:

| Header | Value |
|---|---|
| `X-ApiCoreX-Client-IP` | the caller's address, as Core read it |
| `X-ApiCoreX-Client-ASN` | the network (autonomous system number) announcing it; absent when Core has no ASN data or the address is in none |

Read them only from a request whose `X-ApiCoreX-Signature` you verified —
like every `X-ApiCoreX-*` header, they are Core's only then.
`apicorex-plugin-go`'s `ClientIP(c)` prefers the signed one, and `ClientASN(c)`
returns the network.

The network is for a lane that wants a limit across many addresses — an SMS
code sent to whoever asks, where a fraud ring rotates addresses inside one
hosting provider. Never limit ordinary traffic per network: one mobile
operator's ASN is millions of people.

Core itself limits **anonymous** requests per address (a flood guard,
generous, since an address is often a whole office or a carrier's NAT) and
wrong dashboard keys per address; signed-in traffic counts against plugin and
tenant limits. The numbers are on the dashboard (API keys → Address limits).

### Closing somebody's login — `X-ApiCoreX-Forget-User`

Core remembers for up to 30 seconds who a session belongs to. A plugin that has just had a person's login closed,
or a role taken away, puts their user ID in this header on its answer; Core drops what it remembers of them, so their
next request asks Identity again. The header is not passed on to the browser.

### Signed headers — `X-ApiCoreX-Signature`

Core strips a client's `X-ApiCoreX-*` headers, but that only protects requests
that pass through Core. Anything that can reach your port directly — another
container on the network, a port published by mistake — can send any tenant and
user it likes. So Core **signs** what it injects, and a plugin that checks the
signature can refuse everything else.

**Where it applies.** Every request Core proxies to a route in your manifest
carries the header, public routes included. Routes Core never proxies (your
`/internal/*` endpoints, `/_apicorex/*`) carry none; authenticate those by the
caller's key.

**The keys.** Ed25519. Core sends its public keys, and a mode, in the reply to
register and to every heartbeat:

```json
"header_signing": {
  "mode": "report",
  "keys": [{"kid": "a990e65e84fe6805", "public_key": "<32 bytes, base64url, no padding>"}]
}
```

Replace your whole key set with each reply: after a rotation Core advertises
the new key at once, keeps signing with the old one for 45 seconds, and stops
advertising the old one 45 seconds after that. A key you keep longer than Core
advertises it is a key that may have leaked.

**The header.**

    X-ApiCoreX-Signature: v1;kid=<kid>;ts=<unix seconds>;nonce=<base64url>;h=<names>;sig=<base64url>

`h` is the comma-separated, lower-cased, sorted list of the `X-ApiCoreX-*`
headers Core signed (never the signature itself). `sig` is the Ed25519
signature over these lines, each ending in `\n`:

    v1
    <kid>
    <ts>
    <nonce>
    <your plugin name, as in your manifest>
    <HTTP method>
    <request target exactly as on the request line: path and query, still percent-encoded>
    <name>:<value>      one line per name in h, in that order

A header value is as your HTTP parser hands it over (surrounding spaces and
tabs trimmed). A header named in `h` must be present exactly once.

**Checking it.** Refuse with `401` (in enforce mode) when:

- the header is missing, appears twice, or does not parse;
- `kid` is not among the keys from Core's last reply;
- `ts` is more than 60 seconds from your clock, either way;
- a name in `h` is missing or repeated on the request, or the signature does not verify;
- you have accepted this `nonce` before (keep them for two minutes).

Then **delete every `X-ApiCoreX-*` header not named in `h`**: it was added
after Core signed.

**Modes.** `report`: check, count and log, but serve — the rollout state, so a
plugin that cannot verify yet shows up on the dashboard instead of breaking.
`enforce`: refuse. The operator switches it on the dashboard (*API keys →
Header signing*), which also shows, per plugin, what it reported. A plugin may
be stricter than Core asks — never looser.

**Reporting.** Add this to your heartbeat so the dashboard can show it:

```json
"header_signing": {"mode": "enforce", "verified": 1234, "failed": 2, "last_failure": "bad signature"}
```

A plugin that sends nothing is shown as not verifying: enforce mode does not
protect it.

Go plugins using `apicorex-plugin-go` get all of this on `Handle`/`GET`/…/`Static`
routes; `APICOREX_HEADER_SIGNING=enforce` in a plugin's environment enforces
whatever Core asks.

### Internal routes — who may call them

Routes Core never proxies (`/internal/*`) are called directly, by Core or by
other plugins. Each such route should name who may call it, and check it:

- **Core** proves itself by the same signature, with audience = your plugin
  name, on a request that also carries `X-ApiCoreX-Content-SHA256` (hex sha256
  of the body, signed with the rest). Check the signature as above, then that
  the body hashes to it. Core does this for Identity's `/internal/introspect`
  and `/internal/resolve-domain`.
- **A plugin** presents `X-Plugin-Key`, a key that you hold for it in your
  `PLUGIN_KEYS` setting (`name=key` pairs, 16+ characters each) and it holds in
  a setting of its own. The key names the caller; refuse a caller the route does
  not list with `403`.
- **The shared `PLUGIN_API_KEY`** names nobody. Accept it only while Core's
  register/heartbeat reply says `"accept_shared_key": true` — the dashboard's
  switch (*API keys*) — so one switch retires it everywhere.

Report who called you on the heartbeat, so the dashboard can tell when the
shared key is no longer used:

```json
"internal_calls": {"core": 120, "schoolyze": 33, "shared": 0, "refused": 2}
```

`apicorex-plugin-go` does all of this with `InternalFrom(method, path, callers,
handler)` (`"core"`, plugin names, or `"*"` for any plugin with a key) and
`Caller(c)`.

---

### Browser security headers and the CSP nonce

Core sets the browser security headers on every response, its own and every
plugin's: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: strict-origin-when-cross-origin`, a `Permissions-Policy` that
turns off camera, microphone, geolocation, payment and USB, and
`Cross-Origin-Opener-Policy: same-origin-allow-popups`; on https,
`Strict-Transport-Security`. A plugin's own copies of these are dropped, as are
its `Access-Control-*` headers (CORS is Core's alone, see `CORS_ALLOWED_ORIGINS`).

Core also sends a nonce-based Content-Security-Policy:

```
default-src 'self'; script-src 'self' 'nonce-<n>' 'unsafe-eval';
style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:;
font-src 'self' data:; connect-src 'self'; media-src 'self' blob:;
object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none';
report-uri /_core/csp-report
```

The nonce is new on every request and reaches the plugin in
`X-ApiCoreX-CSP-Nonce` (covered by Core's signature). **Put it on every
`<script>` a page writes** — `<script nonce="…" src="/app.js">` and inline ones
alike. A script file from this origin works without it today, but give it one
anyway. Inline event handlers (`onclick="…"`) are never allowed: attach them from
a script. `'unsafe-eval'` is there for Alpine.js and htmx's `hx-on` until they
move to their CSP builds.

The policy starts as report-only: browsers report what it would have blocked
to `/_core/csp-report`, and the dashboard (API keys → Content-Security-Policy)
lists those reports and switches to enforce once none come in. A plugin may
send its own `Content-Security-Policy` as well, for example `sandbox` on an
uploaded SVG. It is kept, and since a browser enforces both policies, it can
only narrow Core's.

## Money — integer, smallest unit, always

**Store every amount as an integer in the currency's smallest unit.** Never a
float, never `NUMERIC`, never a decimal string that gets parsed on the way in.

In these deployments that unit is the **poisha** — 1 BDT = 100 poisha — and the
convention is to say so in the column name:

```sql
amount_poisha  BIGINT NOT NULL DEFAULT 0
total_poisha   BIGINT NOT NULL DEFAULT 0
salary_poisha  BIGINT NOT NULL DEFAULT 0
```

`BIGINT`, not `INTEGER`: a signed 32-bit column tops out around 21 million taka
once you are counting poisha, which an institution's yearly turnover reaches
without being remarkable.

Why this is a platform rule rather than each plugin's taste:

- **Floats do not hold money.** `0.1 + 0.2` is not `0.3`, and a fee ledger built
  on that produces drift that surfaces months later as a reconciliation nobody
  can close. The error is small, silent, and cumulative — the worst combination.
- **Two modules that disagree cannot be added up.** Once several modules collect
  and spend money, their totals have to reconcile against one ledger. A module
  storing taka-as-decimal and another storing poisha-as-integer will agree on
  every screen and disagree on the trial balance.
- **The name carries the unit.** `amount` alone invites the next person to write
  `500` meaning five hundred taka into a column holding poisha. `amount_poisha`
  makes that read wrong at the call site.

Round only when you display, and round in one place. If your module divides an
amount — splitting a fee across heads, prorating a month — decide explicitly
where the remaining poisha goes, and write it down next to the code. An
unallocated remainder is how a total stops matching its parts.

---

## Streaming, file upload/download, WebSocket

Core is a streaming reverse proxy, so none of this needs extra work:
- **File upload/download** — bodies stream through; Core does not buffer them (GB-scale is fine).
- **SSE** — send `Content-Type: text/event-stream` and flush, and Core flushes immediately.
- **WebSocket** — Core detects `Connection: Upgrade` and hijack-proxies it (full duplex).

---

## Full example — Python (Flask), NO SDK

```python
from flask import Flask, request, jsonify
import requests, threading, time

app = Flask(__name__)
CORE_URL = "http://localhost:8080"
BASE_URL = "http://localhost:6000"
API_KEY  = "identity-plugin-secret"   # = Core's PLUGIN_API_KEY
plugin_id = None

@app.get("/_apicorex/manifest")
def manifest():
    return jsonify({
        "name": "py-billing",
        "version": "1.0.0",
        "plugin_type": "internal",
        "routes": [
            {"method": "GET",  "path": "/invoices", "public": False},
            {"method": "POST", "path": "/invoices", "public": False},
        ],
        "public_paths": [],
        "migrations": [{
            "version": "20260101_001",
            "name": "create invoices",
            "up_sql":   "CREATE TABLE IF NOT EXISTS invoices (id SERIAL PRIMARY KEY, amount INT)",
            "down_sql": "DROP TABLE IF EXISTS invoices",
        }],
    })

@app.get("/_apicorex/health")
def health():
    return jsonify({"status": "ok"})

@app.get("/invoices")
def list_invoices():
    tenant = request.headers.get("X-ApiCoreX-Tenant-ID")
    user   = request.headers.get("X-ApiCoreX-User-ID")
    return jsonify({"tenant": tenant, "user": user, "invoices": []})

@app.post("/invoices")
def create_invoice():
    return jsonify({"created": True, "tenant": request.headers.get("X-ApiCoreX-Tenant-ID")})

def register():
    global plugin_id
    # retry until BOTH our server is up (Core can pull manifest) and Core is reachable
    for _ in range(15):
        try:
            r = requests.post(f"{CORE_URL}/_core/register",
                              json={"base_url": BASE_URL, "api_key": API_KEY})
            if r.status_code == 200:
                plugin_id = r.json()["plugin_id"]
                print("registered:", plugin_id)
                break
        except Exception:
            pass
        time.sleep(1)
    while plugin_id:
        time.sleep(15)
        try:
            requests.post(f"{CORE_URL}/_core/heartbeat", json={"plugin_id": plugin_id})
        except Exception:
            pass

threading.Thread(target=register, daemon=True).start()
app.run(port=6000)
```

`python app.py` registers with Core; `GET http://localhost:8080/invoices` (with a valid device token) is then proxied to the plugin with the tenant headers.

---

## Full example — Java (JDK built-in HttpServer), NO SDK

No framework (Spring/Quarkus) is needed — the JDK's `com.sun.net.httpserver.HttpServer` is enough. The JSON is written out as strings by hand, to keep this dependency-free.

```java
// Plugin.java — run: java Plugin.java   (JDK 11+, single-file source)
import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;

public class Plugin {
    static final String CORE_URL = "http://localhost:8080";
    static final String BASE_URL = "http://localhost:7000";
    static final String API_KEY  = "identity-plugin-secret"; // = Core's PLUGIN_API_KEY

    static final String MANIFEST = """
        {
          "name": "java-billing",
          "version": "1.0.0",
          "plugin_type": "internal",
          "routes": [
            {"method":"GET","path":"/invoices","public":false}
          ],
          "public_paths": [],
          "migrations": [
            {"version":"20260101_001","name":"create invoices",
             "up_sql":"CREATE TABLE IF NOT EXISTS invoices (id SERIAL PRIMARY KEY, amount INT)",
             "down_sql":"DROP TABLE IF EXISTS invoices"}
          ]
        }""";

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(7000), 0);

        server.createContext("/_apicorex/manifest", ex -> respond(ex, 200, MANIFEST));
        server.createContext("/_apicorex/health",   ex -> respond(ex, 200, "{\\"status\\":\\"ok\\"}"));

        // business route — read tenant context from injected headers
        server.createContext("/invoices", ex -> {
            String tenant = ex.getRequestHeaders().getFirst("X-ApiCoreX-Tenant-ID");
            String user   = ex.getRequestHeaders().getFirst("X-ApiCoreX-User-ID");
            respond(ex, 200, "{\\"tenant\\":\\"" + tenant + "\\",\\"user\\":\\"" + user + "\\",\\"invoices\\":[]}");
        });

        server.setExecutor(null);
        server.start();
        System.out.println("java-billing listening on :7000");

        new Thread(Plugin::register).start();
    }

    static void respond(HttpExchange ex, int code, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    // retry until our server is up AND Core is reachable
    static void register() {
        HttpClient client = HttpClient.newHttpClient();
        String body = "{\\"base_url\\":\\"" + BASE_URL + "\\",\\"api_key\\":\\"" + API_KEY + "\\"}";
        String pluginId = null;
        for (int i = 0; i < 15 && pluginId == null; i++) {
            try {
                HttpResponse<String> r = client.send(
                    HttpRequest.newBuilder(URI.create(CORE_URL + "/_core/register"))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                    HttpResponse.BodyHandlers.ofString());
                if (r.statusCode() == 200) {
                    pluginId = r.body(); // {"plugin_id":"..."}
                    System.out.println("registered: " + pluginId);
                }
            } catch (Exception ignored) {}
            if (pluginId == null) try { Thread.sleep(1000); } catch (InterruptedException ignored) {}
        }
    }
}
```

`java Plugin.java` registers with Core; `GET http://localhost:8080/invoices` (with a valid device token) is proxied to the Java plugin with the tenant headers.

> In production with Spring Boot or Quarkus this gets easier — use the framework's JSON serialization and HTTP client to serve the manifest and register. The contract is the same: `/_apicorex/manifest`, `/_apicorex/health`, `POST /_core/register`.

---

## Full example — Go (pure Gin, NO SDK)

There is no ApiCoreX SDK — just Gin and the stdlib. Same contract: manifest, health, register.

```go
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	coreURL = "http://localhost:8080"
	baseURL = "http://localhost:8081"
	apiKey  = "identity-plugin-secret" // = Core's PLUGIN_API_KEY
)

var manifest = gin.H{
	"name": "go-billing", "version": "1.0.0", "plugin_type": "internal",
	"routes": []gin.H{
		{"method": "GET", "path": "/invoices", "public": false},
	},
	"public_paths": []string{},
	"migrations": []gin.H{{
		"version": "20260101_001", "name": "create invoices",
		"up_sql":   "CREATE TABLE IF NOT EXISTS invoices (id SERIAL PRIMARY KEY, amount INT)",
		"down_sql": "DROP TABLE IF EXISTS invoices",
	}},
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	r := gin.New()
	r.GET("/_apicorex/manifest", func(c *gin.Context) { c.JSON(200, manifest) })
	r.GET("/_apicorex/health", func(c *gin.Context) { c.JSON(200, gin.H{"status": "ok"}) })

	// business route — read tenant context from injected headers
	r.GET("/invoices", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"tenant":   c.GetHeader("X-ApiCoreX-Tenant-ID"),
			"user":     c.GetHeader("X-ApiCoreX-User-ID"),
			"invoices": []any{},
		})
	})

	go register()
	srv := &http.Server{Addr: ":8081", Handler: r}
	go srv.ListenAndServe()
	<-ctx.Done()
	sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv.Shutdown(sc)
}

func register() {
	body, _ := json.Marshal(gin.H{"base_url": baseURL, "api_key": apiKey})
	for i := 0; i < 15; i++ {
		resp, err := http.Post(coreURL+"/_core/register", "application/json", bytes.NewReader(body))
		if err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			return
		}
		time.Sleep(time.Second)
	}
}
```

`go run main.go` registers with Core; `GET http://localhost:8080/invoices` (with a valid device token) is proxied with the tenant headers. Streaming, uploads and WebSockets work through plain Gin.

> **OpenAPI docs:** for a rich Scalar UI schema, put an OpenAPI 3 JSON document in the manifest's `openapi_spec` field. In Gin it can be generated from the routes with [oaswrap](https://github.com/oaswrap/spec) — see `apicorex-identity/internal/plugin/plugin.go`, which does exactly that. Optional: without it Scalar shows the route list only.

---

## Plugin install + migrations (multi-tenant)

Registering makes a plugin's routes live. Creating its tenant-scoped DB tables needs an **install**:

```
POST /plugins/install   (Identity plugin route, auth required)
{ "tenant_id": "t_acme", "plugin_name": "billing" }
```

Identity pulls your manifest from Core (`GET /_core/plugins/billing/manifest`), takes `migrations[]` and runs them in **your** schema for that tenant — `tenant_acme__billing`, created on first install. When a new tenant registers, the migrations of every installed plugin run automatically, each into its own schema.

Write your DDL unqualified (`CREATE TABLE students (...)`, not
`CREATE TABLE tenant_acme.students (...)`). Identity sets `search_path` for the
transaction; a schema name written into your SQL targets the wrong one.

### `tenant_schema` — do not set it

The manifest field `tenant_schema` selects which schema you are given. Omit it,
and you get your own, which is what every plugin wants. The only other value is
`"shared"`, which asks for the tenant's base schema; it exists for Identity,
which owns that schema and the tenant record naming it. A domain plugin setting
it is asking for exactly what the separation prevents.

**Uninstall** — controlled by the `drop_data` flag:
```
POST /plugins/uninstall   (auth required)
{ "tenant_id": "t_acme", "plugin_name": "billing", "drop_data": false }
```
- `drop_data: false` → removes the install record only; **the tenant's tables and data stay** (reinstalling brings the data back). For a temporary disable or a re-subscribe.
- `drop_data: true` → runs the plugin's `down_sql` (DROP TABLE) and **deletes the data permanently**. For tenant offboarding or a GDPR delete.

---

## Declaring permissions and roles

Identity's own permission vocabulary covers only what Identity governs — users,
branches, plugin installs, billing, tenant settings. The permissions of your
domain (`student:write`, `patient:read`, `sale:void`) belong to **your plugin**,
so you declare them in the manifest.

```json
{
  "name": "schoolyze",
  "permissions": [
    { "permission": "student:read",  "description": "View students", "resource_group": "Students" },
    { "permission": "student:write", "description": "Add or edit students", "resource_group": "Students" },
    { "permission": "fee:collect",   "description": "Collect fee payments", "resource_group": "Fees" }
  ],
  "roles": [
    { "slug": "teacher", "name": "Teacher",
      "permissions": ["student:read", "attendance:write"] },
    { "slug": "accountant", "name": "Accountant",
      "permissions": ["fee:*", "student:read"] }
  ]
}
```

How it works:

- Identity pulls your manifest from Core (after registration, and then
  periodically) and stores `permissions[]`. `GET /permissions` then merges
  Identity's built-in vocabulary with every registered plugin's declarations, so
  your permissions appear in the role editor's picker.
- `roles[]` are templates. In each tenant the plugin is installed for, they are
  seeded as **ordinary custom roles** the tenant can edit or delete. A slug the
  tenant already has is skipped: if an institution narrowed one of its own roles,
  a reinstall or a redeploy will not undo that.

Why the manifest rather than Identity's code: one Identity binary serves every
product. A school deployment offers school permissions, a clinic deployment
clinic ones — no build tags, no per-deployment config to keep in sync. A
permission lives next to the code that enforces it.

**Keep in mind:**

- Wildcards are not allowed in `permissions[]` (`student:*`) — the picker holds
  concrete permissions. Wildcards *are* allowed in `roles[].permissions`.
- Declaring is **not** enforcing. To enforce, set the route's `permission` field
  (Core returns 403 at the gateway) and re-check in the handler with
  `HasPermission`.
- Removing a permission from the manifest removes it from the picker, but does
  not break the access of anyone who already holds it, nor a tenant's seeded
  roles.

Go plugins carrying the `internal/plugin` runtime have helpers:

```go
p.DeclarePermissions(
    plugin.DeclaredPermission{Permission: "student:read", Description: "View students"},
    plugin.DeclaredPermission{Permission: "fee:collect", ResourceGroup: "Fees"},
)
p.DeclareRoles(plugin.DeclaredRole{
    Slug: "teacher", Name: "Teacher",
    Permissions: []string{"student:read", "attendance:write"},
})
```

In any other language, just add the two fields to the manifest JSON.

---

## Declaring modules (features) — so they can be sold in a plan

A permission answers *may this user act*. A feature answers *does this
institution have the module at all*. Two different things, and keeping them
apart is **mandatory**:

| | Permission | Feature (module) |
|---|---|---|
| Asks | may this **user** act? | does this **institution** have it? |
| Scope | per user | per tenant |
| Decided in | the tenant's own role editor | the Identity console (platform admin) |
| Decided by | the institution's own owner | you (sales / plan) |
| Enforced by | Core gateway **and** plugin | **plugin only** |
| Absent means | "ask your administrator" | "not in your plan" |

What you lose by merging them: "this school never bought the fees module" and
"this accountant may not collect money" are completely different situations,
fixed by different people, and need different words on screen.

### 1. Declare in the manifest

```json
{
  "name": "billing",
  "features": [
    { "key": "invoicing",  "label": "Invoicing",  "group": "Finance" },
    { "key": "reports",    "label": "Reports",    "group": "Finance" },
    { "key": "sms_alerts", "label": "SMS alerts", "group": "Comms",
      "default_enabled": false }
  ]
}
```

| Field | Meaning |
|---|---|
| `key` | Your plugin's own key. Another plugin may use the same one — Identity qualifies every key as `plugin:key` |
| `label` | What the console shows. A human sits down to build a price list; `sms_alerts` is not something to put in front of them |
| `group` | Display grouping in the console (`Finance`, `Academics`) |
| `default_enabled` | What applies **while no plan lists this feature**. **Omitted = true** |

`default_enabled` defaulting to true is deliberate: declaring features must not
change anything for institutions already running. Set it `false` only for
modules that cost real money per use (SMS, payment gateway fees).

### 2. Enforce on your routes

**Core does not enforce features** — unlike permissions. Enforcing them there
would mean telling Core which routes belong to which module, and that is exactly
the domain knowledge this architecture keeps out of Core. So this part is
**yours**.

**Go plugins that carry the runtime copy:** copy `internal/plugin/feature.go`
from schoolyze-server — it has `DeclaredFeature`, `DeclareFeatures`,
`HasFeature` and `RequireFeature`. But **that file alone is not enough**; two
small changes in `plugin.go` go with it:

```go
// 1) a field on the Plugin struct
type Plugin struct {
    // ...
    declaredFeatures []DeclaredFeature
}

// 2) emit it in buildManifest() — an empty slice, never nil, because Identity
//    decodes it as an array
declaredFeatures := p.declaredFeatures
if declaredFeatures == nil {
    declaredFeatures = []DeclaredFeature{}
}
return map[string]any{
    // ...
    "features": declaredFeatures,
}
```

Then use it:

```go
p.DeclareFeatures(
    plugin.DeclaredFeature{Key: "invoicing", Label: "Invoicing", Group: "Finance"},
)

// inside a handler
if !p.HasFeature(c, "invoicing") { /* 404 */ }

// or as middleware, so one module's routes are guarded in one place
inv := r.Group("/invoices", p.RequireFeature("invoicing"))
```

In any other language, read the header and qualify with your own plugin name:

```python
def has_feature(req, key):
    feats = req.headers.get("X-ApiCoreX-Features", "").split(",")
    return f"{PLUGIN_NAME}:{key}" in feats   # without qualifying, another
                                             # plugin's module reads as yours
```

**Hiding a menu entry is not enforcement.** Removing an item from the UI stops
nobody from typing the URL. Do both: filter the menu (a courtesy) and guard the
routes (the actual enforcement).

### 3. Status codes

- **JSON API → `404`.** A module an institution does not have should look like it
  does not exist. A `403` tells anyone probing exactly which modules sit behind
  the door.
- **Your own panel UI → a page** saying the module is not part of their plan and
  who to contact. These are the institution's own staff; told "not found" they
  will report a broken link to support.

### When a feature actually becomes gated — misread this and you will get it wrong

Identity resolves in this order:

```
1. does the tenant have an override?      → use it
2. otherwise, does ANY plan list this feature?
      yes → is it in this tenant's own live plan?
3. otherwise                              → the plugin's declared default
```

Step 2 is the important one: **a feature is not gated at all until some plan
lists it** — until then the declared default applies. Which means:

- Declaring features and deploying today **changes nothing**. Every institution
  sees exactly what it saw before.
- A deployment with no billing (a school on its own server) keeps working.
- Gating begins when you add the module to a plan in the console.

Without that condition, the day you turned this on every module would switch off
for every tenant — because no plan lists anything yet.

### Who configures it

**Platform admins only**, from the Identity console:

- `Plans → [plan] → Modules` — what the plan includes (the price list)
- `Tenants → [tenant] → Modules` — what this institution actually sees **and
  why** (plan / override / default). Set an exception here when you need one (a
  pilot, a concession), with a reason.

An institution cannot edit its own entitlements — if it could, the price list
would mean nothing.

A toggle takes about **30 seconds** to take effect: Core caches the introspection
result. That is the cache, not a bug.

### Turning a feature off ≠ deleting data

Switching a module off hides the screens and touches nothing in the database.
Switch it back on and everything is where it was. Preserve this property —
turning a module off is a reversible commercial decision, not a destructive
operation.

### Checklist for a new plugin

- [ ] Add `features[]` to the manifest (`key`, `label`, `group`)
- [ ] `default_enabled: false` for metered modules (SMS, gateway fees)
- [ ] Leave `default_enabled` off everything else (= true), so running
      deployments do not break
- [ ] Go: copy `internal/plugin/feature.go` from schoolyze-server **and** add the
      `declaredFeatures` field plus the `"features"` manifest key in `plugin.go`
- [ ] Qualify keys with your own plugin name — otherwise you read another
      plugin's modules as your own
- [ ] Guard every module's routes (the menu filter is separate, and is not
      enforcement)
- [ ] Do **not** declare the product's **core** — the parts without which the
      product does not work (student list, dashboard, settings). Making those
      sellable only creates a way to sell something nobody can use
- [ ] Keep the keys in **one place** (constants); a typo otherwise loses a screen

### Two silent mistakes — catch them with tests

Neither of these shows up anywhere at runtime:

1. **A guard naming a key nobody declared** → that screen is closed for **every
   institution, forever**. Nothing is logged.
2. **A declared key nothing enforces** → the console offers it as a sellable
   module, and selling it does nothing.

So keep the keys in one place, and write a test that holds the "declared" and
"enforced" lists against each other. Reference:
`schoolyze-server/cmd/schoolyze/features_test.go`.

### Reference implementation

| What | Where |
|---|---|
| Runtime helper (copy this) | `schoolyze-server/internal/plugin/feature.go` |
| Declaration | `schoolyze-server/cmd/schoolyze/features.go` |
| Panel guard + menu filter | `schoolyze-server/internal/web/features.go` |
| Identity's resolution logic | `apicorex-identity/internal/features/` |
| Identity's design doc | `apicorex-identity/docs/feature-packaging-design.md` |

---

## Checklist

- [ ] HTTP server running
- [ ] `GET /_apicorex/manifest` → valid JSON (name, routes)
- [ ] `GET /_apicorex/health` → `{"status":"ok"}`
- [ ] `POST /_core/register` at boot (with the right `api_key`)
- [ ] (optional) heartbeat loop
- [ ] Routes match the manifest's `routes[]`
- [ ] Tenant context read from the `X-ApiCoreX-*` headers — including
      `X-ApiCoreX-Schema`, which is **your** schema, not the tenant's
- [ ] Every amount an integer in the smallest currency unit (`*_poisha BIGINT`)
- [ ] (optional) `openapi_spec` → full docs in the Scalar UI
- [ ] (optional) declare `permissions[]` + `roles[]` → they appear in the role editor
- [ ] (optional) declare `features[]` → sellable in a plan; **do not forget the
      route guards**, or declaring them means nothing
```
