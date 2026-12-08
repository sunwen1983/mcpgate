# mcpgate Cloud — Dashboards + Alerting Spec (M1 follow-up)

Status: **approved with owner-delegated decisions** (written 2026-12-07, decisions recorded 2026-12-07 by Mila under the owner's "你自己判断" delegation). Planning only — no code, test, or config has been changed. §8 records the decision and one-line reason for each open question.

Builds on: Cloud M1 spec (`mcpgate-cloud-m1-spec.md`, approved 2026-12-02, decisions
2026-12-03) and Cloud M1 Slices 1–4 as merged on `main` at `463d56f`. This spec
**extends** what shipped. It does not redesign the store, the gateway's tenant mode,
or the control plane.

---

## 0. What exists today (audit of `463d56f`)

Everything below was checked by reading the code at `463d56f`. Items I could not check
are marked **UNVERIFIED**.

| Area | What exists | Where |
|---|---|---|
| Store | `cloud.Store` interface; SQLite (`modernc.org/sqlite`, pure Go, WAL, `busy_timeout=5000`, `MaxOpenConns=1` per process) and `MemStore` fake. Schema is applied with `CREATE TABLE IF NOT EXISTS` at `Open`. There is **no migration framework**. | `internal/cloud/store.go`, `sqlite.go`, `memstore.go` |
| Tables | `users`, `api_keys` (SHA-256 `key_hash`, `key_prefix`, `rate_rps` 10, `rate_burst` 20, `last_used_at`, `revoked_at`), `servers` (`*_enc` BLOBs, AES-256-GCM), `usage_daily(user_id, server_id, day, calls, list_calls, errors, total_ms)`, `sessions(id, user_id, expires_at)` | `sqlite.go` `schema` |
| Limits | `FreeTierMonthlyQuota=10000`, `MaxServersPerUser=5`, `MaxKeysPerUser=3`, `UsageRetentionDays=90` | `store.go`, `keys.go` |
| Gateway tenant mode | `POST /mcp/{user}/{server}`. Rejection order: 401 (unknown or revoked key), 404 (unknown user/server), 403 (key belongs to another user), 429 `-32002` "quota exceeded", 429 `-32002` "rate limit exceeded" (per key **id**). Then 503 when the breaker is open, 502 on a backend transport error. | `internal/gateway/gateway.go` ~L1041–1125, ~L1203–1301 |
| Usage recorder | Counts in memory per `(user, server, UTC day)`; flushes every 10s or 1,000 calls; quota answered from memory (`base + sinceSync`). `errors` = JSON-RPC error responses **plus** backend transport errors (502). Breaker-open 503s and all pre-body rejections (401/403/404/429) are **not** recorded. | `internal/gateway/usage.go`, `gateway.go` L1237–1371 |
| Tenant backend health | Breaker per tenant backend: 5 consecutive failures, 30s cooldown. **No active health checks** and no caching for tenant servers. The breaker state is only in the gateway process's memory. | `internal/gateway/cloud.go` L43–50, L326–335 |
| Prometheus | `/metrics` is operator-key-only in cloud mode (`MGK_OPERATOR_KEY`, constant-time compare; empty key = closed to everyone). Labels are the **server name only**, with no user id (D3). Same-named servers in different tenants **share** one `mcpgate_breaker_state{backend}` series. `mcpgate_rate_limit_rejections_total{key_name}` is labeled with the tenant **key id** in cloud mode. | `internal/metrics/metrics.go`, `cloud.go` L225–237, `gateway.go` L1113 |
| `/readyz` | In cloud mode it is an aggregate: `tenant_backends` count, empty per-backend maps, 503 when no tenant backend can serve. | `gateway.go` `handleReady` |
| Control plane | `cmd/cloud` on `:8081`. GitHub OAuth (scope `read:user`). Session cookie `mgk_session` (7d TTL). Server-rendered `GET /` and `GET /dashboard`. JSON `GET/POST/PUT/DELETE /api/v1/servers[...]`, `/api/v1/keys[...]` (create/roll/revoke), `GET /api/v1/usage?server=&days=1..90`. After writes it pokes the gateway at localhost `POST /admin/tenants/reload` (header `X-Tenant-Reload-Secret`). | `cmd/cloud/server.go`, `api.go`, `dashboard.go`, `main.go` |
| Control-plane operator auth | **None.** `cmd/cloud` does not read `MGK_OPERATOR_KEY` and has no operator routes. | `cmd/cloud/main.go` |
| Usage read path | `computeUsage` calls `UsageDay` once per server per day: up to 5 servers × (30 + 31) days ≈ 300 single-row queries per dashboard load. | `api.go` L486–574 |
| Retention | `PruneUsage` exists, but **nothing calls it** (grep at `463d56f`). The 90-day retention decision is not enforced yet. | `store.go` L152–154 |
| Deploy | No `fly.toml` in the repo. M1 Slice 5 (fly deploy) is **paused**. Whether `:8081` and `:8080` will be publicly mapped is **UNVERIFIED** until M1 Slice 5 exists. | repo root |
| Docs | `docs/configuration.md` documents only the OSS YAML. No `MGK_*` env vars are documented. | `docs/configuration.md` |

What is missing (this spec's scope):
- Tenant view: quota position, reset date, per-server breakdown, per-key usage, backend health.
- Operator view: everything, since none exists in the control plane.
- Alerting: none exists at all.

---

## 1. Goals and non-goals

### 1.1 Constraint tags

Every design decision below carries one or more of these tags. Each tag names the M1
constraint the decision follows:

- **[FREE]**: free tier only. 10,000 `tools/call`/user/month, 5 servers/user, 3 keys/user, 10 rps (burst 20) per key. No billing, no paid tier.
- **[SQLITE]**: SQLite is the only datastore. It is one file on one volume, shared by two processes, each holding a single connection. No Redis, Postgres, or TSDB.
- **[ONE-MACHINE]**: one fly.io Machine runs the gateway, the control plane, and the echo backend. No HA, no second Machine, no leader election.
- **[NO-PAID]**: no paid services. No PagerDuty/Opsgenie, no paid SMTP, no hosted Grafana/Prometheus, no paid fly resources.
- **[NO-DEPS]**: no new runtime dependencies (`go.mod` unchanged) unless justified. This spec needs none.

### 1.2 Goals

1. **G1:** A tenant sees, on the existing dashboard: monthly usage vs the 10k quota, remaining calls, the quota reset date, per-server calls/errors/latency, per-key usage, and whether each server is currently healthy. **[FREE] [SQLITE]**
2. **G2:** The operator sees: all tenants, quota exhaustion, tenant backend health in aggregate, gateway error rates, key abuse signals, and alert history. None of it exposes key plaintext, backend credentials, or session tokens (M1 user story 5). **[SQLITE] [ONE-MACHINE]**
3. **G3:** Alerts for: quota 80% and 100%, backend down/unhealthy, elevated 5xx rate, key abuse. Evaluation state lives in SQLite, so a restart does not re-notify. **[SQLITE] [ONE-MACHINE]**
4. **G4:** Delivery works without any paid service. Alerts always appear in the dashboard, and an optional signed webhook can deliver them. Slack and Discord incoming webhooks are free targets. **[NO-PAID] [NO-DEPS]**
5. **G5:** Every slice is independently testable with the existing seams (`MemStore`, fake clock `Options.Now`, `httptest`, fake backends). **[NO-DEPS]**

### 1.3 Non-goals (explicitly not in this spec)

- **Email delivery.** The M1 spec lists "email/notifications" as out of scope. GitHub OAuth asks for `read:user` only, so the store has no verified email. Sending mail needs an SMTP provider (paid, or a third-party free tier = new external dependency). See §4.4 and OQ-3. **[NO-PAID]**
- A JavaScript chart library or frontend framework. Charts are server-rendered HTML/CSS bars, matching M1 "no frontend framework". **[NO-DEPS]**
- Grafana, a hosted Prometheus, or any external TSDB. `/metrics` stays scrape-ready for later. **[NO-PAID]**
- User-defined alert rules or thresholds. M1 rules are fixed in code (§4.1). **[FREE]**
- Active health probing of tenant backends. This is passive breaker-based only by default (OQ-6). **[FREE] [ONE-MACHINE]**
- Self-monitoring of a dead Machine. If the Machine is down, nothing on it can alert (§4.7, OQ-9). **[ONE-MACHINE]**
- Per-user Prometheus labels. D3 stands: no unbounded cardinality. **[ONE-MACHINE]**
- Billing, paid tiers, quota changes. Quota numbers are unchanged. **[FREE]**
- Any change to the 401→404→403→429 rejection order or its status codes.

---

## 2. Tenant dashboard

### 2.1 What a tenant sees

The page stays at server-rendered `GET /dashboard`, extending the existing `dashboardTmpl`.
Sections are listed top to bottom; **new** marks additions.

1. **Alert banner (new).** Shows only while the tenant has alerts in state `firing` (§4). Examples: "You have used 8,214 / 10,000 tool calls (82%) this month. Quota resets 2027-01-01 00:00 UTC." or "Server `github` is unavailable: its circuit breaker is open (5 consecutive upstream failures)." Each banner has a "Dismiss" button that acknowledges the alert (§2.2 E5).
2. **Quota card (extends the existing "This Month" card):**
   - `used / quota`, `remaining`, `percent_used` as a CSS width bar (no JS). Bar colour: < 80% neutral, ≥ 80% warning, ≥ 100% exhausted.
   - **Reset date:** first day of next calendar month, 00:00 UTC. This matches the recorder's UTC month (`usage.go`) and `QuotaForUser`. It is shown in UTC with an explicit "UTC" suffix (OQ-12).
   - **Freshness note:** "Counts update within ~10 seconds." The flush window is 10s / 1,000 calls (D3).
   - **Exhausted state:** "Calls to all your servers return HTTP 429 (`-32002 quota exceeded`) until the reset date. This includes `tools/list`." The gateway gates every method while over quota (`gateway.go` L1069–1078).
3. **Per-server usage table (new):** one row per registered server. Columns: name, today calls, month calls, month errors, error % (errors/calls), avg latency (`total_ms / (calls + list_calls)`), month `tools/list` calls (unmetered), share of quota used (%). The source is `usage_daily` only. **[SQLITE]**
4. **Daily trend (new):** last 30 days as a server-rendered bar row (one `<div>` per day, height ∝ calls). Data comes from the existing `days[]` in `/api/v1/usage`, so there is no new query.
5. **Servers table (extends existing):** adds a **Health** column with `healthy` / `degraded` (half-open) / `down` (open) / `unknown` (the gateway is unreachable or the server has seen no traffic), plus `last success` / `last failure` times. Source is §2.2 E4.
6. **API keys table (extends existing):** adds today calls, month calls, month rate-limited count, month wrong-tenant (403) count, and keeps "last used". The source is the new `key_usage_daily` (§5).
7. **Alerts section (new):** the last 30 days of this tenant's alerts (rule, subject, fired, resolved, delivered y/n), plus a webhook settings form (§4.4).
8. Footer: existing SQLite disclosure, unchanged.

Polling/refresh: none. The page re-renders on reload, the same as today. **[NO-DEPS]**

### 2.2 Endpoints and fields

All tenant endpoints use the existing `requireAPISession` (session cookie → 401 JSON) and
are scoped to `user.ID` from the session. None accepts a user id parameter.

**E1. `GET /api/v1/usage`: add fields to `month` (backwards compatible, additive only)**

Existing fields are unchanged (`month, calls, list_calls, errors, total_ms, quota, used`).
Add:

| Field | Type | Definition |
|---|---|---|
| `month.remaining` | int64 | `max(0, quota - used)` |
| `month.percent_used` | float64 | `used / quota * 100`, rounded to 1 decimal, not capped (it can exceed 100 within the flush window) |
| `month.status` | string | `"ok"` (< 80%), `"warning"` (≥ 80%, < 100%), `"exhausted"` (≥ 100%) |
| `month.reset_at` | RFC3339 string | first instant of next UTC month, e.g. `2027-01-01T00:00:00Z` |
| `as_of` | RFC3339 string | the control plane's `now()` at computation. The data may lag by up to the flush window. |

Thresholds 80/100 come from constants `QuotaWarnPercent = 80` and
`QuotaExhaustedPercent = 100` in `internal/cloud` (new). The dashboard and the alert
rules share them, so the two cannot drift. **[FREE]**

**E2. `GET /api/v1/usage/servers` (new)**

Query: `?month=YYYY-MM` (optional; default current UTC month; must be within retention).
Response:
```json
{
  "month": "2026-12",
  "servers": [
    {"server_id": "s_…", "name": "github", "today_calls": 12, "calls": 812,
     "list_calls": 40, "errors": 3, "total_ms": 91234, "quota_share_percent": 8.1}
  ],
  "unattributed": {"calls": 0, "list_calls": 0, "errors": 0, "total_ms": 0}
}
```
`unattributed` holds `usage_daily` rows whose `server_id` no longer exists (the server
was deleted). `QuotaForUser` still counts them, so they must still add up to `used`.
Acceptance: `sum(servers[].calls) + unattributed.calls == month used` from
`QuotaForUser`.

Store addition (read-only, no schema change): `UsageByServer(ctx, userID, from, to
time.Time) ([]UsageRow, error)`. It is a single `SELECT server_id, SUM(...) ...
WHERE user_id=? AND day BETWEEN ? AND ? GROUP BY server_id` and uses the existing
`idx_usage_user_day`. **[SQLITE]**

Optional follow-up (Slice D2): `UsageRange(ctx, userID, serverID, from, to)` returning
per-day rows, so `computeUsage` drops from ~300 queries to ≤ 2. Behaviour must stay
byte-identical; the existing `/api/v1/usage` tests are the guard.

**E3. `GET /api/v1/usage/keys` (new)**

Query: `?month=YYYY-MM` (optional). Response:
```json
{"month": "2026-12",
 "keys": [{"key_id": "k_…", "name": "claude-desktop", "key_prefix": "mgk_ab12",
           "revoked": false, "today_calls": 5, "calls": 410, "list_calls": 22,
           "errors": 1, "rate_limited": 0, "wrong_tenant": 0,
           "last_used_at": "…"}]}
```
The source is `key_usage_daily` (§5.1), joined in Go with `KeysForUser`, so revoked keys
appear with their history. Never included: `key_hash` or plaintext. **[SQLITE]**

Note: the gateway does **not** attribute usage to keys today. E3 needs a gateway change
(Slice D5). `wrong_tenant` counts 403s caused by **this tenant's key** probing another
tenant's server, so it is attributed to the key owner, not the target.

**E4. `GET /api/v1/servers`: add a `health` object per server (additive)**

```json
"health": {"state": "healthy|degraded|down|unknown", "breaker": "closed|half-open|open",
           "requests_5m": 40, "errors_5xx_5m": 2, "last_success_at": "…",
           "last_failure_at": "…", "as_of": "…"}
```
Source: the gateway's in-memory health snapshot, read over localhost (§3.3, decision
DA-2). If the gateway is unreachable within 1s, then `state = "unknown"` and the rest
of the object is omitted. The endpoint still returns 200 with the server list.
**[ONE-MACHINE]**

**E5. `GET /api/v1/alerts` (new)**: `?state=firing|all` (default `all`), last 30 days,
newest first, max 100. The response lists `alert_state` rows for `user_id = session
user` and `scope = 'tenant'` only (§5.2). Fields: `id, rule, subject, subject_label,
state, value, threshold, first_fired_at, last_fired_at, resolved_at, acked_at,
notified` (bool).

**E6. `POST /api/v1/alerts/{id}/ack` (new)**: sets `acked_at`, which hides the banner.
It does **not** suppress future firings of a new period or episode. 404 if the alert is
not this user's. 409 if already acked.

**E7. Webhook channel (new; one per tenant [FREE]):**
- `GET /api/v1/alert-channel`: `{"configured": bool, "kind": "webhook", "format": "json|slack|discord", "url_host": "hooks.slack.com", "enabled": bool, "last_success_at", "last_failure_at", "consecutive_failures"}`. It never returns the URL or the secret.
- `PUT /api/v1/alert-channel`: body `{"url", "format", "enabled"}`. It validates with `cloud.ValidateUpstreamURL(..., allowLoopback=false)`, the same SSRF guard as server registration, and requires `https`. It returns a signing secret **once** (`whsec_` + 32 random chars) when the channel is created or when `"rotate_secret": true` is sent.
- `DELETE /api/v1/alert-channel`.
- `POST /api/v1/alert-channel/test`: sends one synthetic `test` event synchronously (5s timeout) and returns `{"delivered": bool, "http_status": int, "error_class": "…"}`. It is rate-limited to 5 per user per hour with the existing `ipRateLimiter`-style limiter, keyed by user id, to prevent outbound-request abuse. **[NO-PAID] [ONE-MACHINE]**

**E8. Dashboard template data:** `handleDashboard` passes `UsageServers`, `UsageKeys`,
`Health` (map server_id → health), `Alerts` (firing, unacked), and `Channel` to the
template. HTML stays server-rendered. Only the existing small inline JS calls the JSON
endpoints for mutations (ack, channel save/test), matching the M1 pattern.

---

## 3. Operator dashboard

### 3.1 What the operator sees

Everything in this section is **operator-only** (§6).

| Panel | Contents | Source |
|---|---|---|
| Summary | total users, users active today / this month, total `tools/call` today / month, users ≥ 80%, users ≥ 100%, tenant backends loaded, breakers open now, gateway snapshot age | SQLite aggregates + gateway health snapshot |
| Tenants table | user id, GitHub login, created, plan, #servers, #active keys, month used, % quota, status (ok/warning/exhausted), last activity (max `last_used_at`), firing alerts count. Sortable by month used (server-side `?sort=`). Paginated 50/page. | `users`, `api_keys`, `servers`, `usage_daily` |
| Quota exhaustion | users at ≥ 80% this month, with projected exhaustion date (linear: `used / days_elapsed`) | `usage_daily` |
| Backend health | tenant servers whose state is `down` / `degraded`, with user id, server name, **upstream host only** (OQ-10), breaker state, 5xx in the last 5m, last success. Counts by state. The demo-echo backend row is pinned at the top. | gateway health snapshot (DA-2) |
| Error rates | global 5xx ratio over the last 5m and 1h (gateway-wide), top 10 servers by 5xx count in the last 5m, month error % per tenant from `usage_daily` | gateway snapshot + `usage_daily` |
| Key abuse | keys with rate-limited ≥ threshold today, keys with wrong-tenant 403s today, by user | `key_usage_daily` |
| Alerts | all alerts (tenant + operator scope), last 30 days, delivery status, channel failures | `alert_state`, `alert_deliveries` |
| Retention | `usage_daily` / `key_usage_daily` oldest day, last prune run, rows pruned | `job_runs` (§5.5) |

Never shown to the operator: key hashes, key plaintext, backend tokens/credentials,
server `headers` values, full webhook URLs (host only), session ids. **[SQLITE]**
(M1 story 5.)

### 3.2 HTML vs JSON

Decision DA-1 (proposed): **server-rendered HTML page + a JSON API, both on the control
plane**.
- `GET /operator`: a server-rendered HTML template (`operatorTmpl`) built from the same handlers' data. No JS framework. **[NO-DEPS]**
- `GET /api/v1/operator/summary`, `GET /api/v1/operator/tenants?sort=&page=`, `GET /api/v1/operator/tenants/{user_id}` (that tenant's servers without credentials, keys without hashes, month usage, alerts), `GET /api/v1/operator/health`, `GET /api/v1/operator/alerts?scope=&state=`, `GET /api/v1/operator/abuse`. These are JSON, for curl and scripts.
- Optional operator actions are **not** in this spec. Manual abuse response (revoke user) stays a DB-level operator task per M1 decision 6. Listed as OQ-13.

Rationale: the control plane already owns SQLite reads, sessions, and templates. The
gateway (`:8080`) stays focused on the request path. One fewer surface on the hot
process. **[ONE-MACHINE]**

### 3.3 Where live health comes from (DA-2, proposed)

Breaker state lives only in gateway memory (`backendState.breaker`). Prometheus
`mcpgate_breaker_state{backend}` cannot be used per tenant, because same-named servers
across tenants share one series (`cloud.go` L225–237). Options:

| Option | How | Pros | Cons |
|---|---|---|---|
| **A (proposed): localhost pull** | New gateway endpoint `GET /admin/tenants/health`. Loopback-only + `X-Tenant-Reload-Secret`, exactly the `handleTenantReload` pattern. Returns per-`server_id` breaker state and 5-minute rolling counters held in gateway memory. The control plane calls it at render time and from the evaluator. | No SQLite writes on the gateway side; no new secret; reuses a proven auth pattern; gateway request path unchanged except for in-memory counters | Health is lost on gateway restart (acceptable: breakers also reset); couples the two processes over localhost **[ONE-MACHINE]** |
| B: gateway writes `server_health` rows to SQLite every flush | Piggyback on the 10s usage flush | Control plane reads one store; survives restart | Up to 5 writes × servers every 10s on a single-connection WAL DB that both processes share; write amplification grows with tenants **[SQLITE]** |
| C: control plane scrapes `/metrics` | Parse Prometheus text | No gateway change | Not per tenant (shared series); would need user labels, which violates D3 |

Option A requires the gateway to keep, per tenant backend: `breaker.State()` (exists),
`lastSuccessAt`, `lastFailureAt`, and a 5×1-minute ring of `{requests, errors5xx,
rejectedOpen}`. "5xx" here means responses the gateway sent with status ≥ 500 for that
server: 502 backend error and 503 breaker open/unhealthy. JSON-RPC errors (HTTP 200)
are **not** 5xx. Response shape:
```json
{"as_of": "…", "tenant_backends": 12,
 "servers": [{"user_id": "u_…", "server_id": "s_…", "server": "github",
              "breaker": "open", "requests_5m": 30, "errors_5xx_5m": 30,
              "last_success_at": "…", "last_failure_at": "…"}]}
```
It contains no URLs, no headers, no credentials. It is never mounted publicly: loopback
source required (403 otherwise), even with the right secret.

### 3.4 New Prometheus metrics (gateway `/metrics`, operator-key-only, unchanged auth)

All have bounded labels and no user id (D3). **[ONE-MACHINE]**

| Metric | Type | Labels | Why |
|---|---|---|---|
| `mcpgate_cloud_requests_rejected_total` | counter | `reason` ∈ {`unauthorized`, `unknown_backend`, `wrong_tenant`, `quota_exceeded`} | The pre-body rejections in tenant mode are logged but not counted today. Rate limits are already counted in `mcpgate_rate_limit_rejections_total`. |
| `mcpgate_cloud_tenant_backends` | gauge | — | Mirrors `/readyz`'s `tenant_backends` |
| `mcpgate_cloud_tenant_breakers` | gauge | `state` ∈ {`closed`,`half_open`,`open`} | Per-tenant breaker counts. `mcpgate_breaker_state{backend}` is ambiguous across tenants. |
| `mcpgate_cloud_usage_flush_total` | counter | `result` ∈ {`ok`,`error`} | Flush failures are only logged today |
| `mcpgate_cloud_usage_pending_calls` | gauge | — | Buffered unflushed `tools/call` |
| `mcpgate_cloud_tenant_refresh_total` | counter | `trigger` ∈ {`poke`,`poll`,`startup`}, `result` ∈ {`ok`,`error`} | Refresh failures are only logged today |

Not added: anything per user, per server id, or per key id. Known existing risk, not
changed here: `mcpgate_rate_limit_rejections_total{key_name}` gets one series per tenant
key **id** (≤ 3 live keys/user, but revoked keys keep their series until restart). This
is listed as OQ-14.

The control plane gets **no** `/metrics` in this spec. Alert and delivery counts are
read from SQLite by the operator dashboard. This avoids a second operator-protected
scrape surface (OQ-15). **[NO-DEPS]**

---

## 4. Alerting

### 4.1 Rules (fixed in code for M1)

Thresholds below are **proposed defaults** (OQ-5). Each rule has a stable id. Each alert
instance is keyed by `(rule, user_id, subject, period)`.

| Rule id | Scope | Subject | Condition (fires) | Resolves | Period / dedup key | Re-notify |
|---|---|---|---|---|---|---|
| `quota_80` | tenant + operator digest | user | `used ≥ 8,000` (80% of `FreeTierMonthlyQuota`) in the current UTC month | never within the period (it is a one-shot) | `YYYY-MM` | never in the same month |
| `quota_100` | tenant + operator | user | `used ≥ 10,000` | never within the period | `YYYY-MM` | never in the same month. If `quota_100` fires before `quota_80` was notified, `quota_80` is recorded as `suppressed` (no second message). |
| `backend_down` | tenant | server_id | breaker `open` in **2 consecutive** evaluations (≥ 60s; breaker cooldown is 30s) | breaker `closed` in 2 consecutive evaluations | episode (new row per fire→resolve cycle) | every 6h while firing |
| `backend_degraded` | tenant (dashboard only, no webhook by default) | server_id | breaker `half-open`, or `errors_5xx_5m / requests_5m ≥ 50%` with `requests_5m ≥ 10` | condition false for 2 consecutive evaluations | episode | never (dashboard only) |
| `server_5xx_rate` | tenant | server_id | `errors_5xx_5m / requests_5m ≥ 25%` and `requests_5m ≥ 20` | ratio < 10% (hysteresis) for 2 consecutive evaluations, or `requests_5m < 5` | episode | every 6h while firing |
| `gateway_5xx_rate` | operator | `global` | gateway-wide 5xx ratio over 5m ≥ 10% and ≥ 100 requests | < 5% for 2 evaluations | episode | every 1h |
| `demo_backend_down` | operator | `demo-echo` | ≥ 3 tenants' `demo-echo` breakers open, or the operator's own canary call fails (OQ-7) | condition false for 2 evaluations | episode | every 1h |
| `key_rate_limited` | tenant + operator | key_id | `rate_limited ≥ 1,000` today (UTC) for one key. At 10 rps that is sustained hammering, a likely leaked key or a runaway client. | next UTC day | `YYYY-MM-DD` | never in the same day |
| `key_wrong_tenant` | operator only | key_id | `wrong_tenant ≥ 10` today for one key (a key probing other tenants' servers) | next UTC day | `YYYY-MM-DD` | never in the same day |
| `gateway_unreachable` | operator | `gateway` | the evaluator cannot read `/admin/tenants/health` for 3 consecutive ticks | 1 successful read | episode | every 1h |
| `usage_flush_stale` | operator | `gateway` | no `usage_daily` write by any tenant for 15 min **while** `requests_5m > 0` (traffic without persistence) | a write is observed | episode | every 1h |
| `channel_failing` | tenant (dashboard) + operator | channel_id | channel auto-disabled after 10 consecutive delivery failures (§4.5) | user re-enables or edits channel | episode | never |

Rationale tags: one-shot quota alerts per month follow the calendar-month quota
**[FREE]**. Breaker-based backend health uses state that already exists, with no
probing traffic **[FREE] [ONE-MACHINE]**. All thresholds are evaluated from SQLite +
gateway memory only **[SQLITE] [NO-PAID]**.

Known blind spot: a tenant backend that is dead but receives **no traffic** never trips
its breaker, so `backend_down` never fires for it. That is acceptable for passive
monitoring. Active probing is OQ-6.

### 4.2 Evaluation loop

Decision DA-3 (proposed): **the evaluator runs in the control-plane process
(`cmd/cloud`) as one goroutine.**
- Why the control plane: it already owns sessions, templates, and outbound HTTP (OAuth, pokes). Webhook delivery is outbound HTTP to user-supplied URLs, and it must stay out of the gateway's request process. There is exactly one control-plane process on the one Machine, so there is no leader election and no double evaluation. **[ONE-MACHINE]**
- If a second control-plane instance is ever started (not M1), `alert_state`'s UNIQUE key + `INSERT … ON CONFLICT DO NOTHING` makes duplicate firings collapse. Delivery could still double-send. This is documented, not solved. **[ONE-MACHINE]**

Loop:
1. Tick every **60s** (`Options.AlertInterval`, default 60s; 0 = default, negative = disabled, the same convention as `ReloadPollInterval`). It uses the injected clock (`Options.Now`) plus a manual `tick(ctx)` method for tests. Rationale for 60s: quota data is at most 10s stale (flush), breaker cooldown is 30s, and 60s keeps SQLite load to a handful of queries per minute. **[SQLITE]**
2. **Gather** (read-only):
   - Quota: one grouped query for all users with month `SUM(calls)` (new store method `MonthUsageAllUsers(ctx, month) (map[userID]int64, error)`, using `idx_usage_user_day`).
   - Health: one localhost call to `GET /admin/tenants/health` (DA-2), timeout 2s.
   - Abuse: one query on `key_usage_daily` for today with `rate_limited ≥ T OR wrong_tenant ≥ T`.
   - Staleness: under DA-2 the gateway writes no marker row, so `usage_flush_stale` compares health-snapshot traffic (`requests_5m > 0`) with the change in the all-users month `SUM(calls + list_calls)` between ticks (evaluator memory).
3. **Evaluate**: a pure function `alerts.Evaluate(snapshot, now) []Desired`, in a new package `internal/cloud/alerts` with no I/O. It is table-tested.
4. **Reconcile** against `alert_state` in one transaction: new desired → insert `firing`. Existing firing still desired → update `last_value`, `last_seen_at`, and `consecutive_ok = 0`. Firing but not desired → `consecutive_ok++`, and it resolves when it reaches the rule's hysteresis count. Each transition queues a delivery (§4.5).
5. **Deliver** queued notifications (bounded: at most 50 per tick, 5s timeout each, sequential). Leftovers carry to the next tick. **[ONE-MACHINE]**
6. **Housekeeping** once per UTC day (first tick after 00:05 UTC): `PruneUsage(now - 90d)` (it finally gets a caller), prune `key_usage_daily` > 90d, `alert_deliveries` > 30d, resolved `alert_state` > 90d. Record in `job_runs`.

Evaluation failures (DB busy, gateway unreachable) are logged with no tenant secrets and
retried on the next tick. They never crash the control plane. Gateway unreachability
itself feeds `gateway_unreachable`.

### 4.3 Where evaluation state lives

In SQLite. It is written by the control plane only (single writer for alert tables).
Full shapes are in §5.2–5.4. Summary:
- `alert_state`: one row per alert instance (rule, user, subject, period/episode) with its state machine fields.
- `alert_channels`: webhook config per tenant (URL + secret encrypted).
- `alert_deliveries`: one row per delivery attempt (outbox + audit).

A restart reloads all state from these tables, so nothing re-fires or re-notifies.
**[SQLITE] [ONE-MACHINE]**

### 4.4 Delivery channels and trade-offs

| Channel | Cost | New deps | Works in M1? | Trade-offs |
|---|---|---|---|---|
| **In-dashboard** (banner + alerts list) | free | none | **yes, always on** | Tenant only sees it when they visit. Zero failure modes beyond the DB. |
| **Generic webhook** (signed JSON POST) | free | none (`net/http`, `crypto/hmac`) | **yes** | Tenant must run or own a receiver. Outbound request to a user URL = SSRF surface (mitigated: existing SSRF guard at save + dial time). |
| Slack incoming webhook (`format: slack`, body `{"text": …}`) | free | none | **yes** (same sender, different body) | The URL is itself a bearer secret, so it is encrypted at rest. Slack ignores our HMAC header. |
| Discord webhook (`format: discord`, body `{"content": …}`) | free | none | **yes** | Same as Slack |
| Email (SMTP) | provider needed; most are paid or a third-party free tier with sending limits | `net/smtp` is stdlib, but it needs credentials + a sending domain + SPF/DKIM | **no** | No verified email (OAuth scope `read:user`; getting it needs a scope change to `user:email` and re-consent). No domain (M1 is `*.fly.dev` only). Deliverability work. Out of scope per M1 spec. OQ-3. |
| GitHub notifications (e.g. issue in a user repo) | free | GitHub API write scope | no | Needs write OAuth scopes; intrusive |
| PagerDuty / Opsgenie | paid | — | **no** | **[NO-PAID]** |

Proposal (DA-4): **webhook-first, in-dashboard always.** Tenants get in-dashboard alerts
by default and may add one webhook (`json` / `slack` / `discord`). The operator channel
is a webhook URL from env `MGK_OPERATOR_WEBHOOK_URL` (+ `MGK_OPERATOR_WEBHOOK_FORMAT`).
It is a fly secret, so it sits in no table and has no UI. Without it, operator alerts are
dashboard-only plus a structured log line (`level=WARN msg="operator alert" rule=…`)
readable with `fly logs`. **[NO-PAID] [NO-DEPS]** The channel default is OQ-1.

What M1 can do with no paid alerting service: dashboard + logs always, plus free
Slack/Discord/generic webhooks. What it cannot do: page anyone when the Machine itself
is down (§4.7).

Webhook payload (`format: json`), version 1:
```json
{"version": 1, "id": "al_…", "event": "firing|resolved|test",
 "rule": "quota_80", "scope": "tenant", "user_id": "u_…",
 "subject": "u_…", "subject_label": "monthly quota",
 "value": 8214, "threshold": 8000, "period": "2026-12",
 "fired_at": "…", "resolved_at": null,
 "dashboard_url": "https://<app>.fly.dev/dashboard"}
```
Headers: `Content-Type: application/json`, `User-Agent: mcpgate-cloud-alerts/1`,
`X-Mcpgate-Event-Id`, `X-Mcpgate-Timestamp` (unix seconds),
`X-Mcpgate-Signature: sha256=<hex HMAC-SHA256(secret, timestamp + "." + body)>`.
The payload never contains backend URLs, headers, upstream error bodies, key prefixes or
hashes, or GitHub login (tenant payloads). Operator payloads may include `github_login`.

Sender rules: `https` only for tenant channels. Dial through `cloud.SSRFResolver.DialContext`
(the same dial-time guard as tenant backends, so DNS rebinding cannot reach
loopback/private/metadata). No redirects followed (`CheckRedirect` returns
`http.ErrUseLastResponse`). 5s timeout. Response body read capped at 4 KiB and discarded.
2xx = success. **[NO-DEPS]**

### 4.5 Dedup, cooldown, retry

- **Dedup** comes from the `alert_state` UNIQUE key `(rule, user_id, subject, period_key)`. Quota and key rules use calendar periods (month / day). Health rules use an episode counter: `period_key = "ep" + n`, and a new episode starts only after the previous one resolved.
- **Hysteresis:** firing needs the rule condition (some rules need 2 consecutive ticks). Resolving needs `consecutive_ok ≥ 2` (configurable per rule in code). This prevents flapping on the 30s breaker cooldown.
- **Cooldown / re-notify:** per rule (table in §4.1). `last_notified_at + cooldown ≤ now` before a repeat `firing` notification. Resolution notifications are sent once, only if a firing notification was delivered.
- **Retry:** each notification creates an `alert_deliveries` row (`status = pending`). Failure → `attempt++`, `next_attempt_at = now + backoff[attempt]` with backoff = 1m, 5m, 30m. After the 4th failed attempt → `status = failed`. No unbounded retries. **[ONE-MACHINE]**
- **Channel health:** `consecutive_failures` on `alert_channels`. At 10 the channel becomes `enabled = 0` and `channel_failing` fires (dashboard). Any success resets the counter to 0.
- **Global safety valve:** max 20 webhook notifications per tenant per UTC day (excess marked `suppressed`) and max 50 deliveries per tick. **[FREE] [ONE-MACHINE]**

### 4.6 Tenant vs operator alerts

| Rule | Tenant sees (dashboard) | Tenant webhook | Operator sees | Operator webhook |
|---|---|---|---|---|
| `quota_80` | yes | yes | in dashboard list | daily digest only (OQ-8) |
| `quota_100` | yes | yes | yes | yes (digest or immediate, OQ-8) |
| `backend_down` | yes | yes | aggregate count | no (only `demo_backend_down` / `gateway_5xx_rate`) |
| `backend_degraded` | yes | no | aggregate | no |
| `server_5xx_rate` | yes | yes | aggregate | no |
| `gateway_5xx_rate`, `demo_backend_down`, `gateway_unreachable`, `usage_flush_stale` | no | no | yes | yes |
| `key_rate_limited` | yes | yes | yes | no |
| `key_wrong_tenant` | **no** (it would tell a prober what was detected) | no | yes | yes |
| `channel_failing` | yes | n/a | yes | no |

Operator-scope rows use `scope = 'operator'`. Tenant-scope rows use `scope = 'tenant'`
and always carry a `user_id`. A tenant API query filters on **both** `scope = 'tenant'`
and `user_id = session user`.

### 4.7 What M1 alerting cannot cover

- **Machine/volume down:** gateway, control plane, and evaluator all die together **[ONE-MACHINE]**. fly's `/healthz` check restarts the Machine (deploy-time config, M1 Slice 5, **UNVERIFIED**) but does not page anyone. A free external uptime monitor pinging `/healthz` would be a third-party service. That is OQ-9, not decided.
- **Control plane down, gateway up:** no evaluation, and no `gateway_unreachable` either (the evaluator is the dead process). Same mitigation as above.
- Alerts are at-least-once into `alert_state` and at-most-4-attempts per delivery. They are not guaranteed.

---

## 5. Data model additions

All additions are **additive** (new tables only, no column changes on existing tables).
They are applied by the same `CREATE TABLE IF NOT EXISTS` list in `sqlite.go`, so no
migration framework is needed. That is why new columns on `usage_daily` were rejected in
favour of new tables. **[SQLITE] [NO-DEPS]** `MemStore` must implement every new `Store`
method with the same semantics (the gateway tests depend on it).

Time columns are `TEXT` in `formatTime` (UTC RFC3339Nano) or `formatDay` (`YYYY-MM-DD`),
the same as the existing tables. That keeps lexicographic order chronological.

### 5.1 `key_usage_daily` (written by the gateway's usage recorder)

```sql
CREATE TABLE IF NOT EXISTS key_usage_daily(
  key_id       TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  day          TEXT NOT NULL,              -- YYYY-MM-DD UTC
  calls        INTEGER NOT NULL DEFAULT 0, -- tools/call served
  list_calls   INTEGER NOT NULL DEFAULT 0,
  errors       INTEGER NOT NULL DEFAULT 0,
  rate_limited INTEGER NOT NULL DEFAULT 0, -- 429 rate limit for this key
  wrong_tenant INTEGER NOT NULL DEFAULT 0, -- 403: this key on another user's server
  PRIMARY KEY(key_id, day)
);
CREATE INDEX IF NOT EXISTS idx_key_usage_user_day ON key_usage_daily(user_id, day);
CREATE INDEX IF NOT EXISTS idx_key_usage_day ON key_usage_daily(day);
```
Size bound: ≤ 3 live keys/user × 90 days. **[FREE] [SQLITE]** It is flushed in the
same 10s / 1,000-call batch as `usage_daily`. It is a separate upsert, not a
transaction across both tables. A partial failure re-buffers only the failed row
(existing `flush` semantics), so `key_usage_daily.calls` and `usage_daily.calls` may
briefly disagree within one flush window. **Quota stays sourced from `usage_daily` only.**

Store methods: `RecordKeyUsage(ctx, keyID, userID string, day time.Time, d KeyUsageDelta) error`,
`KeyUsageForUser(ctx, userID string, from, to time.Time) ([]KeyUsageRow, error)`,
`KeyAbuseCandidates(ctx, day time.Time, minRateLimited, minWrongTenant int) ([]KeyUsageRow, error)`,
`PruneKeyUsage(ctx, olderThan time.Time) (int64, error)`.

### 5.2 `alert_state` (control plane only)

```sql
CREATE TABLE IF NOT EXISTS alert_state(
  id               TEXT PRIMARY KEY,          -- "al_" + 8 chars (newOpaqueID)
  scope            TEXT NOT NULL,             -- 'tenant' | 'operator'
  user_id          TEXT NOT NULL DEFAULT '',  -- '' for operator-global subjects
  rule             TEXT NOT NULL,             -- rule id from §4.1
  subject          TEXT NOT NULL,             -- user_id | server_id | key_id | 'global' | 'gateway' | channel_id
  period_key       TEXT NOT NULL,             -- 'YYYY-MM' | 'YYYY-MM-DD' | 'ep<n>'
  state            TEXT NOT NULL,             -- 'firing' | 'resolved' | 'suppressed'
  value            REAL NOT NULL DEFAULT 0,
  threshold        REAL NOT NULL DEFAULT 0,
  consecutive_hits INTEGER NOT NULL DEFAULT 0,
  consecutive_ok   INTEGER NOT NULL DEFAULT 0,
  first_fired_at   TEXT NOT NULL,
  last_seen_at     TEXT NOT NULL,
  last_notified_at TEXT,
  resolved_at      TEXT,
  acked_at         TEXT,
  UNIQUE(rule, user_id, subject, period_key)
);
CREATE INDEX IF NOT EXISTS idx_alert_state_user ON alert_state(user_id, state);
CREATE INDEX IF NOT EXISTS idx_alert_state_state ON alert_state(state, rule);
```
Pre-fire candidates (a rule that needs 2 consecutive hits) are held **in evaluator
memory**, not in the table. A restart therefore delays a firing by one tick but never
duplicates one. Store methods: `UpsertAlert`, `AlertsForUser(ctx, userID, since,
stateFilter)`, `AlertsAll(ctx, scope, state, since, limit)`, `AckAlert(ctx, userID,
alertID, at)`, `PruneAlerts(ctx, olderThan)`.

### 5.3 `alert_channels` (control plane only)

```sql
CREATE TABLE IF NOT EXISTS alert_channels(
  id                   TEXT PRIMARY KEY,    -- "ch_" + 8 chars
  user_id              TEXT NOT NULL UNIQUE REFERENCES users(id), -- one per tenant [FREE]
  kind                 TEXT NOT NULL DEFAULT 'webhook',
  format               TEXT NOT NULL DEFAULT 'json', -- 'json'|'slack'|'discord'
  url_enc              BLOB NOT NULL,       -- AES-256-GCM (MGK_ENC_KEY), like servers.*_enc
  url_host             TEXT NOT NULL,       -- display only
  secret_enc           BLOB NOT NULL,       -- HMAC signing secret, AES-256-GCM
  enabled              INTEGER NOT NULL DEFAULT 1,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  last_success_at      TEXT,
  last_failure_at      TEXT,
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL
);
```
The URL is encrypted because Slack/Discord webhook URLs are bearer credentials. This is
the same rule as backend tokens in M1 D-model ("must never be stored plaintext").
**[SQLITE]** The signing secret must be recoverable to sign, so it is encrypted, not
hashed. The operator channel is env-only (DA-4) and not stored.

### 5.4 `alert_deliveries` (control plane only; outbox + audit)

```sql
CREATE TABLE IF NOT EXISTS alert_deliveries(
  id              TEXT PRIMARY KEY,          -- "dl_" + 8 chars
  alert_id        TEXT NOT NULL,             -- alert_state.id
  channel         TEXT NOT NULL,             -- channel id | 'operator_env'
  event           TEXT NOT NULL,             -- 'firing'|'resolved'|'test'
  status          TEXT NOT NULL,             -- 'pending'|'sent'|'failed'|'suppressed'
  attempt         INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  http_status     INTEGER,
  error_class     TEXT,                      -- 'timeout'|'dns'|'ssrf_blocked'|'tls'|'http_4xx'|'http_5xx'|'conn'
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_due ON alert_deliveries(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_alert ON alert_deliveries(alert_id);
```
Retention: 30 days.

### 5.5 `job_runs` (control plane only)

```sql
CREATE TABLE IF NOT EXISTS job_runs(
  job         TEXT PRIMARY KEY,   -- 'prune_daily' | 'alert_eval'
  last_run_at TEXT NOT NULL,
  last_result TEXT NOT NULL,      -- 'ok' | 'error'
  detail      TEXT NOT NULL DEFAULT ''  -- e.g. 'usage_daily=120 key_usage_daily=40'; never secrets
);
```
It lets the daily prune run once per day across restarts and feeds the operator
"Retention" panel.

### 5.6 Gateway in-memory additions (not persisted, DA-2)

Per tenant backend: `lastSuccessAt`, `lastFailureAt`, and a ring of 5 one-minute buckets
`{requests, errors5xx, rejectedOpen}`. Per key: the recorder's pending map gains a
`keyID` dimension for `key_usage_daily`.

### 5.7 Deletion semantics

- `DeleteServer`: `usage_daily` rows stay (they still count toward quota; they show as `unattributed`). Open `alert_state` rows for that server are resolved by the evaluator on the next tick (subject missing → resolve, no notification).
- `RevokeAPIKey`: `key_usage_daily` stays for history. Key alerts keep their day period.
- No user deletion exists in M1. Not added here.

### 5.8 What must NOT be stored or logged

| Never | Where it could leak | Rule |
|---|---|---|
| API key plaintext | key_usage_daily, alerts, payloads, logs | Only `key_id` (and `key_prefix` in tenant UI). Plaintext exists only in the `CreateAPIKey` response, as today. |
| Key hash | operator API, alerts, payloads | Never serialized outside the store |
| Session token (`mgk_session` value = `sessions.id`) | logs, operator UI, alert payloads | Never logged, never displayed. The operator tenants view shows no sessions. |
| Backend credentials, `servers.headers` values | operator UI, health snapshot, payloads | Health snapshot and operator API carry `server_id`, name, URL **host** only (OQ-10) |
| Webhook URL / signing secret plaintext | DB, logs, API responses | `url_enc` / `secret_enc` only. Logs and API show `url_host`. The secret is shown once. |
| `X-Tenant-Reload-Secret`, `MGK_OPERATOR_KEY`, `MGK_ENC_KEY` | logs, responses | Never logged (the existing rule in `pokeGateway` extends to the health client) |
| Upstream response/error bodies | `alert_deliveries.error_class`, health snapshot | Classified enum only, never raw text (it may contain tenant data). Today's 502 message `"backend error: "+err.Error()` goes to the **client**, not to alerts. |
| Per-call rows | any table | Aggregates only (M1 D3 rationale, volume size) **[SQLITE]** |

---

## 6. Security

### 6.1 Endpoint authorization matrix

| Endpoint | Process | Auth | Failure |
|---|---|---|---|
| `GET /dashboard` (extended) | cloud :8081 | session | 302 → `/login` |
| `GET /api/v1/usage` (extended), `/api/v1/usage/servers`, `/api/v1/usage/keys`, `/api/v1/servers` (health added), `/api/v1/alerts`, `POST /api/v1/alerts/{id}/ack`, `GET/PUT/DELETE /api/v1/alert-channel`, `POST /api/v1/alert-channel/test` | cloud :8081 | session (`requireAPISession`); every query bound to `session.user.ID` | 401 JSON; another user's alert id → **404** (not 403, no existence oracle) |
| `GET /operator` | cloud :8081 | operator session (DA-5) | 404 for non-operators (proposed; it hides the surface) |
| `GET /api/v1/operator/*` | cloud :8081 | operator key header **or** operator session (DA-5) | 401 JSON |
| `GET /admin/tenants/health` (new) | gateway :8080 | loopback source **and** `X-Tenant-Reload-Secret` (constant time) | non-loopback → 403; bad secret → 401; secret unset → 503 (same as `handleTenantReload`) |
| `/metrics` (new series) | gateway :8080 | operator key (unchanged) | 401 |
| `/healthz`, `/readyz` | both | public (unchanged) | — |

### 6.2 Extending operator auth to the control plane (DA-5, proposed)

Today only the gateway knows `MGK_OPERATOR_KEY`. Proposal:
1. **JSON API:** `cmd/cloud` reads `MGK_OPERATOR_KEY` (same fly secret, no new secret). `requireOperator` accepts `X-API-Key: <key>` or `Authorization: Bearer <key>` using the same `auth.ExtractAPIKey` + `subtle.ConstantTimeCompare` as `gateway.authenticateOperator`. An empty env var means operator API closed to everyone (fail closed, the same as the gateway). **[NO-DEPS]**
2. **HTML page:** browsers cannot easily send a header, so `GET /operator` requires a normal GitHub session **whose `users.github_id` is in `MGK_OPERATOR_GITHUB_IDS`** (comma-separated numeric ids from env; numeric because logins can be renamed). Empty = no operator HTML access. GitHub ids are not secrets, but the allowlist lives in env so it is not editable through any UI.
3. The operator key is **never** accepted as a cookie or query parameter (it would end up in logs and history).
4. Operator JSON responses set `Cache-Control: no-store`. The `/operator` page is same-origin only and never CORS-opened (the M1 D9 rule for the dashboard).
5. CSRF: new state-changing tenant routes (`ack`, channel PUT/DELETE/test) follow the existing pattern: JSON body + `SameSite=Lax` cookie, so a cross-site form cannot send `application/json` without a preflight. Additionally require `Content-Type: application/json` on these routes (cheap, no deps). Existing routes are not touched in this spec.

Alternatives considered: operator key typed into a login form → cookie session (more code, a second login path); a separate operator port bound to localhost and reached via `fly proxy` (secure, but it depends on M1 Slice 5 and fly tooling). Both are listed in OQ-2.

### 6.3 Tenant isolation requirements (tests mandatory, mirroring M1 §7)

- Tenant A can never read B's usage, key usage, health, alerts, or channel. Every new store method takes `userID` and filters on it. Tests use two users with **identical server and key names** (the M1 collision case).
- The health endpoint returns per-tenant data only to the control plane (loopback + secret). Tenant APIs filter it by `user_id` **in the control plane**, and a test asserts B's `server_id` never appears in A's response.
- `key_wrong_tenant` is never visible to either tenant.
- Webhook SSRF: `PUT /api/v1/alert-channel` rejects the M1 SSRF table (`http://127.0.0.1/`, `http://2130706433/`, `http://localhost./`, `http://169.254.169.254/`, `http://100.100.100.200/`, `gopher://`, `ftp://`, `//127.0.0.1/`) **plus** `http://` (https required), and the sender re-checks at dial time with a fake resolver that rebinds.
- Outbound webhook abuse: test-send rate limit (5/h/user), daily cap (20/day/tenant), no redirects.

---

## 7. Implementation slices

Rules for the implementation agent:
- One slice per PR. TDD: write the failing test(s) named in the acceptance criteria first, commit, then add the minimal code.
- Every slice ends with `gofmt -l .` empty, `go vet ./...` clean, `go test ./...` green. The OSS path (no `-cloud`) must still pass all existing tests: a test that passes in only one mode is a failure (M1 §7).
- No `go.mod`/`go.sum` change in any slice. **[NO-DEPS]**
- `MemStore` parity: every new `Store` method gets the same contract test run against both `MemStore` and `SQLiteStore` (the existing `store_test.go` pattern).
- Slices D1–D17 need **no** fly.io deploy. Only Slice D18 depends on the paused M1 Slice 5 (fly deploy).

Phases: **A** tenant dashboard on existing data (D1–D3), **B** key + health data (D4–D8),
**C** alerting core (D9–D12), **D** delivery (D13–D14), **E** operator (D15–D17), **F** deploy (D18).

### Slice D1: Quota fields on `/api/v1/usage`
- Change: add `remaining`, `percent_used`, `status`, `reset_at`, and top-level `as_of` (§2.2 E1). Add constants `QuotaWarnPercent`, `QuotaExhaustedPercent` in `internal/cloud`.
- Acceptance:
  1. Test with fake clock `2026-12-15T10:00Z` and recorded usage 8,000: `remaining=2000`, `percent_used=80.0`, `status="warning"`, `reset_at="2027-01-01T00:00:00Z"`.
  2. Table test: used 0 → `ok`; 7,999 → `ok`; 8,000 → `warning`; 9,999 → `warning`; 10,000 → `exhausted`, `remaining=0`; 10,050 → `exhausted`, `remaining=0`, `percent_used=100.5`.
  3. Clock `2026-12-31T23:59:59Z` → `reset_at` 2027-01-01. Clock `2027-01-01T00:00:00Z` → `reset_at` 2027-02-01 and `used` counts January only.
  4. Every pre-existing field in the JSON is unchanged (golden-key test on the existing response keys).

### Slice D2: Per-server usage endpoint + `UsageByServer`
- Change: store `UsageByServer` (SQLite + MemStore), `GET /api/v1/usage/servers` (§2.2 E2). Optional `UsageRange` refactor of `computeUsage`.
- Acceptance:
  1. Contract test (both stores): two servers with rows on 3 days in Dec plus one row on Nov 30 → December sums are exact and Nov is excluded.
  2. API test: `sum(servers[].calls) + unattributed.calls == month.used` when one server was deleted after usage was recorded.
  3. Isolation: users A and B both have a server named `github`. A's response contains only A's `server_id`s.
  4. `?month=2026-13` → 400. `?month` older than 90 days → 400. Unauthenticated → 401.
  5. If `UsageRange` is added: the existing `/api/v1/usage` tests pass unchanged, and a test asserts ≤ 3 store calls per request via a counting store wrapper.

### Slice D3: Tenant dashboard HTML: quota bar, reset date, per-server table, trend
- Change: `dashboardTmpl` + `handleDashboard` data (§2.1 items 2–4). No JS added.
- Acceptance:
  1. Render test (httptest + session): at 82% the HTML contains `8,214 / 10,000` (or the agreed formatting), `82.1%`, `Resets 2027-01-01 00:00 UTC`, and the warning CSS class.
  2. At 100% the HTML contains the exhausted text mentioning HTTP 429 and `tools/list`.
  3. Per-server table has one row per server with the right month calls. A user with zero servers renders without error.
  4. Template escaping: a server name containing `<script>` appears escaped (html/template guarantee asserted).

### Slice D4: `key_usage_daily` table + store methods
- Change: schema + `RecordKeyUsage`, `KeyUsageForUser`, `KeyAbuseCandidates`, `PruneKeyUsage` (SQLite + MemStore) (§5.1).
- Acceptance:
  1. Contract test: two `RecordKeyUsage` calls on the same key/day sum (upsert). Different days stay separate.
  2. `KeyAbuseCandidates(day, 1000, 10)` returns only keys meeting either threshold that day.
  3. `PruneKeyUsage(cutoff)` removes rows strictly older than the cutoff and returns the count.
  4. Opening an existing `463d56f`-schema DB file adds the table without touching existing rows (test: create a DB with the old schema list, insert rows, reopen with the new code, rows intact).

### Slice D5: Gateway attributes usage + rejections to keys
- Change: the recorder's pending map gains `keyID`. `record` takes `keyID`. New `recordKeyRejection(keyID, userID, kind)` for `rate_limited` (429 rate limit) and `wrong_tenant` (403). The flush writes `key_usage_daily`. Add `mcpgate_cloud_requests_rejected_total{reason}` counters at the 401/404/403/quota branches.
- Acceptance:
  1. Fake store + fake backend: 7 `tools/call` + 2 `tools/list` with key K1 and 3 with K2 → after flush, K1 row `calls=7, list_calls=2` and K2 `calls=3`. `usage_daily` totals are unchanged from today's behaviour (the existing usage tests still pass).
  2. Key of user A on B's existing server → 403, and `key_usage_daily` for A's key has `wrong_tenant=1`. B's rows are untouched.
  3. Exhausting the rate limit (burst 20 + 1) → `rate_limited ≥ 1` for that key id.
  4. Quota-exceeded 429s do **not** increment `rate_limited`.
  5. The rejection counter increments with the right `reason` label for each of 401/404/403/quota (Prometheus testutil). There is no `user`/`key` label (assert the label set).
  6. OSS mode: no recorder calls, no new counters incremented.

### Slice D6: `GET /api/v1/usage/keys` + key columns in dashboard
- Change: endpoint (§2.2 E3) and key table columns (§2.1 item 6).
- Acceptance:
  1. A revoked key with history appears with `revoked=true` and its counts.
  2. Response JSON never contains `key_hash` or any `mgk_` string longer than the 8-char prefix (assert via regex on the body).
  3. Isolation test with identical key names across users.
  4. Dashboard renders month calls and rate-limited count per key.

### Slice D7: Gateway health tracker + `GET /admin/tenants/health` + gauges
- Change: per-tenant-backend `lastSuccessAt`/`lastFailureAt` + 5×1-min ring (§5.6). Loopback+secret endpoint (§3.3). Gauges `mcpgate_cloud_tenant_backends`, `mcpgate_cloud_tenant_breakers{state}`. Counters `mcpgate_cloud_usage_flush_total`, `mcpgate_cloud_tenant_refresh_total`, gauge `mcpgate_cloud_usage_pending_calls`.
- Acceptance:
  1. Fake backend failing 5× → breaker open → endpoint reports `breaker:"open"`, `errors_5xx_5m ≥ 5`, and the subsequent 503 rejections counted in `errors_5xx_5m`.
  2. A JSON-RPC error response (HTTP 200) increments `requests_5m` but **not** `errors_5xx_5m`.
  3. Fake clock advanced 6 minutes → the window counters drop to 0.
  4. Non-loopback `RemoteAddr` with the correct secret → 403. Loopback + wrong secret → 401. Secret unset → 503. GET only (POST → 405).
  5. Response body contains no `url`, `headers`, `auth`, or token fields (decode into `map[string]any` and assert each server entry's key set equals exactly the documented fields).
  6. Two tenants with the same server name → two distinct entries by `server_id`. The `tenant_breakers{state="open"}` gauge counts both.

### Slice D8: Control-plane health client + health in `/api/v1/servers` and dashboard
- Change: `Options.GatewayHealthURL` (default `http://127.0.0.1:8080/admin/tenants/health`), client with 1s timeout reusing `TenantReloadSecret`, `health` object (§2.2 E4), dashboard Health column.
- Acceptance:
  1. httptest fake gateway returning open/closed/half-open → `down`/`healthy`/`degraded`.
  2. Fake gateway down or timing out → 200 with `state:"unknown"`, and the page still renders.
  3. Fake gateway returns another user's server → it never appears in this user's response.
  4. The secret is never logged (capture the slog buffer, assert it does not contain the secret).

### Slice D9: Alert tables + store methods
- Change: `alert_state`, `alert_channels`, `alert_deliveries`, `job_runs` (§5.2–5.5) + methods (SQLite + MemStore). Channel URL/secret encrypted with the existing `crypto.go` helpers.
- Acceptance:
  1. Upserting the same `(rule, user_id, subject, period_key)` twice yields one row.
  2. `AlertsForUser(A)` never returns B's or operator-scope rows.
  3. `AckAlert` with another user's id → `ErrNotFound`.
  4. The raw SQLite file bytes do not contain the webhook URL or secret plaintext (the M1 key test pattern: grep the DB file).
  5. Old-schema DB reopen test as in Slice D4.

### Slice D10: Pure rule engine `internal/cloud/alerts`
- Change: `Evaluate(snapshot, now) []Desired` + per-rule hysteresis parameters. No I/O, no store import.
- Acceptance: a table test per rule in §4.1 covering fire, no-fire just below threshold, the minimum-traffic guard, resolve with hysteresis, and period rollover. At minimum:
  1. `quota_80` at 7,999 → none. At 8,000 → desired with `period_key="2026-12"`.
  2. 10,000 with no prior 80 notification → `quota_100` firing + `quota_80` suppressed.
  3. `server_5xx_rate` with 19 requests all 5xx → none (min-traffic). 20 with 5 errors → firing.
  4. `backend_down` needs open in 2 consecutive snapshots.
  5. `key_wrong_tenant` desired has `scope="operator"`.
  6. A month rollover produces a new `quota_*` period key.

### Slice D11: Evaluator loop (dashboard-only, no delivery yet) + daily prune
- Change: goroutine in `cmd/cloud` with `Options.AlertInterval`, `tick(ctx)` for tests, reconcile into `alert_state` (§4.2 steps 1–4, 6). Daily prune calls `PruneUsage`, `PruneKeyUsage`, `PruneAlerts`, and prunes deliveries, recording `job_runs`.
- Acceptance:
  1. MemStore with a user at 8,000 → after `tick`, one `firing` `quota_80` row. A second `tick` adds no new row and does not change `first_fired_at`.
  2. Restart simulation (new evaluator, same store) → `tick` creates no duplicate.
  3. Fake gateway open→open→closed→closed across 4 ticks → firing after tick 2, resolved after tick 4.
  4. Gateway unreachable for 3 ticks → `gateway_unreachable` firing (operator scope).
  5. Prune: rows at day −91 deleted, day −89 kept. A second tick the same UTC day does not prune again (`job_runs`).
  6. `AlertInterval < 0` → no goroutine started (test via a hook/counter).

### Slice D12: Tenant alerts API + banner
- Change: `GET /api/v1/alerts`, `POST /api/v1/alerts/{id}/ack` (§2.2 E5–E6), banner + alerts section in the template.
- Acceptance:
  1. Firing unacked alert → banner rendered. After ack → banner gone and the alert is still listed with `acked_at`.
  2. Ack of another user's alert → 404. Double ack → 409. Missing `Content-Type: application/json` → 415.
  3. Operator-scope rows never returned (seed one, assert absent).

### Slice D13: Webhook channel CRUD + test send (no automatic delivery)
- Change: `/api/v1/alert-channel` GET/PUT/DELETE + `/test` (§2.2 E7), the sender package (HMAC signing, formats, SSRF dialer, no redirects, 5s timeout, 4 KiB read cap).
- Acceptance:
  1. PUT with each URL in the §6.3 SSRF table → 400. `http://` public URL → 400 (https required). Valid `https` (with a fake resolver to a public IP) → 200 and returns `secret` once. A subsequent GET has no `secret` and no `url`, only `url_host`.
  2. Signature test: the receiver recomputes `HMAC-SHA256(secret, ts + "." + body)` and it matches the header.
  3. `format=slack` body is `{"text": …}`. `format=discord` body is `{"content": …}`.
  4. A receiver returning 302 → not followed, recorded `http_status=302`, `delivered=false`.
  5. Dial-time rebinding: the fake resolver returns a public IP at save time and `127.0.0.1` at send time → blocked, `error_class="ssrf_blocked"`.
  6. 6th test send within an hour → 429.

### Slice D14: Automatic delivery, retry, cooldown, operator env channel
- Change: evaluator step 5 (§4.2), `alert_deliveries` outbox, backoff 1m/5m/30m, 4 attempts, auto-disable at 10 consecutive failures, per-tenant daily cap 20, per-tick cap 50, re-notify cooldowns per §4.1, operator channel from `MGK_OPERATOR_WEBHOOK_URL`/`_FORMAT`, and the WARN log line for operator alerts.
- Acceptance:
  1. Firing `quota_80` → exactly one POST to the fake receiver. Further ticks → no more POSTs in the same month.
  2. Receiver 500 ×4 → attempts at t, t+1m, t+6m, t+36m (fake clock), then `failed`. No 5th attempt.
  3. 10 consecutive failures → channel `enabled=0`, `channel_failing` firing. A later success after re-enable resets the counter.
  4. `backend_down` firing for 7h → exactly 2 notifications (0h, 6h). Resolve → one `resolved` notification.
  5. Operator env unset → operator alerts produce the log line and no HTTP call. Set → POST to the env URL. The URL never appears in logs.
  6. `key_wrong_tenant` → never sent to the tenant channel.

### Slice D15: Operator auth in the control plane
- Change: read `MGK_OPERATOR_KEY` and `MGK_OPERATOR_GITHUB_IDS`. `requireOperator` (key header or allowlisted session), `requireOperatorPage` (allowlisted session only, else 404) (§6.2).
- Acceptance:
  1. No env set → every `/api/v1/operator/*` call returns 401, even with a key.
  2. Correct key via `X-API-Key` and via `Authorization: Bearer` → 200. Key via `?key=` or cookie → 401.
  3. A tenant `mgk_` key → 401.
  4. Session of a non-allowlisted user → API 401, `/operator` 404. Allowlisted github_id → 200.
  5. Key comparison uses constant time (code review checkpoint + test calling the function with equal-length wrong keys).

### Slice D16: Operator JSON API
- Change: `/api/v1/operator/summary|tenants|tenants/{id}|health|alerts|abuse` (§3.2), store aggregate methods (`MonthUsageAllUsers`, tenant listing with counts) with MemStore parity.
- Acceptance:
  1. Seed 3 users (one at 85%, one at 100%) → summary counts `≥80%: 2`, `≥100%: 1`.
  2. Tenants list sorted by month used desc, paginated (51 users → page 2 has 1).
  3. Response bodies (all endpoints) contain no `key_hash`, no `mgk_` beyond 8-char prefixes, no `auth_token`, no header values, no full webhook URL, no session id (seed known secret strings, assert absent).
  4. Health endpoint shows upstream host only (per OQ-10 default) and pins `demo-echo`.
  5. `Cache-Control: no-store` on all operator responses.

### Slice D17: Operator HTML page
- Change: `GET /operator` server-rendered from Slice D16 data.
- Acceptance:
  1. Allowlisted session renders the panels from §3.1 (assert section headings + a seeded tenant row).
  2. Same secret-absence assertions as Slice D16 on the HTML body.
  3. No external script/style URLs in the page (assert no `src="http` / `href="http` except `dashboard_url`-style internal links).

### Slice D18: Deploy wiring + smoke ⚠️ DEPENDS ON M1 SLICE 5 (fly deploy, currently PAUSED)
- Change: none in Go. Add fly secrets `MGK_OPERATOR_GITHUB_IDS` and optionally `MGK_OPERATOR_WEBHOOK_URL`/`_FORMAT`. Verify port exposure. Document the new env vars in `docs/configuration.md` (or a Cloud doc, per OQ-16).
- Acceptance (manual, recorded in the PR):
  1. `fly.toml` maps no public port to the gateway's `/admin/tenants/health` beyond what `:8080` already exposes, and a request from outside the Machine to `/admin/tenants/health` returns 403 (loopback check).
  2. A real Slack or Discord test webhook receives `POST /api/v1/alert-channel/test`.
  3. Operator HTML loads for the allowlisted GitHub account and returns 404 for a second account.
  4. Force a quota_80 on a test tenant (seed usage) → the alert appears in the dashboard and at the webhook within 2 ticks.
  5. Machine restart → no duplicate notifications.
  6. Still one Machine, zero spend (M1 acceptance unchanged).

---

## 8. Decisions (owner-delegated, answered 2026-12-07 by Mila under the owner's "你自己判断" instruction)

Each item records the **decision** and a one-line reason. All 20 were decided, none left open.

1. **OQ-1 Alert channel default. DECISION: accept proposed** — tenants in-dashboard only by default, webhook opt-in; operator env webhook. No prompt at signup: onboarding stays 60 seconds.
2. **OQ-2 Operator access. DECISION: accept proposed** — `MGK_OPERATOR_KEY` header for JSON + `MGK_OPERATOR_GITHUB_IDS` allowlist for HTML. Allowlist holds only the owner's GitHub user (`sunwen1983`); resolve the numeric ID from the GitHub API at implementation time. Reuses existing auth seams instead of building a new login form.
3. **OQ-3 Email. DECISION: stays out of this milestone.** Needs `user:email` re-consent + SMTP provider + sending domain — a new external dependency and cost surface. Webhook covers delivery.
4. **OQ-4 Health data path (DA-2). DECISION: accept proposed — localhost pull from the gateway.** Reuses the established loopback poke pattern; gateway writing health to SQLite would contend on the single-connection store, and `/metrics` cannot separate tenants (audit §0).
5. **OQ-5 Thresholds. DECISION: accept as proposed** (quota 80/100; server 5xx ≥ 25% with ≥ 20 req/5m; gateway 5xx ≥ 10% with ≥ 100 req/5m; key rate-limited ≥ 1,000/day; key wrong-tenant ≥ 10/day; re-notify 6h tenant / 1h operator; hysteresis 2 ticks; 60s tick). Thresholds are tunable constants, not architecture.
6. **OQ-6 Active probing. DECISION: passive breaker-only for M1.** Probing adds outbound cost, SSRF surface, and load on one Machine; an idle dead backend is detected on first real traffic, which is acceptable for M1.
7. **OQ-7 Demo backend monitoring. DECISION: infer from tenant breakers.** A 60s canary call is a new moving part; the demo backend's health is visible through its tenant breaker.
8. **OQ-8 Operator quota notifications. DECISION: digest for 80%, immediate for 100%.** 80% is informational; 100% blocks the tenant's calls and needs immediate attention.
9. **OQ-9 Machine-down alerting. DECISION: accept "no alert when the Machine is down" for M1.** A third-party uptime pinger is a new external dependency and account for a free-tier single Machine; record as a known limitation, revisit in M2.
10. **OQ-10 Operator visibility of tenant upstreams. DECISION: host only.** Full URLs can embed tokens in paths/query; nothing is too little for debugging.
11. **OQ-11 Tenant webhook formats. DECISION: `json` + `slack` + `discord`.** The two free targets tenants actually use; the mapping is small and adds no dependency.
12. **OQ-12 Time zone. DECISION: UTC everywhere.** Matches the enforcement month and needs no JS.
13. **OQ-13 Operator actions. DECISION: read-only operator dashboard for M1.** Revoke/disable buttons are a new write surface needing CSRF design; per-key revocation already exists via the tenant API. Revisit if abuse happens.
14. **OQ-14 Metric cardinality. DECISION: leave as is.** The key-id label is bounded (3 keys/user, small tenant count in M1); changing it is churn with no M1 benefit.
15. **OQ-15 Control-plane `/metrics`. DECISION: none for M1.** The operator dashboard reads SQLite; delivery counters are readable from `alert_deliveries`. No second metrics surface.
16. **OQ-16 Docs location. DECISION: new `docs/cloud.md`.** `docs/configuration.md` documents OSS YAML only; cloud env vars (new and existing undocumented `MGK_*`) belong in a separate cloud doc.
17. **OQ-17 Retention for alert data. DECISION: accept proposed** — deliveries 30 days, resolved alerts 90 days (aligns with the 90-day usage retention).
18. **OQ-18 Pruning ownership. DECISION: standalone fix first, as Slice D0, before D1.** `PruneUsage` uncalled means the M1 90-day retention decision is unenforced today — that is a live correctness gap, not a dashboards feature, so it is not bundled into D11. D0 wires a daily prune ticker into the control plane calling `PruneUsage(90d)`; D11 keeps its evaluator loop but drops the prune item (verifies D0 instead).
19. **OQ-19 Webhook signing secret rotation. DECISION: accept proposed** — rotate on demand only, no grace period. Few tenants in M1; immediate invalidation is simple and secure. Document that tenants re-configure the webhook on rotation.
20. **OQ-20 Delivery caps. DECISION: accept proposed** — 20 webhook notifications per tenant per day, 50 per tick. Bounds a runaway evaluator from spamming a tenant's webhook or burning the Machine.
