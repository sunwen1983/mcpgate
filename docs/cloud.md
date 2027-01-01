# mcpgate Cloud Control Plane

`cmd/cloud` is the control plane for mcpgate Cloud (M1). It serves GitHub OAuth sign-in, session-backed tenant management (`/dashboard` and `/api/v1/*`), read-only operator views (`/operator` and `/api/v1/operator/*`), and background jobs for alert evaluation/delivery and 90-day retention pruning. It shares one SQLite tenant store with `mcpgate -cloud` and communicates with the local gateway over loopback for reload pokes and live health snapshots. OSS gateway YAML configuration is documented separately in [configuration.md](configuration.md); this document covers cloud control-plane flags and `MGK_*` environment variables.

## Features covered

- **Tenant dashboard (`/dashboard` and `/api/v1/*`)**: Server-rendered HTML and session-authenticated JSON endpoints showing monthly usage against the tenant's plan quota (Free, Pro, or Team) and UTC reset date, plan and Stripe billing controls, per-server and per-key usage, passive breaker-based server health, server/key CRUD, and firing alerts.
- **Operator dashboard (`/operator`) and operator JSON API (`/api/v1/operator/*`)**: Read-only views of tenant counts, quota exhaustion, aggregate backend health (upstream host only), gateway error rates, key abuse signals, alert history, and retention runs. `/operator` requires an allowlisted GitHub session (`MGK_OPERATOR_GITHUB_IDS`; all other requests receive 404), while `/api/v1/operator/*` accepts either `MGK_OPERATOR_KEY` (`X-API-Key` or `Authorization: Bearer`) or an allowlisted GitHub session.
- **Alerting and webhook channels**: A 60-second background evaluator in `cmd/cloud` evaluates fixed M1 rules (quota 80%/100%, backend down/degraded, server and gateway 5xx rates, key rate-limit/wrong-tenant abuse, gateway unreachability, stale usage flushes, and failing channels) with state persisted in SQLite so restarts do not duplicate notifications. Alerts always appear in the dashboard, and tenants can configure one HTTPS webhook channel (`json`, `slack`, or `discord`) signed with HMAC-SHA256 (`X-Mcpgate-Signature`), with SSRF protection, 4-attempt backoff retry, and per-tenant daily delivery caps.

- **Gatekeeper, CostGate, and SecretGate (per-API-key policy, budgets, secret scanning, receipts)**: Optional per-key tool allow/deny/confirm rules, daily/monthly request + estimated-cost budgets, and argument/response secret scanning (`off` / `warn` / `block` / `redact`), enforced deterministically on the `tools/call` path with zero behavior change when nothing is configured on a key. Every policy, budget, and secret-scanning decision is appended to a SHA-256 hash-chained receipt log. See [Gatekeeper, CostGate, and SecretGate](#gatekeeper-costgate-and-secretgate-per-api-key-policy-budgets-secret-scanning-receipts) below.

For the complete design, schemas, rule thresholds, and security model, see [dashboards-alerting-spec.md](dashboards-alerting-spec.md).

## Quickstart: calling a registered server

After registering a server and creating an API key in `/dashboard`, authenticate gateway requests with `X-API-Key: <your-api-key>` (or `Authorization: Bearer <your-api-key>`). Full key values are shown once at creation and are never displayed again.

List tools (`tools/list`):

```bash
curl -X POST https://mcpgate-cloud.fly.dev/mcp/<user-id>/<server-name> \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: <your-api-key>' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Call a tool (`tools/call`, e.g. against `demo-echo`):

```bash
curl -X POST https://mcpgate-cloud.fly.dev/mcp/<user-id>/<server-name> \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: <your-api-key>' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}'
```

## Plans and quotas

mcpgate Cloud enforces hard plan limits with no overage billing: hitting a plan's monthly `tools/call` cap returns HTTP 429 (`-32002 quota exceeded`) until the next UTC month reset or a plan upgrade.

| | Free | Pro ($19/mo, $190/yr) | Team ($49/mo — listed, not yet sold) |
|---|---|---|---|
| `tools/call` quota | 10,000/mo | 250,000/mo | 2,000,000/mo |
| Servers | 5 | 20 | 50 |
| API keys | 3 | 10 | 30 |
| Rate limit | 10 rps/key | 50 rps/key | 200 rps/key |
| Usage history | Current month | 90 days | 1 year |

- **Free** is the default for all new and existing accounts.
- **Pro** is live on the hosted deployment via Stripe Checkout in live mode (monthly or yearly subscription); self-hosted deployments require configuring their own `STRIPE_*` environment variables before billing works.
- **Team** is listed for reference only and is **not yet available for self-serve purchase** (contact / waitlist only; no checkout flow).
- **Usage retention note**: SQLite pruning currently uses a global 90-day window (`UsageRetentionDays = 90`); per-plan retention (1-year retention for Team) will be added when Team launches.

## Usage metering: what counts against the quota

Each plan includes a monthly `tools/call` quota (10,000 on Free, 250,000 on Pro, 2,000,000 on Team) per user per UTC calendar month. Exactly which requests consume that allowance:

**Counts (one per request):**

- A `tools/call` the gateway serves, whether it succeeds, returns a
  JSON-RPC error from your backend, or fails reaching the backend
  (HTTP 502). An errored call still counts — the gateway did the work
  and your backend may have too.
- A `tools/call` answered from the gateway cache. A cache hit saves
  your backend a call; it does not save quota.

**Does not count:**

- `tools/list` — tracked separately on the dashboard, never charged
  against the quota.
- A `tools/call` the gateway refuses before serving it: unknown or
  revoked key (401), unknown user/server (404), a key belonging to
  another user (403), a blocked or out-of-scope tool (403), quota
  already exhausted (429), or per-key rate limit (429).
- A `tools/call` turned away because the backend's circuit breaker
  is open or its health check is failing (HTTP 503). The call was
  never served, so it consumes no quota; it is recorded only in the
  dashboard's 5xx counters.
- Every other MCP method (for example `initialize` and `ping`).

Usage is buffered in memory and flushed to the store every ~10
seconds (or every 1,000 calls), so the dashboard can lag live
traffic by a few seconds. The quota window resets at 00:00 UTC on
the first day of each calendar month.

## Gatekeeper, CostGate, and SecretGate: per-API-key policy, budgets, secret scanning, receipts

All three features are opt-in per API key and enforced on the same
`tools/call` seam in the gateway. A key with no policy, no budget,
and SecretGate mode `off` behaves exactly as before. Configure them
in `/dashboard` or through the session-authenticated JSON API below.

### Tool policy (Gatekeeper)

`GET /api/v1/keys/{id}/policy` and `PUT /api/v1/keys/{id}/policy`
read and replace a key's tool policy: three lists of glob patterns
matched against tool names.

```json
{
  "allowed_tools": ["search_*", "read_*"],
  "denied_tools": ["delete_*"],
  "confirm_required_tools": ["send_*"]
}
```

Evaluation precedence is deterministic:

1. `denied_tools` always wins, even over an explicit confirmation.
   A denied call fails with JSON-RPC error `-32003`.
2. If `allowed_tools` is non-empty, the tool must match at least one
   pattern; otherwise the call is denied (`-32003`).
3. If `confirm_required_tools` matches, the call fails with
   JSON-RPC error `-32004` unless the client retries with the
   `X-Mcpgate-Confirm: true` header.
4. Otherwise the call is allowed. An empty policy allows all tools.

### Spend budgets (CostGate)

`GET /api/v1/keys/{id}/budget` and `PUT /api/v1/keys/{id}/budget`
read and replace a key's budget; `GET /api/v1/budgets` lists every
key's budget with current spend and a burn-rate projection
(`percent_used`, `burn_rate_per_hour`, `projected_exhaustion_at`,
`exhausts_before_reset`).

```json
{
  "daily_request_cap": 1000,
  "monthly_request_cap": 20000,
  "daily_cost_cap_usd": 5.00,
  "monthly_cost_cap_usd": 100.00,
  "default_tool_cost_usd": 0.001,
  "tool_costs": {"expensive_*": 0.05}
}
```

- A cap of `0` disables that cap; when all four caps are `0`, no
  budget enforcement runs for the key.
- Cost caps use configurable per-tool cost **estimates**, not
  provider billing invoices: `tool_costs` glob overrides first, then
  `default_tool_cost_usd`, then the built-in fallback of $0.001 per
  `tools/call`.
- At 80% of any cap, served responses carry
  `X-Mcpgate-Budget-Status: warning` and an
  `X-Mcpgate-Budget-Warning` header, and a `budget_warn` receipt is
  appended.
- At 100% of any cap, further calls are refused with JSON-RPC error
  `-32005` and `X-Mcpgate-Budget-Status: exceeded`. Budget denial
  wins even over an explicit policy allow.

### Secret scanning (SecretGate)

`GET /api/v1/keys/{id}/secret-policy` and
`PUT /api/v1/keys/{id}/secret-policy` read and replace a key's
SecretGate mode; `GET /api/v1/secret-events` lists recent secret
decisions (optional `key_id` and `limit` query params; returns
`events` and `chain_valid`).

```json
{ "mode": "block" }
```

- Modes: `off` (default, scanning disabled), `warn`, `block`, and
  `redact`. Both `tools/call` arguments (before forwarding to the
  backend) and responses (single JSON and SSE streams, before
  returning to the client) are walked deterministically across
  nested objects and arrays. Built-in detectors cover
  `aws_access_key`, `github_token`, `stripe_key`,
  `openai_anthropic_key`, `private_key`, `jwt`, and
  `high_entropy_assignment` — no model in the scan or enforcement
  path.
- `warn` allows the call, attaches `X-Mcpgate-Secret-Status: warning`
  and `X-Mcpgate-Secret-Warning` (on single HTTP responses) plus
  `_mcpgate_secret_warning` in the response result, and appends a
  `secret_warn` receipt.
- `block` rejects with HTTP `403`, JSON-RPC error `-32006`, and
  `X-Mcpgate-Secret-Status: blocked`, and appends a `secret_block`
  receipt. Argument blocks reject before upstream forwarding
  (winning even over an explicit policy allow); response blocks
  reject before the payload leaves the gateway (on SSE streams, a
  `-32006` error event on the stream instead of HTTP `403`).
- `redact` replaces each matched secret span in place with
  `[REDACTED:<type>]`, attaches `X-Mcpgate-Secret-Status: redacted`
  (on single HTTP responses), and appends a `secret_redact`
  receipt.
- Receipts never contain the secret: they record only the detector
  type, JSON path, and a truncated 8-hex-character non-reversible
  SHA-256 fingerprint (`secret:<type>@<path>#<fp8>`). Raw secret
  values never appear in receipts, logs, error messages, warning
  headers, or the dashboard.

### Decision receipts

Every Gatekeeper, CostGate, and SecretGate decision (`allow`,
`deny`, `confirm`, `budget_warn`, `budget_deny`, `secret_warn`,
`secret_block`, `secret_redact`) is appended to a per-user SHA-256
hash-chained receipt log, so later tampering with a stored receipt
breaks chain verification. `GET /api/v1/receipts` returns the most
recent receipts; pass `key_id` to filter to one key and `limit`
(1–500) to bound the page size.

## Running `cmd/cloud`

### Command-line flags

| Flag | Required | Default | Description |
|---|---|---|---|
| `-db` | yes | *(none)* | Path to the SQLite tenant store shared with `mcpgate -cloud`. Process exits with code 1 if omitted. |
| `-addr` | no | `:8081` | Listen address for the control-plane HTTP server. |
| `-gateway-poke-url` | no | `http://127.0.0.1:8080/admin/tenants/reload` | Local gateway endpoint poked (`POST`) after server/key mutations. |
| `-gateway-health-url` | no | `http://127.0.0.1:8080/admin/tenants/health` | Local gateway endpoint polled (`GET`) for per-tenant breaker and 5-minute health snapshots. |

### Example invocation

Use placeholders below; supply real secret values only through your runtime environment or secret manager (never commit them):

```bash
MGK_ENC_KEY="<64-hex-char-aes-256-key>" \
MGK_GITHUB_CLIENT_ID="<github-oauth-client-id>" \
MGK_GITHUB_CLIENT_SECRET="<github-oauth-client-secret>" \
MGK_OAUTH_CALLBACK_URL="https://<app>.fly.dev/auth/github/callback" \
MGK_TENANT_RELOAD_SECRET="<shared-loopback-secret>" \
MGK_PUBLIC_BASE_URL="https://<app>.fly.dev" \
MGK_OPERATOR_KEY="<long-random-operator-secret>" \
MGK_OPERATOR_GITHUB_IDS="44888483" \
MGK_OPERATOR_WEBHOOK_URL="<https-operator-webhook-url>" \
MGK_OPERATOR_WEBHOOK_FORMAT="slack" \
./cloud -db /data/tenants.db -addr :8081
```

## Environment variables

All cloud control-plane environment variables are read with `os.Getenv` at startup, except `MGK_DB_PATH`, which the deploy entrypoint reads. Variables marked **shared with `mcpgate -cloud`** must be set to the same value in both processes.

### `MGK_ENC_KEY`

- **Required:** yes (shared with `mcpgate -cloud`).
- **Format:** 32-byte AES-256 key encoded as 64 hexadecimal characters (for example, output of `openssl rand -hex 32`).
- **Purpose:** Encrypts sensitive columns at rest in SQLite with AES-256-GCM: tenant backend credentials (`servers.auth_*_enc`) and tenant alert webhook URLs and signing secrets (`alert_channels.url_enc`, `alert_channels.secret_enc`).
- **When unset:** `cloud.EncryptionKeyFromEnv` returns an error and `cmd/cloud` exits immediately with code 1.
- **When wrong:** Non-hex values or decoded lengths other than 32 bytes cause startup to exit with code 1. Changing the key on an existing database makes previously encrypted credentials and webhook channels undecryptable.
- **Security:** Never log it, never commit it, and never store it in a configuration file.

### `MGK_GITHUB_CLIENT_ID`

- **Required:** optional at startup; required for GitHub OAuth sign-in.
- **Format:** GitHub OAuth App Client ID string.
- **When unset:** Logs a `WARN` (`GitHub OAuth env vars incomplete: /auth/github/* will return 503`); `/auth/github/login` and `/auth/github/callback` return HTTP 503. `/healthz`, existing sessions, and `MGK_OPERATOR_KEY` API calls continue to work.
- **When wrong:** GitHub rejects the authorization redirect or token exchange (HTTP 502 on `/auth/github/callback`), preventing browser sign-in to `/dashboard` and `/operator`.

### `MGK_GITHUB_CLIENT_SECRET`

- **Required:** optional at startup; required for GitHub OAuth sign-in.
- **Format:** GitHub OAuth App Client Secret string.
- **When unset:** Same as `MGK_GITHUB_CLIENT_ID`: logs a `WARN` and `/auth/github/*` returns HTTP 503.
- **When wrong:** Token exchange with GitHub fails (HTTP 502 on `/auth/github/callback`), preventing browser sign-in.
- **Security:** Secret credential — never log it or commit it.

### `MGK_OAUTH_CALLBACK_URL`

- **Required:** optional at startup; required for GitHub OAuth sign-in.
- **Format:** Absolute callback URL matching the GitHub OAuth App's configured authorization callback URL (e.g. `https://<app>.fly.dev/auth/github/callback`). OAuth requests scope `read:user`.
- **When unset:** Same as `MGK_GITHUB_CLIENT_ID`: logs a `WARN` and `/auth/github/*` returns HTTP 503.
- **When wrong:** GitHub rejects the OAuth redirect with a redirect URI mismatch, or redirects users to the wrong host/path.

### `MGK_TENANT_RELOAD_SECRET`

- **Required:** optional (recommended in production; shared with `mcpgate -cloud`).
- **Format:** Non-empty shared secret string sent in the `X-Tenant-Reload-Secret` header to the gateway's loopback-only `/admin/tenants/reload` and `/admin/tenants/health` endpoints.
- **When unset:** Logs a `WARN`; reload pokes after mutations are disabled (the gateway's 60-second poll still refreshes tenant config), and the gateway health client skips requests and returns no snapshot, so server health shows as `unknown` in `/api/v1/servers` and `/dashboard` (and the evaluator fires `gateway_unreachable` after 3 consecutive ticks).
- **When wrong:** If it does not match the gateway's `MGK_TENANT_RELOAD_SECRET`, the gateway returns HTTP 401 on reload pokes and health fetches (logged as `WARN`, non-fatal); reloads fall back to the 60-second poll and server health stays `unknown`.
- **Security:** Never log it and never commit it.

### `MGK_PUBLIC_BASE_URL`

- **Required:** optional.
- **Format:** Public origin URL (e.g. `https://<app>.fly.dev`). Surrounding whitespace and any trailing `/` are trimmed.
- **Purpose:** Used to build `dashboard_url` (`<MGK_PUBLIC_BASE_URL>/dashboard`) in alert webhook payloads (including test webhooks) and to prefix displayed gateway paths on `/dashboard`.
- **When unset:** Alert webhook payloads carry an empty `dashboard_url` (no link appended to Slack/Discord summaries), and dashboard server paths render without an origin prefix.
- **When wrong:** Alert notifications and displayed gateway URLs contain broken or incorrect links.

### `MGK_OPERATOR_WEBHOOK_URL`

- **Required:** optional.
- **Format:** Public `https://` webhook URL (for example, a Slack or Discord incoming webhook or a generic HTTPS receiver). Surrounding whitespace is trimmed.
- **When unset:** Operator-scope alerts emit only a structured `WARN` log line (`msg="operator alert"`) and make no outbound HTTP call (the delivery row is marked `suppressed`).
- **When wrong:** Non-`https` URLs or URLs resolving to loopback, private, or link-local/metadata addresses are rejected by the SSRF guard (`error_class="ssrf_blocked"`). Unreachable endpoints or non-2xx responses (including 3xx redirects, which are not followed) fail with retry backoff (`1m`, `5m`, `30m`, up to 4 attempts total) and log `WARN` with `error_class` only. Operator env deliveries do not send an HMAC signature header.
- **Security:** Treat as a bearer secret (especially Slack/Discord webhook URLs). It is never logged and never returned in any API response or HTML page.

### `MGK_OPERATOR_WEBHOOK_FORMAT`

- **Required:** optional (only relevant when `MGK_OPERATOR_WEBHOOK_URL` is set).
- **Format:** `json`, `slack`, or `discord` (trimmed and lowercased on load).
  - `json`: version 1 structured JSON alert payload (`webhookPayload`).
  - `slack`: `{"text": "<summary>"}`.
  - `discord`: `{"content": "<summary>"}`.
- **Default when unset:** `json`.
- **When wrong:** Any value other than `""`, `json`, `slack`, or `discord` causes webhook payload formatting to fail with an unsupported format error; every operator delivery attempt fails (`error_class="conn"`, retried up to 4 attempts before marking `failed`) without crashing the control plane.

### `MGK_OPERATOR_KEY`

- **Required:** optional (shared with `mcpgate -cloud`, which also uses it for `/metrics` and `/admin/*`).
- **Format:** Long random secret string (placeholder: `MGK_OPERATOR_KEY=<a long random secret>`). Compared in constant time (`subtle.ConstantTimeCompare`).
- **Usage:** Accepted **only** via the `X-API-Key` or `Authorization: Bearer` request header on `/api/v1/operator/*`. Never accepted via a `?key=` query parameter or a cookie, and never accepted for `GET /operator` HTML. All `/api/v1/operator/*` responses set `Cache-Control: no-store`.
- **When unset:** Disables operator key authentication (fail closed); key-based requests to `/api/v1/operator/*` return HTTP 401 (allowlisted GitHub sessions still work if `MGK_OPERATOR_GITHUB_IDS` is set).
- **When wrong:** Mismatched keys return HTTP 401 on `/api/v1/operator/*`.
- **Security:** Read from env only. Never logged, never returned in any response, and never committed.

### `MGK_OPERATOR_GITHUB_IDS`

- **Required:** optional.
- **Format:** Comma-separated list of positive numeric GitHub user IDs (whitespace trimmed; empty entries skipped). Numeric IDs are used rather than usernames because GitHub logins can be renamed.
  - Deploy example for owner `sunwen1983`: `MGK_OPERATOR_GITHUB_IDS=44888483` (GitHub user ID `44888483`, verified via the GitHub API on 2026-12-08; supplied via env only and not hardcoded in Go).
- **When unset:** Disables operator session authentication (fail closed). `GET /operator` returns HTTP 404 for all users, and GitHub sessions cannot access `/api/v1/operator/*`.
- **When wrong:** Non-numeric or non-positive entries are ignored with a `WARN` log (`ignoring invalid MGK_OPERATOR_GITHUB_IDS entry`). If an operator's GitHub ID is missing or mistyped, their signed-in session receives HTTP 404 on `/operator` and HTTP 401 on `/api/v1/operator/*`.
- **Security:** Numeric GitHub IDs are not secrets, but configuring the allowlist strictly via environment variable keeps it out of the database and uneditable from any UI.

### `MGK_DB_PATH`

- **Required:** optional (deploy entrypoint only; the Go binaries take the path as a flag instead — `mcpgate -cloud <path>` and `cloud -db <path>`).
- **Format:** Filesystem path to the shared SQLite tenant store.
- **Purpose:** `deploy/entrypoint.sh` reads it once and passes the same path to both processes, so the gateway and control plane always open the same database. The hosted deployment sets it to `/data/tenants.db` on the Fly volume (see `fly.toml`).
- **When unset:** Defaults to `/data/tenants.db`. Point it at a persistent volume in production — on an ephemeral filesystem, accounts, servers, API keys, and usage are lost on redeploy.

### Stripe billing environment variables

Stripe billing is optional. When `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, or the relevant price ID is unset, the dashboard still displays the plans table with "Billing not yet enabled", hides upgrade buttons, and `/api/v1/billing/*` returns HTTP 503 cleanly. Set `MGK_PUBLIC_BASE_URL` in production so Checkout and Billing Portal return URLs never rely on the incoming `Host` header. Never commit real test or live Stripe keys to the repository.

- **`STRIPE_SECRET_KEY`**: Stripe API secret key (`sk_test_...` in test mode, `sk_live_...` in live mode). Required for `POST /api/v1/billing/checkout` and `POST /api/v1/billing/portal`. Never logged or returned in any response.
- **`STRIPE_WEBHOOK_SECRET`**: Stripe webhook endpoint signing secret (`whsec_...`). Required for `POST /api/v1/billing/webhook`; requests with missing, invalid, or expired (`> 5m`) `Stripe-Signature` headers are rejected with HTTP 400.
- **`STRIPE_PRICE_PRO_MONTHLY`**: Stripe recurring monthly Price ID (`price_...`) for the Pro $19/mo plan.
- **`STRIPE_PRICE_PRO_YEARLY`**: Stripe recurring yearly Price ID (`price_...`) for the Pro $190/yr plan.

## Stripe billing setup (test mode and going live)

### 1. Create Pro products and prices in Stripe (Test mode)

1. Open the Stripe Dashboard in **Test mode** and create a product named **mcpgate Cloud Pro**.
2. Add two recurring prices to that product:
   - **$19 USD / month** → copy its Price ID into `STRIPE_PRICE_PRO_MONTHLY`.
   - **$190 USD / year** → copy its Price ID into `STRIPE_PRICE_PRO_YEARLY`.
3. Enable the **Stripe Customer Portal** under **Settings → Billing → Customer portal** (Test mode) so Pro subscribers can manage or cancel their subscription from `/dashboard`.

### 2. Configure the webhook endpoint

Point a Stripe webhook endpoint at:

```text
POST https://<your-host>/api/v1/billing/webhook
```

Subscribe to these three events:

- `checkout.session.completed` (upgrades account to `pro`, stores `stripe_customer_id` and `stripe_subscription_id`)
- `customer.subscription.updated` (`active` / `trialing` → `pro`; `canceled` / `unpaid` / `past_due` / `incomplete_expired` / `paused` → `free`)
- `customer.subscription.deleted` (reverts account to `free`)

Copy the endpoint's signing secret (`whsec_...`) into `STRIPE_WEBHOOK_SECRET`. Webhook handling is idempotent: delivering the same event multiple times results in the same plan state.

### 3. Local test-mode walkthrough with Stripe CLI

1. Start the Stripe CLI webhook forwarder:

```bash
stripe listen --forward-to http://127.0.0.1:8081/api/v1/billing/webhook
```

2. Export the printed `whsec_...` along with your test secret key and test Price IDs when starting `cmd/cloud`:

```bash
STRIPE_SECRET_KEY="sk_test_<your-test-key>" \
STRIPE_WEBHOOK_SECRET="whsec_<from-stripe-listen>" \
STRIPE_PRICE_PRO_MONTHLY="price_<test-monthly-id>" \
STRIPE_PRICE_PRO_YEARLY="price_<test-yearly-id>" \
./cloud -db /tmp/tenants.db -addr :8081
```

3. Sign in to `/dashboard` and click **Upgrade to Pro ($19/mo)** (or **Upgrade to Pro ($190/yr)**).
4. Complete Stripe Checkout using Stripe's test card `4242 4242 4242 4242` with any future expiration date and 3-digit CVC.
5. Stripe redirects back to `/dashboard?billing=success` and delivers `checkout.session.completed` via `stripe listen`. Reload `/dashboard` to confirm the badge shows **Pro plan**, quota is `250,000`, server cap is `20`, and API key cap is `10`.
6. Click **Manage subscription** to open the Stripe Billing Portal and cancel the subscription (or trigger cancellation in the Stripe Dashboard). Once `customer.subscription.deleted` arrives, the account returns to **Free plan** (`10,000` quota, `5` servers, `3` keys).

### 4. Going live on Fly.io

No code changes are required to switch from test mode to live mode:

1. Recreate the **mcpgate Cloud Pro** product and `$19/mo` + `$190/yr` prices in Stripe **Live mode**, and enable the live Customer Portal.
2. Register the live webhook endpoint `https://mcpgate-cloud.fly.dev/api/v1/billing/webhook` for `checkout.session.completed`, `customer.subscription.updated`, and `customer.subscription.deleted`.
3. Set the four live secrets in Fly (never commit values):

```bash
flyctl secrets set \
  STRIPE_SECRET_KEY="sk_live_<live-secret-key>" \
  STRIPE_WEBHOOK_SECRET="whsec_<live-webhook-secret>" \
  STRIPE_PRICE_PRO_MONTHLY="price_<live-monthly-id>" \
  STRIPE_PRICE_PRO_YEARLY="price_<live-yearly-id>"
```

Fly restarts the Machine with the live secrets and billing switches immediately to live mode. Team remains non-purchasable until explicitly enabled in code.

## Operator metrics (cloud mode)

In cloud mode the gateway's `GET /metrics` (Prometheus) accepts only
the operator key (`MGK_OPERATOR_KEY`); tenant keys get HTTP 401, and
with no operator key set the endpoint is closed to everyone. On top
of the self-hosted metrics in the README table, cloud mode exports:

| Metric | Labels | Meaning |
|---|---|---|
| `mcpgate_cloud_requests_rejected_total` | `reason` | Requests rejected before the body is read, by reason: `unauthorized`, `unknown_backend`, `wrong_tenant`, `quota_exceeded` |
| `mcpgate_cloud_tenant_backends` | — | Tenant backends currently loaded in the gateway |
| `mcpgate_cloud_tenant_breakers` | `state` | Tenant backends per circuit-breaker state (`closed`, `half_open`, `open`) |
| `mcpgate_cloud_tenant_breaker_state` | `user_id`, `server` | Per-tenant-backend breaker state: `0` closed, `1` half-open, `2` open |
| `mcpgate_cloud_usage_flush_total` | `result` | Usage-buffer flush attempts by outcome (`ok`, `error`) |
| `mcpgate_cloud_usage_pending_calls` | — | Buffered `tools/call` count not yet flushed to the store |
| `mcpgate_cloud_tenant_refresh_total` | `trigger`, `result` | Tenant-registry refresh attempts by trigger (`poke`, `poll`, `startup`) and outcome (`ok`, `error`) |

The two usage series are the metering health check:
`mcpgate_cloud_usage_pending_calls` should return to (near) zero
between flushes, and any sustained growth in
`mcpgate_cloud_usage_flush_total{result="error"}` means served calls
are not reaching the store — quota counts will lag until it recovers.
A rising `mcpgate_cloud_requests_rejected_total{reason="quota_exceeded"}`
is tenants hitting their monthly cap, not an outage.

## Deploy status

mcpgate Cloud runs on fly.io (app `mcpgate-cloud`,
`https://mcpgate-cloud.fly.dev`, region `sjc`, shared-cpu-1x 256MB).
SQLite lives on the Fly volume `mcpgate_data` mounted at `/data`
(`MGK_DB_PATH=/data/tenants.db`, see `fly.toml`), so accounts, servers,
API keys, and usage survive redeploys — verified by deploying twice and
confirming the data was intact. The image is built from
`Dockerfile.cloud` and runs `deploy/entrypoint.sh`: loopback-only echo
backend on `127.0.0.1:9000`, cloud-mode gateway on `:8080`, control
plane on `:8081` (which proxies `/mcp/*` to the gateway, so tenant URLs
need no port). Hosted Cloud is an early M1 deployment; for production
traffic you cannot afford to lose, self-host mcpgate.

Live hosted features:

- **GitHub OAuth, dashboard, and metering**: Sign in at `/login`; the
  dashboard shows plan usage/quota, servers, API keys, and alerts.
  Metering is verified end to end (a served `tools/call` increments
  usage and quota; `tools/list` does not count).
- **Dashboard quickstart, plan table, and Stripe billing** (deployed
  Dec 28, 2026): Stripe is in **live mode** on the hosted deployment,
  and Upgrade has been verified to open Stripe Checkout; the webhook
  signing secret was rotated Dec 29, 2026. Team remains listed as coming
  soon and is not self-serve purchasable. Self-hosted deployments still
  need their own `STRIPE_*` environment variables before billing works
  (see the billing setup section above).
- **Gatekeeper and CostGate** (deployed Dec 29, 2026): Per-API-key tool
  policy, spend budgets, and hash-chained receipts are live.
- **SecretGate** (deployed Dec 31, 2026): Per-API-key secret scanning
  and redaction are live; the `/api/v1/keys/{id}/secret-policy` and
  `/api/v1/secret-events` endpoints were verified live (HTTP 401
  unauthenticated).

Secrets configured for live operation (names only, never values):
`MGK_ENC_KEY`, `MGK_GITHUB_CLIENT_ID`, `MGK_GITHUB_CLIENT_SECRET`,
`MGK_OAUTH_CALLBACK_URL=https://mcpgate-cloud.fly.dev/auth/github/callback`,
`MGK_OPERATOR_KEY`, `MGK_OPERATOR_GITHUB_IDS` (operator allowlist),
`MGK_TENANT_RELOAD_SECRET` (shared by gateway + control plane for the
`POST /admin/tenants/reload` poke, header `X-Tenant-Reload-Secret`),
`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`,
`STRIPE_PRICE_PRO_MONTHLY`, `STRIPE_PRICE_PRO_YEARLY`.

Manual acceptance checks from
[dashboards-alerting-spec.md](dashboards-alerting-spec.md) (§7 Slice
D18) still **to do**:

1. Send a live `POST /api/v1/alert-channel/test` to a real Slack or Discord webhook and confirm delivery.
2. Verify `GET /operator` loads for the allowlisted GitHub account and returns HTTP 404 for a second, non-allowlisted GitHub account.
3. Force a `quota_80` alert on a test tenant and verify it appears in `/dashboard` and arrives at the configured webhook within 2 evaluator ticks.
4. Restart the Machine and confirm no duplicate alert notifications are sent.
