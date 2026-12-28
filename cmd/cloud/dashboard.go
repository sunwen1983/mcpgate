package main

import (
	"bytes"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

const (
	sqliteDisclosureText     = "M1 Beta Notice: Data is stored in a single SQLite database on one persistent volume with no automated backups yet. Volume loss means data loss (you can re-register servers and issue new API keys). Automated backups are planned for M2."
	defaultQuickstartBaseURL = "https://mcpgate-cloud.fly.dev"
	publicQuickstartDocURL   = "https://github.com/sunwen1983/mcpgate#quickstart"
)

var (
	dashboardTmpl = template.Must(template.New("dashboard").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcpgate Cloud Dashboard</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; max-width: 960px; margin: 2rem auto; padding: 0 1rem; color: #111; line-height: 1.5; }
  header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #ddd; padding-bottom: 1rem; margin-bottom: 1.5rem; }
  section { margin-bottom: 2rem; }
  table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; }
  th, td { text-align: left; padding: 0.5rem; border-bottom: 1px solid #eee; font-size: 0.92rem; }
  code { background: #f4f4f6; padding: 0.15rem 0.35rem; border-radius: 4px; font-size: 0.88rem; }
  pre { background: #f4f4f6; padding: 0.75rem 1rem; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; margin: 0.4rem 0 0.9rem; }
  pre code { background: none; padding: 0; font-size: inherit; }
  .snippet-header { display: flex; justify-content: space-between; align-items: center; margin-top: 0.75rem; }
  button { padding: 0.4rem 0.8rem; cursor: pointer; border: 1px solid #ccc; border-radius: 4px; background: #fff; }
  button.primary { background: #111; color: #fff; border-color: #111; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; }
  .card { border: 1px solid #ddd; border-radius: 6px; padding: 1rem; }
  .muted { color: #555; font-size: 0.85rem; }
  .quota-bar { background: #e5e7eb; border-radius: 999px; height: 10px; overflow: hidden; margin: 0.5rem 0; }
  .quota-bar-fill { height: 100%; border-radius: 999px; }
  .quota-ok { background: #334155; }
  .quota-warning { background: #d97706; }
  .quota-exhausted { background: #dc2626; }
  .quota-exhausted-note { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; padding: 0.5rem 0.75rem; border-radius: 4px; margin-top: 0.5rem; font-size: 0.88rem; }
  .trend-chart { display: flex; align-items: flex-end; gap: 3px; height: 96px; padding-top: 0.5rem; border-bottom: 1px solid #ddd; }
  .trend-bar { flex: 1; background: #e2e8f0; border-radius: 2px 2px 0 0; min-height: 2px; }
  .trend-bar-active { background: #334155; }
  .trend-axis { display: flex; justify-content: space-between; font-size: 0.8rem; color: #555; margin-top: 0.35rem; }
  .health-badge { display: inline-block; padding: 0.1rem 0.45rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; }
  .health-healthy { background: #dcfce7; color: #166534; }
  .health-degraded { background: #fef3c7; color: #92400e; }
  .health-down { background: #fee2e2; color: #991b1b; }
  .health-unknown { background: #e5e7eb; color: #374151; }
  .plan-badge { display: inline-block; padding: 0.1rem 0.5rem; border-radius: 999px; font-size: 0.8rem; font-weight: 600; margin-left: 0.4rem; vertical-align: middle; }
  .plan-free { background: #e5e7eb; color: #374151; }
  .plan-pro { background: #dbeafe; color: #1e40af; }
  .plan-team { background: #ede9fe; color: #5b21b6; }
  .billing-notice { background: #eff6ff; border: 1px solid #bfdbfe; color: #1e3a8a; padding: 0.75rem 1rem; border-radius: 6px; margin-bottom: 1.5rem; font-size: 0.92rem; }
  .plan-actions { display: flex; flex-wrap: wrap; gap: 0.4rem; }
  .alert { background: #fff8e1; border: 1px solid #f0c36d; padding: 0.75rem 1rem; border-radius: 6px; margin: 1rem 0; display: none; }
  .alert-banners { display: flex; flex-direction: column; gap: 0.6rem; margin-bottom: 1.5rem; }
  .alert-banner { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding: 0.75rem 1rem; border-radius: 6px; border: 1px solid #f0c36d; background: #fff8e1; color: #78350f; }
  .alert-banner-danger { border-color: #fecaca; background: #fef2f2; color: #991b1b; }
  .alert-banner-text { flex: 1; font-size: 0.92rem; }
  .form-row { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.75rem; }
  input, select { padding: 0.4rem; border: 1px solid #ccc; border-radius: 4px; }
  footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #ddd; font-size: 0.85rem; color: #555; }
</style>
</head>
<body>
<header>
  <div>
    <strong>mcpgate Cloud</strong> &middot; Signed in as <strong>{{.User.GitHubLogin}}</strong> (<code>{{.User.ID}}</code>)
    <span class="plan-badge plan-{{.Plan.ID}}">{{.Plan.Name}} plan</span>
  </div>
  <a href="/auth/logout">Sign out</a>
</header>

<div id="flash" class="alert" role="status"></div>

{{if .BillingNotice}}
<div class="billing-notice" role="status">{{.BillingNotice}}</div>
{{end}}

{{if .Alerts}}
<div id="alert-banners" class="alert-banners" role="region" aria-label="Active alerts">
  {{range .Alerts}}
  <div class="alert-banner{{if eq .Severity "danger"}} alert-banner-danger{{end}}" data-alert-id="{{.ID}}" role="alert">
    <div class="alert-banner-text">{{.Message}}</div>
    <button type="button" onclick="ackAlert('{{.ID}}')">Dismiss</button>
  </div>
  {{end}}
</div>
{{end}}

<section>
  <h2>Usage</h2>
  <div class="cards">
    <div class="card">
      <div><strong>Today ({{.Usage.Today.Day}})</strong></div>
      <div>Tool calls: <strong>{{.Usage.Today.Calls}}</strong></div>
      <div>tools/list calls: {{.Usage.Today.ListCalls}}</div>
      <div>Errors: {{.Usage.Today.Errors}} &middot; Total ms: {{.Usage.Today.TotalMS}}</div>
    </div>
    <div class="card">
      <div><strong>This Month ({{.Usage.Month.Month}})</strong></div>
      <div>Quota used: <strong>{{.Quota.UsedText}} / {{.Quota.QuotaText}}</strong> tools/call ({{.Quota.PercentText}})</div>
      <div class="quota-bar" role="progressbar" aria-valuenow="{{.Usage.Month.Used}}" aria-valuemin="0" aria-valuemax="{{.Usage.Month.Quota}}" aria-label="Monthly quota used">
        <div class="quota-bar-fill {{.Quota.BarClass}}" style="{{.Quota.BarWidthStyle}}"></div>
      </div>
      <div>Remaining: <strong>{{.Quota.RemainingText}}</strong> &middot; Resets {{.Quota.ResetText}}</div>
      <div>tools/list calls: {{.Usage.Month.ListCalls}} (unmetered)</div>
      <div>Errors: {{.Usage.Month.Errors}} &middot; Total ms: {{.Usage.Month.TotalMS}}</div>
      <div class="muted">Counts update within ~10 seconds.</div>
      {{if .Quota.Exhausted}}
      <div class="quota-exhausted-note">Calls to all your servers return HTTP 429 (<code>-32002 quota exceeded</code>) until the reset date. This includes <code>tools/list</code>.{{if and (eq .Plan.ID "free") .Billing.CheckoutEnabled}} Upgrade to Pro below for {{.Billing.ProQuotaText}} calls/month.{{end}}</div>
      {{end}}
    </div>
  </div>
</section>

<section>
  <h2>Per-Server Usage ({{.Usage.Month.Month}})</h2>
  {{if .UsageServers}}
  <table id="per-server-usage">
    <thead>
      <tr>
        <th>Server</th>
        <th>Today Calls</th>
        <th>Month Calls</th>
        <th>Month Errors</th>
        <th>Error %</th>
        <th>Avg Latency</th>
        <th>Month tools/list (unmetered)</th>
        <th>Quota Share</th>
      </tr>
    </thead>
    <tbody>
    {{range .UsageServers}}
      <tr>
        <td><code>{{.Name}}</code></td>
        <td>{{.TodayCallsText}}</td>
        <td>{{.MonthCallsText}}</td>
        <td>{{.ErrorsText}}</td>
        <td>{{.ErrorRateText}}</td>
        <td>{{.AvgLatencyText}}</td>
        <td>{{.ListCallsText}}</td>
        <td>{{.QuotaShareText}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No servers registered yet.</p>
  {{end}}
  {{if gt .UnattributedCalls 0}}
  <p class="muted">Deleted servers also accounted for {{.UnattributedCallsText}} tool calls this month (included in quota total).</p>
  {{end}}
</section>

<section>
  <h2>Daily Trend (Last 30 Days)</h2>
  <div class="trend-chart" role="img" aria-label="Daily tool calls over the last 30 days">
    {{range .Trend.Days}}
    <div class="trend-bar{{if gt .Calls 0}} trend-bar-active{{end}}" style="{{.HeightStyle}}" title="{{.Day}}: {{.CallsText}} calls" data-day="{{.Day}}" data-calls="{{.Calls}}"></div>
    {{end}}
  </div>
  <div class="trend-axis">
    <span>{{.Trend.StartDay}}</span>
    <span>Peak: {{.Trend.PeakText}} calls/day</span>
    <span>{{.Trend.EndDay}}</span>
  </div>
</section>

<section>
  <h2>Registered Servers ({{len .Servers}} / {{.MaxServers}})</h2>
  <p>
    <button type="button" class="primary" onclick="addDemoServer()">Add demo server</button>
    <span>Registers the built-in <code>demo-echo</code> MCP backend so you can test immediately.</span>
  </p>
  {{if .Servers}}
  <table id="registered-servers">
    <thead>
      <tr><th>Name</th><th>Health</th><th>Gateway URL</th><th>Upstream</th><th>Auth</th><th>Timeout</th><th></th></tr>
    </thead>
    <tbody>
    {{range .Servers}}
      <tr>
        <td><code>{{.Name}}</code></td>
        <td>
          <span class="health-badge health-{{.HealthView.State}}">{{.HealthView.State}}</span>
          {{if .HealthView.ShowTimes}}
          <div class="muted">Last success: {{.HealthView.LastSuccessText}}</div>
          <div class="muted">Last failure: {{.HealthView.LastFailureText}}</div>
          {{end}}
        </td>
        <td><code>{{$.BaseURL}}{{.GatewayPath}}</code></td>
        <td><code>{{.URL}}</code></td>
        <td>{{if .AuthType}}{{.AuthType}}{{else}}none{{end}}</td>
        <td>{{.TimeoutMS}} ms</td>
        <td><button type="button" onclick="deleteServer('{{.ID}}')">Delete</button></td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No servers registered yet. Click <strong>Add demo server</strong> or register a remote Streamable HTTP MCP server below.</p>
  {{end}}
  <form class="form-row" onsubmit="createServer(event)">
    <input name="name" placeholder="server name (e.g. github)" required>
    <input name="url" placeholder="https://example.com/mcp" required style="min-width: 260px;">
    <select name="auth_type">
      <option value="">No auth</option>
      <option value="bearer">Bearer token</option>
      <option value="basic">Basic auth</option>
    </select>
    <input name="auth_token" type="password" placeholder="bearer token (optional)">
    <button type="submit">Add server</button>
  </form>
</section>

<section>
  <h2>API Keys (<span id="api-keys-count">{{len .UsageKeys}}</span> / {{.MaxKeys}})</h2>
  <p>Full key values are shown once at creation or rotation and never stored in plaintext.</p>
  {{if .UsageKeys}}
  <table id="api-keys-table">
    <thead>
      <tr>
        <th>Name</th>
        <th>Prefix</th>
        <th>Status</th>
        <th>Today Calls</th>
        <th>Month Calls</th>
        <th>Rate Limited</th>
        <th>Last Used</th>
        <th>Actions</th>
      </tr>
    </thead>
    <tbody>
    {{range .UsageKeys}}
      <tr data-key-id="{{.ID}}">
        <td>{{.Name}}</td>
        <td><code>{{.KeyPrefix}}...</code></td>
        <td>{{if .Revoked}}Revoked{{else}}Active{{end}}</td>
        <td>{{.TodayCallsText}}</td>
        <td>{{.MonthCallsText}}</td>
        <td>{{.RateLimitedText}}</td>
        <td>{{if .LastUsedAt}}{{.LastUsedAt.Format "2006-01-02 15:04 UTC"}}{{else}}never{{end}}</td>
        <td>
          {{if not .Revoked}}
          <button type="button" onclick="rollKey('{{.ID}}')">Roll</button>
          <button type="button" onclick="revokeKey('{{.ID}}')">Revoke</button>
          {{end}}
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p id="no-api-keys">No API keys yet.</p>
  {{end}}
  <form class="form-row" onsubmit="createKey(event)">
    <input name="name" placeholder="key name (e.g. claude-desktop)">
    <button type="submit">Create API key</button>
  </form>
</section>

<section id="quickstart">
  <h2>Quickstart</h2>
  <p>Authenticate requests with <code>X-API-Key: &lt;your-api-key&gt;</code> (or <code>Authorization: Bearer &lt;your-api-key&gt;</code>). Replace <code>&lt;your-api-key&gt;</code> with the key shown once at creation.</p>
  <div class="snippet-header">
    <strong>List tools (<code>tools/list</code>)</strong>
    <button type="button" onclick="copySnippet('qs-tools-list', this)">Copy</button>
  </div>
  <pre><code id="qs-tools-list">curl -X POST {{.QuickstartURL}} \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: &lt;your-api-key&gt;' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</code></pre>
  <div class="snippet-header">
    <strong>Call a tool (<code>tools/call</code>, e.g. <code>demo-echo</code>)</strong>
    <button type="button" onclick="copySnippet('qs-tools-call', this)">Copy</button>
  </div>
  <pre><code id="qs-tools-call">curl -X POST {{.QuickstartURL}} \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: &lt;your-api-key&gt;' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}'</code></pre>
</section>

<section id="plans">
  <h2>Plans &amp; Billing <span class="plan-badge plan-{{.Plan.ID}}">{{.Plan.Name}} plan</span></h2>
  <p class="muted">No overage billing: reaching your monthly quota returns HTTP 429 until the next UTC month reset or a plan upgrade.</p>
  <table id="plans-table">
    <thead>
      <tr>
        <th>Feature</th>
        {{range .Plans}}
        <th>{{.Name}} ({{.PriceText}})</th>
        {{end}}
      </tr>
    </thead>
    <tbody>
      <tr>
        <td><code>tools/call</code> quota</td>
        {{range .Plans}}<td>{{.QuotaText}}</td>{{end}}
      </tr>
      <tr>
        <td>Servers</td>
        {{range .Plans}}<td>{{.MaxServers}}</td>{{end}}
      </tr>
      <tr>
        <td>API keys</td>
        {{range .Plans}}<td>{{.MaxKeys}}</td>{{end}}
      </tr>
      <tr>
        <td>Rate limit</td>
        {{range .Plans}}<td>{{.RateLimitText}}</td>{{end}}
      </tr>
      <tr>
        <td>Usage history</td>
        {{range .Plans}}<td>{{.HistoryLabel}}</td>{{end}}
      </tr>
      <tr>
        <td>Status / Action</td>
        {{range .Plans}}
        <td>
          {{if eq .ID "free"}}
            {{if .IsCurrent}}<strong>Current plan</strong>{{else}}<span class="muted">Included</span>{{end}}
          {{else if eq .ID "pro"}}
            {{if .IsCurrent}}
              <div class="plan-actions">
                <strong>Current plan</strong>
                {{if $.Billing.CanOpenPortal}}
                <button type="button" onclick="openBillingPortal()">Manage subscription</button>
                {{end}}
              </div>
            {{else if eq $.Plan.ID "team"}}
              <span class="muted">Included</span>
            {{else if $.Billing.CheckoutEnabled}}
              <div class="plan-actions">
                {{if $.Billing.MonthlyEnabled}}
                <button type="button" class="primary" onclick="startCheckout('monthly')">Upgrade to Pro ({{$.Billing.ProMonthlyText}})</button>
                {{end}}
                {{if $.Billing.YearlyEnabled}}
                <button type="button" onclick="startCheckout('yearly')">Upgrade to Pro ({{$.Billing.ProYearlyText}})</button>
                {{end}}
              </div>
            {{else}}
              <span class="muted">Billing not yet enabled</span>
            {{end}}
          {{else}}
            {{if .IsCurrent}}<strong>Current plan</strong>{{else}}<span class="muted">Contact / waitlist (not yet available for self-serve)</span>{{end}}
          {{end}}
        </td>
        {{end}}
      </tr>
    </tbody>
  </table>
</section>

<section id="alerts-section">
  <h2>Alerts (Last 30 Days)</h2>
  {{if .AlertHistory}}
  <table id="alerts-table">
    <thead>
      <tr>
        <th>Rule</th>
        <th>Subject</th>
        <th>State</th>
        <th>Fired</th>
        <th>Resolved</th>
        <th>Acknowledged</th>
        <th>Delivered</th>
      </tr>
    </thead>
    <tbody>
    {{range .AlertHistory}}
      <tr data-alert-id="{{.ID}}">
        <td><code>{{.Rule}}</code></td>
        <td>{{.SubjectLabel}}</td>
        <td>{{.State}}</td>
        <td>{{.FiredText}}</td>
        <td>{{.ResolvedText}}</td>
        <td>{{.AckedText}}</td>
        <td>{{.DeliveredText}}</td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{else}}
  <p>No alerts in the last 30 days.</p>
  {{end}}
</section>

<footer>
  <p>{{.Disclosure}}</p>
</footer>

<script>
function showFlash(msg) {
  var el = document.getElementById('flash');
  el.textContent = msg;
  el.style.display = 'block';
}
async function apiCall(method, url, body) {
  var opts = { method: method, headers: {} };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  var res = await fetch(url, opts);
  var data = await res.json().catch(function() { return {}; });
  if (!res.ok) {
    showFlash('Error: ' + (data.error || res.statusText));
    return null;
  }
  return data;
}
async function addDemoServer() {
  var data = await apiCall('POST', '/api/v1/servers/demo');
  if (data) location.reload();
}
async function createServer(e) {
  e.preventDefault();
  var fd = new FormData(e.target);
  var payload = {
    name: fd.get('name'),
    url: fd.get('url'),
    auth_type: fd.get('auth_type'),
    auth_token: fd.get('auth_token')
  };
  var data = await apiCall('POST', '/api/v1/servers', payload);
  if (data) location.reload();
}
async function deleteServer(id) {
  var data = await apiCall('DELETE', '/api/v1/servers/' + encodeURIComponent(id));
  if (data) location.reload();
}
// Create/roll cannot location.reload() like the other actions: the
// reload would wipe the shown-once key from the flash. Update the
// keys table in place instead so the new key is visible immediately
// (D18 acceptance: the list needed a manual refresh to show it).
function appendKeyRow(data) {
  var table = document.getElementById('api-keys-table');
  if (!table) {
    table = document.createElement('table');
    table.id = 'api-keys-table';
    var head = table.createTHead().insertRow();
    ['Name', 'Prefix', 'Status', 'Today Calls', 'Month Calls', 'Rate Limited', 'Last Used', 'Actions'].forEach(function(h) {
      var th = document.createElement('th');
      th.textContent = h;
      head.appendChild(th);
    });
    table.createTBody();
    var empty = document.getElementById('no-api-keys');
    if (empty) empty.replaceWith(table);
  }
  var row = table.tBodies[0].insertRow();
  row.setAttribute('data-key-id', data.id);
  var cells = [data.name, null, 'Active', '0', '0', '0', 'never', null];
  cells.forEach(function(text) {
    var td = row.insertCell();
    if (text !== null) td.textContent = text;
  });
  var code = document.createElement('code');
  code.textContent = data.key_prefix + '...';
  row.cells[1].appendChild(code);
  [['Roll', rollKey], ['Revoke', revokeKey]].forEach(function(pair) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = pair[0];
    btn.addEventListener('click', function() { pair[1](data.id); });
    row.cells[7].appendChild(btn);
    row.cells[7].appendChild(document.createTextNode(' '));
  });
  var count = document.getElementById('api-keys-count');
  if (count) count.textContent = String(parseInt(count.textContent, 10) + 1);
}
function markKeyRevoked(id) {
  if (!id) return;
  var row = document.querySelector('tr[data-key-id="' + id + '"]');
  if (!row) return;
  row.cells[2].textContent = 'Revoked';
  row.cells[7].textContent = '';
}
async function createKey(e) {
  e.preventDefault();
  var fd = new FormData(e.target);
  var data = await apiCall('POST', '/api/v1/keys', { name: fd.get('name') });
  if (data && data.key) {
    appendKeyRow(data);
    showFlash('New API key (shown once — copy now): ' + data.key);
    e.target.reset();
  }
}
async function rollKey(id) {
  var data = await apiCall('POST', '/api/v1/keys/' + encodeURIComponent(id) + '/roll');
  if (data && data.key) {
    markKeyRevoked(data.revoked_key_id);
    appendKeyRow(data);
    showFlash('Rolled API key (old key revoked; copy new key now): ' + data.key);
  }
}
async function revokeKey(id) {
  var data = await apiCall('POST', '/api/v1/keys/' + encodeURIComponent(id) + '/revoke');
  if (data) location.reload();
}
async function ackAlert(id) {
  var data = await apiCall('POST', '/api/v1/alerts/' + encodeURIComponent(id) + '/ack', {});
  if (data) location.reload();
}
{{if and .Billing.CheckoutEnabled (eq .Plan.ID "free")}}
async function startCheckout(interval) {
  var data = await apiCall('POST', '/api/v1/billing/checkout', { interval: interval });
  if (data && data.url) window.location.href = data.url;
}
{{end}}
{{if .Billing.CanOpenPortal}}
async function openBillingPortal() {
  var data = await apiCall('POST', '/api/v1/billing/portal', {});
  if (data && data.url) window.location.href = data.url;
}
{{end}}
function copySnippet(id, btn) {
  var el = document.getElementById(id);
  if (!el || !navigator.clipboard) return;
  navigator.clipboard.writeText(el.textContent).then(function() {
    clearTimeout(btn._copyTimer);
    btn.textContent = 'Copied';
    btn._copyTimer = setTimeout(function() { btn.textContent = 'Copy'; }, 1500);
  });
}
</script>
</body>
</html>
`))

	loginTmpl = template.Must(template.New("login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mcpgate Cloud — Hosted MCP Gateway</title>
<style>
  :root {
    --bg: #0a0a0f;
    --bg-elevated: #11131c;
    --bg-code: #0d0f17;
    --border: #202436;
    --border-strong: #2d334c;
    --text: #f1f5f9;
    --text-secondary: #cbd5e1;
    --text-muted: #94a3b8;
    --accent: #22d3ee;
    --accent-hover: #67e8f9;
    --accent-ink: #041017;
    --accent-soft: rgba(34, 211, 238, 0.1);
    --accent-border: rgba(34, 211, 238, 0.42);
    --font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }
  *, *::before, *::after { box-sizing: border-box; }
  html { background: var(--bg); color-scheme: dark; }
  body {
    margin: 0;
    font-family: var(--font-sans);
    background:
      radial-gradient(900px 420px at 50% -120px, rgba(34, 211, 238, 0.11), transparent 70%),
      var(--bg);
    color: var(--text);
    line-height: 1.6;
    -webkit-font-smoothing: antialiased;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { color: var(--accent-hover); }
  a:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 3px;
    border-radius: 6px;
  }
  code, pre { font-family: var(--font-mono); }
  code {
    background: rgba(148, 163, 184, 0.12);
    border: 1px solid rgba(148, 163, 184, 0.18);
    color: var(--text);
    padding: 0.1rem 0.35rem;
    border-radius: 4px;
    font-size: 0.86em;
  }
  .container {
    max-width: 1040px;
    margin: 0 auto;
    padding: 0 1.5rem;
  }
  .site-header {
    border-bottom: 1px solid var(--border);
    background: rgba(10, 10, 15, 0.82);
  }
  .site-header-inner {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
    padding: 1rem 0;
  }
  .brand {
    display: inline-flex;
    align-items: center;
    gap: 0.55rem;
    color: var(--text);
    font-weight: 700;
    font-size: 1rem;
    letter-spacing: -0.015em;
  }
  .brand:hover { color: var(--text); }
  .brand-mark {
    width: 10px;
    height: 10px;
    border-radius: 3px;
    background: var(--accent);
    box-shadow: 0 0 12px rgba(34, 211, 238, 0.65);
  }
  .nav-links {
    display: flex;
    align-items: center;
    gap: 1.25rem;
    font-size: 0.9rem;
  }
  .nav-links a { color: var(--text-muted); font-weight: 500; }
  .nav-links a:hover { color: var(--text); }
  .nav-links a.nav-signin { color: var(--accent); }
  .nav-links a.nav-signin:hover { color: var(--accent-hover); }

  .hero {
    padding: 4.5rem 0 3.25rem;
    max-width: 760px;
  }
  .eyebrow {
    display: inline-flex;
    align-items: center;
    gap: 0.45rem;
    font-family: var(--font-mono);
    font-size: 0.78rem;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--accent);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    padding: 0.25rem 0.65rem;
    border-radius: 999px;
    margin-bottom: 1.25rem;
  }
  h1 {
    margin: 0 0 1.1rem;
    font-size: clamp(2.1rem, 4.8vw, 3.25rem);
    line-height: 1.1;
    letter-spacing: -0.03em;
    font-weight: 750;
    color: var(--text);
  }
  .lead {
    margin: 0;
    font-size: 1.12rem;
    line-height: 1.65;
    color: var(--text-secondary);
    max-width: 64ch;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.85rem;
    margin-top: 2rem;
  }
  a.btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 0.5rem;
    padding: 0.75rem 1.35rem;
    border-radius: 8px;
    font-weight: 600;
    font-size: 0.96rem;
    transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
  }
  a.btn-primary {
    background: var(--accent);
    color: var(--accent-ink);
    border: 1px solid var(--accent);
  }
  a.btn-primary:hover {
    background: var(--accent-hover);
    border-color: var(--accent-hover);
    color: var(--accent-ink);
  }
  a.btn-secondary {
    background: var(--bg-elevated);
    color: var(--text);
    border: 1px solid var(--border-strong);
  }
  a.btn-secondary:hover {
    border-color: var(--accent-border);
    color: var(--accent-hover);
  }

  .section {
    padding: 2.75rem 0;
    border-top: 1px solid var(--border);
  }
  .section-head {
    margin-bottom: 1.5rem;
  }
  h2 {
    margin: 0 0 0.4rem;
    font-size: 1.55rem;
    letter-spacing: -0.02em;
    color: var(--text);
  }
  .section-sub {
    margin: 0;
    color: var(--text-muted);
    font-size: 0.96rem;
  }
  .cards {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 1.15rem;
  }
  .card {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.35rem;
    display: flex;
    flex-direction: column;
  }
  .card h3 {
    margin: 0 0 0.55rem;
    font-size: 1.08rem;
    letter-spacing: -0.01em;
    color: var(--text);
  }
  .feature-tag {
    font-family: var(--font-mono);
    font-size: 0.74rem;
    color: var(--accent);
    margin-bottom: 0.55rem;
  }
  .feature-card p {
    margin: 0;
    color: var(--text-secondary);
    font-size: 0.94rem;
  }
  .code-panel {
    background: var(--bg-code);
    border: 1px solid var(--border-strong);
    border-radius: 12px;
    overflow: hidden;
  }
  .code-panel-bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
    padding: 0.7rem 1.1rem;
    border-bottom: 1px solid var(--border);
    background: rgba(255, 255, 255, 0.02);
    font-family: var(--font-mono);
    font-size: 0.78rem;
    color: var(--text-muted);
  }
  .code-panel-label { color: var(--accent); }
  .code-panel pre {
    margin: 0;
    padding: 1.2rem 1.25rem;
    overflow-x: auto;
    font-size: 0.86rem;
    line-height: 1.65;
    color: var(--text);
  }
  .code-panel pre code {
    background: none;
    border: none;
    padding: 0;
    font-size: inherit;
    color: inherit;
  }
  .code-comment { color: var(--text-muted); }
  .plan-card {
    gap: 0.9rem;
  }
  .plan-featured {
    border-color: var(--accent-border);
    background: linear-gradient(180deg, rgba(34, 211, 238, 0.08) 0%, var(--bg-elevated) 44%);
    box-shadow: 0 0 0 1px rgba(34, 211, 238, 0.16), 0 16px 36px rgba(0, 0, 0, 0.45);
  }
  .plan-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.5rem;
  }
  .plan-head h3 { margin: 0; }
  .plan-badge {
    font-family: var(--font-mono);
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.03em;
    padding: 0.2rem 0.55rem;
    border-radius: 999px;
    white-space: nowrap;
  }
  .plan-badge-accent {
    color: var(--accent);
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
  }
  .plan-badge-muted {
    color: var(--text-muted);
    background: rgba(148, 163, 184, 0.1);
    border: 1px solid var(--border-strong);
  }
  .price-row {
    display: flex;
    align-items: baseline;
    flex-wrap: wrap;
    gap: 0.5rem;
  }
  .price {
    font-size: 1.85rem;
    font-weight: 750;
    letter-spacing: -0.03em;
    line-height: 1.1;
    color: var(--text);
  }
  .plan-specs {
    list-style: none;
    margin: 0;
    padding: 0.9rem 0 0;
    border-top: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 0.5rem;
    font-size: 0.9rem;
    color: var(--text-secondary);
  }
  .plan-specs li {
    display: flex;
    align-items: baseline;
    gap: 0.45rem;
  }
  .plan-specs li::before {
    content: "";
    width: 5px;
    height: 5px;
    border-radius: 999px;
    background: var(--accent);
    flex: none;
    transform: translateY(-2px);
  }
  .muted { color: var(--text-muted); font-size: 0.88rem; }
  .plan-footer { margin-top: auto; padding-top: 0.75rem; }
  .plan-cta { width: 100%; }
  .plan-status { margin: 0; font-size: 0.85rem; line-height: 1.5; }

  footer {
    margin-top: 2rem;
    padding: 1.75rem 0 3rem;
    border-top: 1px solid var(--border);
    font-size: 0.86rem;
    color: var(--text-muted);
  }
  footer p { margin: 0; max-width: 82ch; }

  @media (max-width: 720px) {
    .container { padding: 0 1rem; }
    .site-header-inner { flex-wrap: wrap; }
    .nav-links { gap: 0.9rem; }
    .hero { padding: 3rem 0 2.25rem; }
    .cards { grid-template-columns: 1fr; }
    .actions { flex-direction: column; align-items: stretch; }
    a.btn { width: 100%; }
  }
</style>
</head>
<body>
  <header class="site-header">
    <div class="container">
      <div class="site-header-inner">
        <a class="brand" href="/login"><span class="brand-mark" aria-hidden="true"></span>mcpgate Cloud</a>
        <nav class="nav-links" aria-label="Primary">
          <a href="#features">Features</a>
          <a href="#example">Example</a>
          <a href="#pricing">Pricing</a>
          <a class="nav-signin" href="/auth/github/login">Sign in</a>
        </nav>
      </div>
    </div>
  </header>
  <main class="container">
    <section class="hero">
      <div class="eyebrow">mcpgate Cloud &middot; Hosted MCP Gateway</div>
      <h1>Auth, policy, and metering for your MCP servers.</h1>
      <p class="lead">The MCP gateway with scoped tokens and per-tool policy. Register remote MCP servers, issue least-privilege API keys, and see exactly what your agents call.</p>
      <div class="actions">
        <a class="btn btn-primary" href="/auth/github/login">Sign in with GitHub</a>
        <a class="btn btn-secondary" href="{{.QuickstartDocURL}}">Quickstart</a>
      </div>
    </section>

    <section id="features" class="section">
      <div class="section-head">
        <h2>Core controls at the gateway</h2>
        <p class="section-sub">Enforce auth, policy, and quotas in deterministic infrastructure without modifying your MCP servers.</p>
      </div>
      <div class="cards">
        <article class="card feature-card">
          <div class="feature-tag">01 / AUTH</div>
          <h3>Scoped tokens</h3>
          <p>Mint named API keys per client or agent&mdash;shown once at creation, hashed at rest, with instant roll and revoke.</p>
        </article>
        <article class="card feature-card">
          <div class="feature-tag">02 / POLICY</div>
          <h3>Per-tool policy</h3>
          <p>Control which tools agents can list and call with per-server allow-lists, per-key rate limits, and circuit breakers enforced in the gateway.</p>
        </article>
        <article class="card feature-card">
          <div class="feature-tag">03 / METERING</div>
          <h3>Usage metering</h3>
          <p>Track <code>tools/call</code> volume, errors, and latency per server alongside per-key traffic, with hard monthly caps and zero overage billing.</p>
        </article>
      </div>
    </section>

    <section id="example" class="section">
      <div class="section-head">
        <h2>Call any registered MCP server in one request</h2>
        <p class="section-sub">Point any MCP client at your gateway endpoint with <code>X-API-Key</code> or <code>Authorization: Bearer</code>.</p>
      </div>
      <div class="code-panel">
        <div class="code-panel-bar">
          <span class="code-panel-label">POST /mcp/&lt;user-id&gt;/&lt;server-name&gt;</span>
          <span>Streamable HTTP &middot; JSON-RPC 2.0</span>
        </div>
        <pre><code><span class="code-comment"># List tools (unmetered)</span>
curl -X POST {{.QuickstartURL}} \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: &lt;your-api-key&gt;' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

<span class="code-comment"># Call a tool (e.g. against demo-echo)</span>
curl -X POST {{.QuickstartURL}} \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: &lt;your-api-key&gt;' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}'</code></pre>
      </div>
    </section>

    <section id="pricing" class="section">
      <div class="section-head">
        <h2>Pricing</h2>
        <p class="section-sub">Hard monthly caps with no overage billing.</p>
      </div>
      <div class="cards">
        {{range .Plans}}
        <article class="card plan-card{{if .Featured}} plan-featured{{end}}">
          <div class="plan-head">
            <h3>{{.Name}}</h3>
            {{if .Featured}}
            <span class="plan-badge plan-badge-accent">Recommended</span>
            {{else if .ListedNotSold}}
            <span class="plan-badge plan-badge-muted">Coming soon</span>
            {{end}}
          </div>
          <div class="price-row">
            <span class="price">{{.MonthlyPriceText}}</span>
            {{if .YearlyPriceText}}<span class="muted">or {{.YearlyPriceText}}</span>{{end}}
          </div>
          <ul class="plan-specs">
            <li><span><strong>{{.QuotaText}}</strong> <code>tools/call</code></span></li>
            <li><span>{{.MaxServers}} servers</span></li>
            <li><span>{{.MaxKeys}} API keys</span></li>
            <li><span>{{.RateLimitText}}</span></li>
            <li><span>{{.HistoryLabel}} usage history</span></li>
          </ul>
          <div class="plan-footer">
            {{if .ListedNotSold}}
            <p class="muted plan-status">Coming soon &mdash; contact / waitlist (not yet available for self-serve)</p>
            {{else}}
            <a class="btn {{if .Featured}}btn-primary{{else}}btn-secondary{{end}} plan-cta" href="/auth/github/login">{{.CTALabel}}</a>
            {{end}}
          </div>
        </article>
        {{end}}
      </div>
    </section>
  </main>
  <footer><div class="container"><p>{{.Disclosure}}</p></div></footer>
</body>
</html>
`))

	oauth503Tmpl = template.Must(template.New("oauth503").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GitHub OAuth Not Configured — mcpgate Cloud</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; max-width: 560px; margin: 4rem auto; padding: 0 1rem; color: #111; line-height: 1.5; }
</style>
</head>
<body>
  <h1>503 Service Unavailable</h1>
  <p>GitHub OAuth login is not configured on this instance. Set <code>MGK_GITHUB_CLIENT_ID</code>, <code>MGK_GITHUB_CLIENT_SECRET</code>, and <code>MGK_OAUTH_CALLBACK_URL</code> to enable sign-in.</p>
</body>
</html>
`))
)

func (s *Server) renderOAuthUnavailable(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_ = oauth503Tmpl.Execute(w, nil)
}

type landingPlanView struct {
	Name             string
	MonthlyPriceText string
	YearlyPriceText  string
	QuotaText        string
	MaxServers       int
	MaxKeys          int
	RateLimitText    string
	HistoryLabel     string
	Featured         bool
	ListedNotSold    bool
	CTALabel         string
}

func buildLandingPlanViews() []landingPlanView {
	plans := cloud.AllPlans()
	out := make([]landingPlanView, 0, len(plans))
	for _, p := range plans {
		yearlyPriceText := ""
		if p.YearlyPriceUSD > 0 {
			yearlyPriceText = fmt.Sprintf("$%d/yr", p.YearlyPriceUSD)
		}
		ctaLabel := ""
		switch p.ID {
		case cloud.PlanFree:
			ctaLabel = "Start free"
		case cloud.PlanPro:
			ctaLabel = "Sign in for Pro"
		}
		out = append(out, landingPlanView{
			Name:             p.Name,
			MonthlyPriceText: fmt.Sprintf("$%d/mo", p.MonthlyPriceUSD),
			YearlyPriceText:  yearlyPriceText,
			QuotaText:        formatInt(p.MonthlyCallQuota) + "/mo",
			MaxServers:       p.MaxServers,
			MaxKeys:          p.MaxKeys,
			RateLimitText:    fmt.Sprintf("%.0f rps/key", p.RateRPS),
			HistoryLabel:     p.HistoryLabel,
			Featured:         p.ID == cloud.PlanPro,
			ListedNotSold:    p.MonthlyPriceUSD > 0 && !p.Purchasable,
			CTALabel:         ctaLabel,
		})
	}
	return out
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authenticateSession(r); ok {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	var buf bytes.Buffer
	if err := loginTmpl.Execute(&buf, map[string]any{
		"Plans":            buildLandingPlanViews(),
		"QuickstartURL":    buildQuickstartURL(s.publicBaseURL, nil),
		"QuickstartDocURL": publicQuickstartDocURL,
		"Disclosure":       sqliteDisclosureText,
	}); err != nil {
		s.logger.Error("login template render failed", "error", err)
		http.Error(w, "failed to render page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

type quotaCardView struct {
	UsedText      string
	QuotaText     string
	RemainingText string
	PercentText   string
	BarWidthStyle template.CSS
	BarClass      string
	ResetText     string
	Exhausted     bool
}

type serverUsageRowView struct {
	Name           string
	TodayCallsText string
	MonthCallsText string
	ErrorsText     string
	ErrorRateText  string
	AvgLatencyText string
	ListCallsText  string
	QuotaShareText string
}

type keyUsageRowView struct {
	ID              string
	Name            string
	KeyPrefix       string
	Revoked         bool
	TodayCallsText  string
	MonthCallsText  string
	RateLimitedText string
	LastUsedAt      *time.Time
}

type serverHealthView struct {
	State           string
	ShowTimes       bool
	LastSuccessText string
	LastFailureText string
}

type serverRowView struct {
	serverDTO
	HealthView serverHealthView
}

type trendDayView struct {
	Day         string
	Calls       int
	CallsText   string
	HeightStyle template.CSS
}

type dailyTrendView struct {
	Days     []trendDayView
	StartDay string
	EndDay   string
	PeakText string
}

type alertBannerView struct {
	ID       string
	Rule     string
	Severity string
	Message  string
}

type alertRowView struct {
	ID            string
	Rule          string
	SubjectLabel  string
	State         string
	FiredText     string
	ResolvedText  string
	AckedText     string
	DeliveredText string
}

type planColumnView struct {
	ID            string
	Name          string
	PriceText     string
	QuotaText     string
	MaxServers    int
	MaxKeys       int
	RateLimitText string
	HistoryLabel  string
	IsCurrent     bool
}

type billingUIView struct {
	CheckoutEnabled bool
	MonthlyEnabled  bool
	YearlyEnabled   bool
	CanOpenPortal   bool
	ProMonthlyText  string
	ProYearlyText   string
	ProQuotaText    string
}

func buildPlanColumnViews(currentPlanID string) []planColumnView {
	plans := cloud.AllPlans()
	out := make([]planColumnView, 0, len(plans))
	for _, p := range plans {
		priceText := "$0"
		switch {
		case p.MonthlyPriceUSD > 0 && p.YearlyPriceUSD > 0:
			priceText = fmt.Sprintf("$%d/mo, $%d/yr", p.MonthlyPriceUSD, p.YearlyPriceUSD)
		case p.MonthlyPriceUSD > 0:
			priceText = fmt.Sprintf("$%d/mo", p.MonthlyPriceUSD)
		}
		out = append(out, planColumnView{
			ID:            p.ID,
			Name:          p.Name,
			PriceText:     priceText,
			QuotaText:     formatInt(p.MonthlyCallQuota) + "/mo",
			MaxServers:    p.MaxServers,
			MaxKeys:       p.MaxKeys,
			RateLimitText: fmt.Sprintf("%.0f rps/key", p.RateRPS),
			HistoryLabel:  p.HistoryLabel,
			IsCurrent:     p.ID == currentPlanID,
		})
	}
	return out
}

func billingNoticeForQuery(val string) string {
	switch strings.TrimSpace(val) {
	case "success":
		return "Checkout completed. Your plan updates automatically once Stripe confirms the subscription."
	case "canceled":
		return "Checkout canceled. Your plan was not changed."
	default:
		return ""
	}
}

func formatInt(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	s := strconv.FormatInt(n, 10)
	if len(s) <= 3 {
		if neg {
			return "-" + s
		}
		return s
	}
	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func buildQuotaCardView(m usageMonthDTO) quotaCardView {
	clamped := m.PercentUsed
	if clamped < 0 {
		clamped = 0
	}
	if clamped > 100 {
		clamped = 100
	}
	barClass := "quota-ok"
	exhausted := false
	switch m.Status {
	case "exhausted":
		barClass = "quota-exhausted"
		exhausted = true
	case "warning":
		barClass = "quota-warning"
	}
	resetText := m.ResetAt
	if t, err := time.Parse(time.RFC3339, m.ResetAt); err == nil {
		resetText = t.UTC().Format("2006-01-02 15:04 UTC")
	}
	return quotaCardView{
		UsedText:      formatInt(m.Used),
		QuotaText:     formatInt(m.Quota),
		RemainingText: formatInt(m.Remaining),
		PercentText:   fmt.Sprintf("%.1f%%", m.PercentUsed),
		BarWidthStyle: template.CSS(fmt.Sprintf("width: %.1f%%;", clamped)),
		BarClass:      barClass,
		ResetText:     resetText,
		Exhausted:     exhausted,
	}
}

func buildServerUsageRows(servers []usageServerDTO) []serverUsageRowView {
	rows := make([]serverUsageRowView, 0, len(servers))
	for _, srv := range servers {
		errorRateText := "—"
		if srv.Calls > 0 {
			errorRateText = fmt.Sprintf("%.1f%%", float64(srv.Errors)*100/float64(srv.Calls))
		}
		avgLatencyText := "—"
		if totalCalls := srv.Calls + srv.ListCalls; totalCalls > 0 {
			avgMS := int64(math.Round(float64(srv.TotalMS) / float64(totalCalls)))
			avgLatencyText = formatInt(avgMS) + " ms"
		}
		rows = append(rows, serverUsageRowView{
			Name:           srv.Name,
			TodayCallsText: formatInt(int64(srv.TodayCalls)),
			MonthCallsText: formatInt(int64(srv.Calls)),
			ErrorsText:     formatInt(int64(srv.Errors)),
			ErrorRateText:  errorRateText,
			AvgLatencyText: avgLatencyText,
			ListCallsText:  formatInt(int64(srv.ListCalls)),
			QuotaShareText: fmt.Sprintf("%.1f%%", srv.QuotaSharePercent),
		})
	}
	return rows
}

func formatHealthTimestamp(ts *string) string {
	if ts == nil || *ts == "" {
		return "never"
	}
	if t, err := time.Parse(time.RFC3339, *ts); err == nil {
		return t.UTC().Format("2006-01-02 15:04 UTC")
	}
	return *ts
}

func buildServerHealthView(h serverHealthDTO) serverHealthView {
	state := h.State
	if state == "" {
		state = healthStateUnknown
	}
	return serverHealthView{
		State:           state,
		ShowTimes:       state != healthStateUnknown,
		LastSuccessText: formatHealthTimestamp(h.LastSuccessAt),
		LastFailureText: formatHealthTimestamp(h.LastFailureAt),
	}
}

func buildKeyUsageRows(keys []usageKeyDTO) []keyUsageRowView {
	rows := make([]keyUsageRowView, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, keyUsageRowView{
			ID:              k.KeyID,
			Name:            k.Name,
			KeyPrefix:       k.KeyPrefix,
			Revoked:         k.Revoked,
			TodayCallsText:  formatInt(int64(k.TodayCalls)),
			MonthCallsText:  formatInt(int64(k.Calls)),
			RateLimitedText: formatInt(int64(k.RateLimited)),
			LastUsedAt:      k.LastUsedAt,
		})
	}
	return rows
}

func buildDailyTrendView(days []usageDayDTO) dailyTrendView {
	maxCalls := 0
	for _, d := range days {
		if d.Calls > maxCalls {
			maxCalls = d.Calls
		}
	}
	out := make([]trendDayView, 0, len(days))
	for _, d := range days {
		var pct float64
		if maxCalls > 0 && d.Calls > 0 {
			pct = math.Round(float64(d.Calls)*1000/float64(maxCalls)) / 10
		}
		out = append(out, trendDayView{
			Day:         d.Day,
			Calls:       d.Calls,
			CallsText:   formatInt(int64(d.Calls)),
			HeightStyle: template.CSS(fmt.Sprintf("height: %.1f%%;", pct)),
		})
	}
	v := dailyTrendView{
		Days:     out,
		PeakText: formatInt(int64(maxCalls)),
	}
	if len(days) > 0 {
		v.StartDay = days[0].Day
		v.EndDay = days[len(days)-1].Day
	}
	return v
}

func formatAlertTimestamp(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

func formatAlertBannerMessage(a alertDTO, planQuota int64, resetText string) (severity, message string) {
	if planQuota <= 0 {
		planQuota = cloud.PlanFor(cloud.PlanFree).MonthlyCallQuota
	}
	switch alerts.RuleID(a.Rule) {
	case alerts.RuleQuota80:
		used := int64(math.Round(a.Value))
		pct := float64(used) * 100 / float64(planQuota)
		return "warning", fmt.Sprintf("You have used %s / %s tool calls (%.0f%%) this month. Quota resets %s.",
			formatInt(used), formatInt(planQuota), pct, resetText)
	case alerts.RuleQuota100:
		used := int64(math.Round(a.Value))
		return "danger", fmt.Sprintf("You have reached your monthly quota (%s / %s tool calls). Calls return HTTP 429 until %s.",
			formatInt(used), formatInt(planQuota), resetText)
	case alerts.RuleBackendDown:
		return "danger", fmt.Sprintf("Server %s is unavailable: its circuit breaker is open.", a.SubjectLabel)
	case alerts.RuleBackendDegraded:
		return "warning", fmt.Sprintf("Server %s is degraded.", a.SubjectLabel)
	case alerts.RuleServer5xxRate:
		pct := a.Value * 100
		if a.Value > 1 {
			pct = a.Value
		}
		return "warning", fmt.Sprintf("Server %s has an elevated 5xx error rate (%.0f%%).", a.SubjectLabel, pct)
	case alerts.RuleKeyRateLimited:
		return "warning", fmt.Sprintf("API key %s hit %s rate-limited requests today.",
			a.SubjectLabel, formatInt(int64(math.Round(a.Value))))
	case alerts.RuleChannelFailing:
		return "warning", fmt.Sprintf("Alert webhook channel %s was auto-disabled after %s consecutive delivery failures.",
			a.SubjectLabel, formatInt(int64(math.Round(a.Value))))
	default:
		return "warning", fmt.Sprintf("Alert %s on %s is firing.", a.Rule, a.SubjectLabel)
	}
}

func buildAlertViews(list []alertDTO, planQuota int64, resetText string) ([]alertBannerView, []alertRowView) {
	var banners []alertBannerView
	rows := make([]alertRowView, 0, len(list))
	for _, a := range list {
		delivered := "no"
		if a.Notified {
			delivered = "yes"
		}
		fired := a.FirstFiredAt
		rows = append(rows, alertRowView{
			ID:            a.ID,
			Rule:          a.Rule,
			SubjectLabel:  a.SubjectLabel,
			State:         a.State,
			FiredText:     formatAlertTimestamp(&fired),
			ResolvedText:  formatAlertTimestamp(a.ResolvedAt),
			AckedText:     formatAlertTimestamp(a.AckedAt),
			DeliveredText: delivered,
		})
		if a.State == string(alerts.StateFiring) && a.AckedAt == nil {
			sev, msg := formatAlertBannerMessage(a, planQuota, resetText)
			banners = append(banners, alertBannerView{
				ID:       a.ID,
				Rule:     a.Rule,
				Severity: sev,
				Message:  msg,
			})
		}
	}
	return banners, rows
}

func buildQuickstartURL(baseURL string, servers []serverRowView) string {
	base := baseURL
	if base == "" {
		base = defaultQuickstartBaseURL
	}
	if len(servers) > 0 {
		return base + servers[0].GatewayPath
	}
	return base + "/mcp/<user-id>/<server-name>"
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.authenticateSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	ctx := r.Context()
	servers, err := s.store.ServersForUser(ctx, user.ID)
	if err != nil {
		s.logger.Error("dashboard load servers failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}
	keys, err := s.store.KeysForUser(ctx, user.ID)
	if err != nil {
		s.logger.Error("dashboard load keys failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}
	usage, status, errMsg := s.computeUsage(r, user, "", 30)
	if errMsg != "" {
		s.logger.Error("dashboard load usage failed", "user_id", user.ID, "status", status)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}
	nowUTC := s.now().UTC()
	monthStart := time.Date(nowUTC.Year(), nowUTC.Month(), 1, 0, 0, 0, 0, time.UTC)
	usageServers, err := s.computeUsageServers(ctx, user, monthStart, servers)
	if err != nil {
		s.logger.Error("dashboard load per-server usage failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}
	usageKeys, err := s.computeUsageKeys(ctx, user.ID, monthStart, keys)
	if err != nil {
		s.logger.Error("dashboard load per-key usage failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}

	healthByServer := s.serverHealthForUser(ctx, user.ID, servers)
	serverRows := make([]serverRowView, 0, len(servers))
	for _, srv := range servers {
		dto := toServerDTO(user.ID, srv)
		h := healthByServer[srv.ID]
		dto.Health = &h
		serverRows = append(serverRows, serverRowView{
			serverDTO:  dto,
			HealthView: buildServerHealthView(h),
		})
	}

	tenantAlerts, err := s.computeTenantAlerts(ctx, user.ID, "all", servers, keys)
	if err != nil {
		s.logger.Error("dashboard load alerts failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}
	plan := cloud.PlanFor(user.Plan)
	quotaView := buildQuotaCardView(usage.Month)
	bannerAlerts, alertHistory := buildAlertViews(tenantAlerts, plan.MonthlyCallQuota, quotaView.ResetText)

	quickstartURL := buildQuickstartURL(s.publicBaseURL, serverRows)
	proPlan := cloud.PlanFor(cloud.PlanPro)
	billingView := billingUIView{
		CheckoutEnabled: s.billing.checkoutEnabled(),
		MonthlyEnabled:  s.billing.monthlyEnabled(),
		YearlyEnabled:   s.billing.yearlyEnabled(),
		CanOpenPortal:   s.billing.portalEnabled() && user.StripeCustomerID != "",
		ProMonthlyText:  fmt.Sprintf("$%d/mo", proPlan.MonthlyPriceUSD),
		ProYearlyText:   fmt.Sprintf("$%d/yr", proPlan.YearlyPriceUSD),
		ProQuotaText:    formatInt(proPlan.MonthlyCallQuota),
	}

	var buf bytes.Buffer
	if err := dashboardTmpl.Execute(&buf, map[string]any{
		"User":                  user,
		"Plan":                  plan,
		"Plans":                 buildPlanColumnViews(plan.ID),
		"Billing":               billingView,
		"BillingNotice":         billingNoticeForQuery(r.URL.Query().Get("billing")),
		"Servers":               serverRows,
		"Health":                healthByServer,
		"Alerts":                bannerAlerts,
		"AlertHistory":          alertHistory,
		"Usage":                 usage,
		"Quota":                 quotaView,
		"UsageServers":          buildServerUsageRows(usageServers.Servers),
		"UsageKeys":             buildKeyUsageRows(usageKeys.Keys),
		"UnattributedCalls":     usageServers.Unattributed.Calls,
		"UnattributedCallsText": formatInt(int64(usageServers.Unattributed.Calls)),
		"Trend":                 buildDailyTrendView(usage.Days),
		"BaseURL":               s.publicBaseURL,
		"QuickstartURL":         quickstartURL,
		"MaxServers":            plan.MaxServers,
		"MaxKeys":               plan.MaxKeys,
		"Disclosure":            sqliteDisclosureText,
	}); err != nil {
		s.logger.Error("dashboard template render failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to render dashboard", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}
