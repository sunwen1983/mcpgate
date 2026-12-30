package main

import (
	"bytes"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"slices"
	"sort"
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
  :root {
    --bg: #0a0a0f;
    --bg-elevated: #11131c;
    --bg-surface: #151825;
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
    --success: #34d399;
    --success-soft: rgba(52, 211, 153, 0.12);
    --success-border: rgba(52, 211, 153, 0.35);
    --warning: #f59e0b;
    --warning-text: #fde68a;
    --warning-soft: rgba(245, 158, 11, 0.12);
    --warning-border: rgba(245, 158, 11, 0.38);
    --danger: #f87171;
    --danger-solid: #ef4444;
    --danger-text: #fecaca;
    --danger-soft: rgba(239, 68, 68, 0.12);
    --danger-border: rgba(239, 68, 68, 0.4);
    --purple: #c4b5fd;
    --purple-soft: rgba(167, 139, 250, 0.14);
    --purple-border: rgba(167, 139, 250, 0.38);
    --font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }
  *, *::before, *::after { box-sizing: border-box; }
  html { background: var(--bg); color-scheme: dark; }
  body {
    margin: 0;
    font-family: var(--font-sans);
    background:
      radial-gradient(900px 420px at 50% -140px, rgba(34, 211, 238, 0.1), transparent 70%),
      var(--bg);
    color: var(--text);
    line-height: 1.6;
    -webkit-font-smoothing: antialiased;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { color: var(--accent-hover); }
  a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }
  code, pre { font-family: var(--font-mono); }
  code {
    background: rgba(148, 163, 184, 0.12);
    border: 1px solid rgba(148, 163, 184, 0.18);
    color: var(--text);
    padding: 0.1rem 0.35rem;
    border-radius: 4px;
    font-size: 0.85em;
  }
  pre {
    background: var(--bg-code);
    border: 1px solid var(--border-strong);
    padding: 0.9rem 1.1rem;
    border-radius: 8px;
    overflow-x: auto;
    font-size: 0.85rem;
    line-height: 1.6;
    margin: 0.4rem 0 0.9rem;
    color: var(--text);
  }
  pre code { background: none; border: none; padding: 0; font-size: inherit; color: inherit; }

  .container { max-width: 1040px; margin: 0 auto; padding: 0 1.5rem; }
  .site-header {
    border-bottom: 1px solid var(--border);
    background: rgba(10, 10, 15, 0.82);
  }
  .site-header-inner {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
    padding: 0.9rem 0;
  }
  .brand-group { display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }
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
    flex: none;
  }
  .nav-links {
    display: flex;
    align-items: center;
    gap: 1.15rem;
    font-size: 0.88rem;
    flex-wrap: wrap;
  }
  .nav-links a { color: var(--text-muted); font-weight: 500; }
  .nav-links a:hover { color: var(--text); }
  .nav-links a.nav-signout {
    color: var(--text-secondary);
    padding: 0.35rem 0.75rem;
    border: 1px solid var(--border-strong);
    border-radius: 7px;
    background: var(--bg-elevated);
  }
  .nav-links a.nav-signout:hover {
    border-color: var(--accent-border);
    color: var(--accent-hover);
  }

  .page-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-end;
    gap: 1rem;
    flex-wrap: wrap;
    padding: 2.25rem 0 1.5rem;
    border-bottom: 1px solid var(--border);
    margin-bottom: 1.75rem;
  }
  h1 {
    margin: 0;
    font-size: clamp(1.65rem, 3vw, 2.1rem);
    line-height: 1.15;
    letter-spacing: -0.025em;
    font-weight: 750;
    color: var(--text);
  }
  .page-meta {
    margin: 0.35rem 0 0;
    color: var(--text-muted);
    font-size: 0.9rem;
  }
  .page-meta strong { color: var(--text-secondary); font-weight: 600; }

  main section { margin-bottom: 2.25rem; }
  h2 {
    margin: 0 0 0.85rem;
    font-size: 1.25rem;
    letter-spacing: -0.02em;
    color: var(--text);
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 0.5rem;
  }
  h3 {
    margin: 0 0 0.5rem;
    font-size: 1rem;
    letter-spacing: -0.01em;
    color: var(--text);
  }
  p { margin: 0 0 0.85rem; color: var(--text-secondary); font-size: 0.94rem; }
  .muted { color: var(--text-muted); font-size: 0.86rem; }

  .cards { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 1.1rem; }
  .card {
    background: var(--bg-elevated);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.25rem;
  }
  .table-card { padding: 0; overflow: hidden; }
  .card-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 0.75rem;
    margin-bottom: 0.85rem;
  }
  .card-head h3 { margin: 0; }
  .metric-hero {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 1.6rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--text);
    line-height: 1.2;
    margin: 0.25rem 0 0.65rem;
  }
  .metric-unit {
    font-family: var(--font-sans);
    font-size: 0.9rem;
    font-weight: 500;
    color: var(--text-muted);
    letter-spacing: 0;
  }
  .metric-line {
    font-size: 0.9rem;
    color: var(--text-secondary);
    margin: 0.25rem 0;
  }
  .metric-line strong {
    color: var(--text);
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
  }
  .empty-state {
    background: var(--bg-elevated);
    border: 1px dashed var(--border-strong);
    border-radius: 12px;
    padding: 1.5rem 1.25rem;
    color: var(--text-secondary);
    font-size: 0.92rem;
  }
  .empty-state strong { color: var(--text); }
  .empty-state p { margin: 0; }
  .empty-state p + p { margin-top: 0.35rem; }
  .table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; }
  table { width: 100%; border-collapse: collapse; }
  th, td {
    text-align: left;
    padding: 0.7rem 0.75rem;
    border-bottom: 1px solid var(--border);
    font-size: 0.88rem;
    vertical-align: top;
  }
  th {
    color: var(--text-muted);
    font-size: 0.76rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    white-space: nowrap;
  }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:hover { background: rgba(255, 255, 255, 0.02); }

  button {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 0.4rem;
    padding: 0.48rem 0.9rem;
    cursor: pointer;
    border: 1px solid var(--border-strong);
    border-radius: 7px;
    background: var(--bg-surface);
    color: var(--text);
    font-family: var(--font-sans);
    font-size: 0.86rem;
    font-weight: 600;
    transition: background-color 120ms ease, border-color 120ms ease, color 120ms ease;
  }
  button:hover { border-color: var(--accent-border); color: var(--accent-hover); }
  button.primary {
    background: var(--accent);
    color: var(--accent-ink);
    border-color: var(--accent);
  }
  button.primary:hover {
    background: var(--accent-hover);
    border-color: var(--accent-hover);
    color: var(--accent-ink);
  }
  button.btn-danger {
    background: var(--danger-soft);
    color: var(--danger-text);
    border-color: var(--danger-border);
  }
  button.btn-danger:hover {
    background: rgba(239, 68, 68, 0.22);
    border-color: var(--danger);
    color: #fff;
  }
  .btn-sm { padding: 0.3rem 0.65rem; font-size: 0.8rem; }

  .plan-badge {
    display: inline-flex;
    align-items: center;
    padding: 0.18rem 0.6rem;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-size: 0.74rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    white-space: nowrap;
  }
  .plan-free { background: rgba(148, 163, 184, 0.12); color: var(--text-secondary); border: 1px solid var(--border-strong); }
  .plan-pro { background: var(--accent-soft); color: var(--accent); border: 1px solid var(--accent-border); }
  .plan-team { background: var(--purple-soft); color: var(--purple); border: 1px solid var(--purple-border); }

  .quota-bar { background: var(--border); border-radius: 999px; height: 10px; overflow: hidden; margin: 0.65rem 0; }
  .quota-bar-fill { height: 100%; border-radius: 999px; transition: width 180ms ease; }
  .quota-ok { background: var(--accent); }
  .quota-warning { background: var(--warning); }
  .quota-exhausted { background: var(--danger-solid); }
  .quota-exhausted-note {
    background: var(--danger-soft);
    border: 1px solid var(--danger-border);
    color: var(--danger-text);
    padding: 0.65rem 0.85rem;
    border-radius: 8px;
    margin-top: 0.75rem;
    font-size: 0.86rem;
  }

  .trend-chart { display: flex; align-items: flex-end; gap: 3px; height: 104px; padding-top: 0.5rem; border-bottom: 1px solid var(--border-strong); }
  .trend-bar { flex: 1; background: rgba(148, 163, 184, 0.16); border-radius: 3px 3px 0 0; min-height: 2px; }
  .trend-bar-active { background: var(--accent); }
  .trend-axis { display: flex; justify-content: space-between; font-family: var(--font-mono); font-size: 0.78rem; color: var(--text-muted); margin-top: 0.5rem; }

  .health-badge, .status-badge {
    display: inline-block;
    padding: 0.12rem 0.5rem;
    border-radius: 999px;
    font-family: var(--font-mono);
    font-size: 0.75rem;
    font-weight: 600;
  }
  .health-healthy { background: var(--success-soft); color: var(--success); border: 1px solid var(--success-border); }
  .health-degraded { background: var(--warning-soft); color: var(--warning-text); border: 1px solid var(--warning-border); }
  .health-down { background: var(--danger-soft); color: var(--danger-text); border: 1px solid var(--danger-border); }
  .health-unknown { background: rgba(148, 163, 184, 0.12); color: var(--text-muted); border: 1px solid var(--border-strong); }
  .status-active { background: var(--success-soft); color: var(--success); border: 1px solid var(--success-border); }
  .status-redact { background: var(--accent-soft); color: var(--accent); border: 1px solid var(--accent-border); }
  .status-revoked { background: rgba(148, 163, 184, 0.12); color: var(--text-muted); border: 1px solid var(--border-strong); }
  .toolbar-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0.75rem; margin-bottom: 1rem; }
  .action-row { display: inline-flex; flex-wrap: wrap; gap: 0.4rem; }
  .form-card { margin-top: 1rem; padding: 1rem 1.25rem; }
  .form-card .form-row { margin-top: 0; }

  .billing-notice {
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--text);
    padding: 0.8rem 1rem;
    border-radius: 10px;
    margin-bottom: 1.5rem;
    font-size: 0.92rem;
  }
  .plan-actions { display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }
  .alert {
    background: var(--accent-soft);
    border: 1px solid var(--accent-border);
    color: var(--text);
    padding: 0.8rem 1rem;
    border-radius: 10px;
    margin: 0 0 1.5rem;
    display: none;
    font-size: 0.9rem;
    word-break: break-word;
  }
  .alert-banners { display: flex; flex-direction: column; gap: 0.65rem; margin-bottom: 1.5rem; }
  .alert-banner {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
    padding: 0.8rem 1rem;
    border-radius: 10px;
    border: 1px solid var(--warning-border);
    background: var(--warning-soft);
    color: var(--warning-text);
  }
  .alert-banner-danger { border-color: var(--danger-border); background: var(--danger-soft); color: var(--danger-text); }
  .alert-banner-text { flex: 1; font-size: 0.9rem; }
  .code-panels { display: flex; flex-direction: column; gap: 1rem; margin-top: 0.9rem; }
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
    padding: 0.65rem 1rem;
    border-bottom: 1px solid var(--border);
    background: rgba(255, 255, 255, 0.02);
    font-family: var(--font-mono);
    font-size: 0.78rem;
    color: var(--text-muted);
  }
  .code-panel-label { color: var(--accent); font-weight: 600; }
  .code-panel pre {
    margin: 0;
    border: none;
    border-radius: 0;
    padding: 1.05rem 1.15rem;
    background: transparent;
  }

  .current-plan-card {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
    flex-wrap: wrap;
    margin-bottom: 1.15rem;
    border-color: var(--border-strong);
  }
  .current-plan-head { display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; margin-bottom: 0.35rem; }
  .current-plan-head h3 { margin: 0; }
  .current-plan-meta { margin: 0; color: var(--text-muted); font-size: 0.88rem; }
  .plan-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 1.1rem; }
  .plan-card { display: flex; flex-direction: column; gap: 0.85rem; }
  .plan-featured {
    border-color: var(--accent-border);
    background: linear-gradient(180deg, rgba(34, 211, 238, 0.08) 0%, var(--bg-elevated) 44%);
    box-shadow: 0 0 0 1px rgba(34, 211, 238, 0.14), 0 14px 32px rgba(0, 0, 0, 0.4);
  }
  .plan-current { border-color: var(--accent-border); }
  .plan-head { display: flex; justify-content: space-between; align-items: center; gap: 0.5rem; }
  .plan-head h3 { margin: 0; font-size: 1.08rem; }
  .plan-price {
    font-size: 1.35rem;
    font-weight: 750;
    letter-spacing: -0.025em;
    color: var(--text);
  }
  .plan-specs {
    list-style: none;
    margin: 0;
    padding: 0.85rem 0 0;
    border-top: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    gap: 0.45rem;
    font-size: 0.88rem;
    color: var(--text-secondary);
  }
  .plan-specs li { display: flex; align-items: baseline; gap: 0.45rem; }
  .plan-specs li::before {
    content: "";
    width: 5px;
    height: 5px;
    border-radius: 999px;
    background: var(--accent);
    flex: none;
    transform: translateY(-2px);
  }
  .plan-footer { margin-top: auto; padding-top: 0.65rem; }
  .plan-footer .plan-actions { flex-direction: column; align-items: stretch; }
  .plan-footer button { width: 100%; }
  .form-row { display: flex; flex-wrap: wrap; gap: 0.6rem; margin-top: 1rem; align-items: center; }
  .input-grow { min-width: 240px; flex: 1; }
  input, select {
    padding: 0.52rem 0.75rem;
    border: 1px solid var(--border-strong);
    border-radius: 7px;
    background: var(--bg-code);
    color: var(--text);
    font-family: var(--font-sans);
    font-size: 0.88rem;
  }
  input::placeholder { color: var(--text-muted); }

  footer {
    margin-top: 2.5rem;
    padding: 1.75rem 0 3rem;
    border-top: 1px solid var(--border);
    font-size: 0.85rem;
    color: var(--text-muted);
  }
  footer p { margin: 0; max-width: 82ch; color: var(--text-muted); font-size: 0.85rem; }

  @media (max-width: 720px) {
    .container { padding: 0 1rem; }
    .site-header-inner { flex-wrap: wrap; }
    .nav-links { gap: 0.75rem; }
    .cards, .plan-grid { grid-template-columns: 1fr; }
    .current-plan-card { flex-direction: column; align-items: flex-start; }
    .form-row { flex-direction: column; align-items: stretch; }
    .form-row input, .form-row select, .form-row button { width: 100%; min-width: 0; }
  }
</style>
</head>
<body>
<header class="site-header">
  <div class="container">
    <div class="site-header-inner">
      <div class="brand-group">
        <a class="brand" href="/dashboard"><span class="brand-mark" aria-hidden="true"></span>mcpgate Cloud</a>
        <span class="plan-badge plan-{{.Plan.ID}}">{{.Plan.Name}} plan</span>
      </div>
      <nav class="nav-links" aria-label="Primary">
        <a href="#usage">Usage</a>
        <a href="#servers">Servers</a>
        <a href="#api-keys">API Keys</a>
        <a href="#policies">Policies</a>
        <a href="#budgets">Budgets</a>
        <a href="#secrets">Secrets</a>
        <a href="#receipts">Receipts</a>
        <a href="#quickstart">Quickstart</a>
        <a href="#plans">Billing</a>
        <a class="nav-signout" href="/auth/logout">Sign out</a>
      </nav>
    </div>
  </div>
</header>

<main class="container">
<div class="page-head">
  <div>
    <h1>Dashboard</h1>
    <p class="page-meta">Signed in as <strong>{{.User.GitHubLogin}}</strong> (<code>{{.User.ID}}</code>)</p>
  </div>
</div>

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

<section id="usage">
  <h2>Usage <span class="plan-badge plan-{{.Plan.ID}}">{{.Plan.Name}} plan</span></h2>
  <div class="cards">
    <div class="card">
      <div class="card-head">
        <h3>Today ({{.Usage.Today.Day}})</h3>
        <span class="muted">UTC</span>
      </div>
      <div class="metric-hero"><strong>{{.Usage.Today.Calls}}</strong> <span class="metric-unit">tool calls</span></div>
      <div class="metric-line">tools/list calls: {{.Usage.Today.ListCalls}}</div>
      <div class="metric-line">Errors: {{.Usage.Today.Errors}} &middot; Total ms: {{.Usage.Today.TotalMS}}</div>
    </div>
    <div class="card">
      <div class="card-head">
        <h3>This Month ({{.Usage.Month.Month}})</h3>
        <span class="muted">{{.Quota.PercentText}}</span>
      </div>
      <div class="metric-line">Quota used: <strong>{{.Quota.UsedText}} / {{.Quota.QuotaText}}</strong> tools/call ({{.Quota.PercentText}})</div>
      <div class="quota-bar" role="progressbar" aria-valuenow="{{.Usage.Month.Used}}" aria-valuemin="0" aria-valuemax="{{.Usage.Month.Quota}}" aria-label="Monthly quota used">
        <div class="quota-bar-fill {{.Quota.BarClass}}" style="{{.Quota.BarWidthStyle}}"></div>
      </div>
      <div class="metric-line">Remaining: <strong>{{.Quota.RemainingText}}</strong> &middot; Resets {{.Quota.ResetText}}</div>
      <div class="metric-line">tools/list calls: {{.Usage.Month.ListCalls}} (unmetered)</div>
      <div class="metric-line">Errors: {{.Usage.Month.Errors}} &middot; Total ms: {{.Usage.Month.TotalMS}}</div>
      <div class="muted" style="margin-top: 0.45rem;">Counts update within ~10 seconds.</div>
      {{if .Quota.Exhausted}}
      <div class="quota-exhausted-note">Calls to all your servers return HTTP 429 (<code>-32002 quota exceeded</code>) until the reset date. This includes <code>tools/list</code>.{{if and (eq .Plan.ID "free") .Billing.CheckoutEnabled}} Upgrade to Pro below for {{.Billing.ProQuotaText}} calls/month.{{end}}</div>
      {{end}}
    </div>
  </div>
</section>

<section>
  <h2>Per-Server Usage ({{.Usage.Month.Month}})</h2>
  {{if .UsageServers}}
  <div class="card table-card"><div class="table-wrap"><table id="per-server-usage">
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
  </table></div></div>
  {{else}}
  <div class="empty-state"><p>No servers registered yet. Per-server metrics will appear once you register a server and route traffic through the gateway.</p></div>
  {{end}}
  {{if gt .UnattributedCalls 0}}
  <p class="muted" style="margin-top: 0.65rem;">Deleted servers also accounted for {{.UnattributedCallsText}} tool calls this month (included in quota total).</p>
  {{end}}
</section>

<section>
  <h2>Daily Trend (Last 30 Days)</h2>
  <div class="card"><div class="trend-chart" role="img" aria-label="Daily tool calls over the last 30 days">
    {{range .Trend.Days}}
    <div class="trend-bar{{if gt .Calls 0}} trend-bar-active{{end}}" style="{{.HeightStyle}}" title="{{.Day}}: {{.CallsText}} calls" data-day="{{.Day}}" data-calls="{{.Calls}}"></div>
    {{end}}
  </div>
  <div class="trend-axis">
    <span>{{.Trend.StartDay}}</span>
    <span>Peak: {{.Trend.PeakText}} calls/day</span>
    <span>{{.Trend.EndDay}}</span>
  </div></div>
</section>

<section id="servers">
  <h2>Registered Servers ({{len .Servers}} / {{.MaxServers}})</h2>
  <div class="toolbar-row">
    <button type="button" class="primary" onclick="addDemoServer()">Add demo server</button>
    <span class="muted">Registers the built-in <code>demo-echo</code> MCP backend so you can test immediately.</span>
  </div>
  {{if .Servers}}
  <div class="card table-card"><div class="table-wrap"><table id="registered-servers">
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
        <td><button type="button" class="btn-danger btn-sm" onclick="deleteServer('{{.ID}}')">Delete</button></td>
      </tr>
    {{end}}
    </tbody>
  </table></div></div>
  {{else}}
  <div class="empty-state">
    <p><strong>No servers registered yet.</strong></p>
    <p class="muted">Click <strong>Add demo server</strong> above or register a remote Streamable HTTP MCP server below.</p>
  </div>
  {{end}}
  <div class="card form-card">
    <form class="form-row" onsubmit="createServer(event)">
      <input name="name" placeholder="server name (e.g. github)" required>
      <input name="url" class="input-grow" placeholder="https://example.com/mcp" required>
      <select name="auth_type">
        <option value="">No auth</option>
        <option value="bearer">Bearer token</option>
        <option value="basic">Basic auth</option>
      </select>
      <input name="auth_token" type="password" placeholder="bearer token (optional)">
      <button type="submit" class="primary">Add server</button>
    </form>
  </div>
</section>

<section id="api-keys">
  <h2>API Keys (<span id="api-keys-count">{{len .UsageKeys}}</span> / {{.MaxKeys}})</h2>
  <p class="muted">Full key values are shown once at creation or rotation and never stored in plaintext.</p>
  {{if .UsageKeys}}
  <div class="card table-card"><div class="table-wrap"><table id="api-keys-table">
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
        <td><span class="status-badge {{if .Revoked}}status-revoked{{else}}status-active{{end}}">{{if .Revoked}}Revoked{{else}}Active{{end}}</span></td>
        <td>{{.TodayCallsText}}</td>
        <td>{{.MonthCallsText}}</td>
        <td>{{.RateLimitedText}}</td>
        <td>{{if .LastUsedAt}}{{.LastUsedAt.Format "2006-01-02 15:04 UTC"}}{{else}}never{{end}}</td>
        <td>
          {{if not .Revoked}}
          <div class="action-row">
            <button type="button" class="btn-sm" onclick="rollKey('{{.ID}}')">Roll</button>
            <button type="button" class="btn-danger btn-sm" onclick="revokeKey('{{.ID}}')">Revoke</button>
          </div>
          {{end}}
        </td>
      </tr>
    {{end}}
    </tbody>
  </table></div></div>
  {{else}}
  <div id="no-api-keys" class="empty-state">
    <p><strong>No API keys yet.</strong></p>
    <p class="muted">Create your first API key below to authenticate MCP client requests with <code>X-API-Key</code> or <code>Authorization: Bearer</code>.</p>
  </div>
  {{end}}
  <div class="card form-card">
    <form class="form-row" onsubmit="createKey(event)">
      <input name="name" class="input-grow" placeholder="key name (e.g. claude-desktop)">
      <button type="submit" class="primary">Create API key</button>
    </form>
  </div>
</section>

<section id="policies">
  <h2>Tool Policies (Per API Key)</h2>
  <p class="muted">Optional glob rules per key. Empty lists allow all tools by default; deny always wins; confirm-required tools require <code>X-Mcpgate-Confirm: true</code>.</p>
  {{if .KeyPolicies}}
  <div class="card table-card"><div class="table-wrap"><table id="policies-table">
    <thead>
      <tr>
        <th>Key</th>
        <th>Allowed</th>
        <th>Denied</th>
        <th>Confirm Required</th>
        <th></th>
      </tr>
    </thead>
    <tbody>
    {{range .KeyPolicies}}
      <tr data-policy-key-id="{{.KeyID}}">
        <td>{{.KeyName}} <span class="muted">(<code>{{.KeyID}}</code>)</span></td>
        <td>{{if .AllowedCSV}}<code>{{.AllowedCSV}}</code>{{else}}<span class="muted">all (default)</span>{{end}}</td>
        <td>{{if .DeniedCSV}}<code>{{.DeniedCSV}}</code>{{else}}<span class="muted">—</span>{{end}}</td>
        <td>{{if .ConfirmCSV}}<code>{{.ConfirmCSV}}</code>{{else}}<span class="muted">—</span>{{end}}</td>
        <td><button type="button" class="btn-sm" onclick="selectPolicyKey('{{.KeyID}}')">Edit</button></td>
      </tr>
    {{end}}
    </tbody>
  </table></div></div>
  <div class="card form-card">
    <form id="policy-form" class="form-row" onsubmit="saveKeyPolicy(event)">
      <select name="key_id" id="policy-key-select" aria-label="API key" onchange="syncPolicyInputs()">
        {{range .KeyPolicies}}
        <option value="{{.KeyID}}" data-allowed="{{.AllowedCSV}}" data-denied="{{.DeniedCSV}}" data-confirm="{{.ConfirmCSV}}">{{.KeyName}} ({{.KeyID}})</option>
        {{end}}
      </select>
      <input name="allowed_tools" id="policy-allowed" class="input-grow" placeholder="allowed globs (comma-separated, empty = all)">
      <input name="denied_tools" id="policy-denied" class="input-grow" placeholder="denied globs (wins over allow)">
      <input name="confirm_required_tools" id="policy-confirm" class="input-grow" placeholder="confirm-required globs">
      <button type="submit" class="primary">Save policy</button>
    </form>
  </div>
  {{else}}
  <div class="empty-state"><p>Create an active API key above to configure per-key tool policies.</p></div>
  {{end}}
</section>

<section id="budgets">
  <h2>Spend Budgets (Per API Key)</h2>
  <p class="muted">Optional daily/monthly request and estimated cost caps per key (default estimate <code>$0.001</code>/call unless overridden). Reaching 80% emits a warning header and <code>budget_warn</code> receipt; 100% opens the hard circuit breaker (<code>-32005</code>, <code>budget_deny</code>).</p>
  {{if .KeyBudgets}}
  {{if .ConfiguredBudgets}}
  <div class="cards" style="margin-bottom: 1rem;">
    {{range .ConfiguredBudgets}}
    <div class="card" data-budget-card-key-id="{{.KeyID}}">
      <div class="card-head">
        <h3>{{.KeyName}}</h3>
        <span class="{{.StatusBadgeClass}}">{{.StatusLabel}}</span>
      </div>
      <div class="metric-line">Peak usage: <strong>{{.PeakSummary}}</strong></div>
      <div class="quota-bar" role="progressbar" aria-valuenow="{{.PercentInt}}" aria-valuemin="0" aria-valuemax="100" aria-label="Budget utilization for {{.KeyName}}">
        <div class="quota-bar-fill {{.BarClass}}" style="{{.BarWidthStyle}}"></div>
      </div>
      <div class="metric-line">Projected exhaustion: <strong>{{.ProjectedExhaustionText}}</strong></div>
      {{if .BurnRateText}}<div class="metric-line">Burn rate: {{.BurnRateText}}</div>{{end}}
      {{range .CapLines}}<div class="metric-line">{{.}}</div>{{end}}
    </div>
    {{end}}
  </div>
  {{end}}
  <div class="card table-card"><div class="table-wrap"><table id="budgets-table">
    <thead>
      <tr>
        <th>Key</th>
        <th>Daily Req</th>
        <th>Monthly Req</th>
        <th>Daily USD</th>
        <th>Monthly USD</th>
        <th>Tool Costs (est.)</th>
        <th>Status</th>
        <th></th>
      </tr>
    </thead>
    <tbody>
    {{range .KeyBudgets}}
      <tr data-budget-key-id="{{.KeyID}}">
        <td>{{.KeyName}} <span class="muted">(<code>{{.KeyID}}</code>)</span></td>
        <td>{{.DailyReqText}}</td>
        <td>{{.MonthlyReqText}}</td>
        <td>{{.DailyCostText}}</td>
        <td>{{.MonthlyCostText}}</td>
        <td>{{if .ToolCostsCSV}}<code>{{.ToolCostsCSV}}</code>{{else}}<span class="muted">{{.DefaultCostLabel}}</span>{{end}}</td>
        <td><span class="{{.StatusBadgeClass}}">{{.StatusLabel}}</span></td>
        <td><button type="button" class="btn-sm" onclick="selectBudgetKey('{{.KeyID}}')">Edit</button></td>
      </tr>
    {{end}}
    </tbody>
  </table></div></div>
  <div class="card form-card">
    <form id="budget-form" class="form-row" onsubmit="saveKeyBudget(event)">
      <select name="key_id" id="budget-key-select" aria-label="API key" onchange="syncBudgetInputs()">
        {{range .KeyBudgets}}
        <option value="{{.KeyID}}" data-daily-req="{{.DailyReqInput}}" data-monthly-req="{{.MonthlyReqInput}}" data-daily-cost="{{.DailyCostInput}}" data-monthly-cost="{{.MonthlyCostInput}}" data-default-cost="{{.DefaultCostInput}}" data-tool-costs="{{.ToolCostsCSV}}">{{.KeyName}} ({{.KeyID}})</option>
        {{end}}
      </select>
      <input name="daily_request_cap" id="budget-daily-req" type="number" min="0" step="1" placeholder="daily req cap (0 = off)">
      <input name="monthly_request_cap" id="budget-monthly-req" type="number" min="0" step="1" placeholder="monthly req cap (0 = off)">
      <input name="daily_cost_cap_usd" id="budget-daily-cost" type="number" min="0" step="0.001" placeholder="daily USD cap (0 = off)">
      <input name="monthly_cost_cap_usd" id="budget-monthly-cost" type="number" min="0" step="0.001" placeholder="monthly USD cap (0 = off)">
      <input name="default_tool_cost_usd" id="budget-default-cost" type="number" min="0" step="0.0001" placeholder="default $/call (0.001 est.)">
      <input name="tool_costs" id="budget-tool-costs" class="input-grow" placeholder="tool costs (e.g. web_search=0.05, code_*=0.10)">
      <button type="submit" class="primary">Save budget</button>
    </form>
  </div>
  {{else}}
  <div class="empty-state"><p>Create an active API key above to configure per-key spend budgets.</p></div>
  {{end}}
</section>

<section id="secrets">
  <h2>SecretGate (Per API Key)</h2>
  <p class="muted">Deterministic secret scanning on <code>tools/call</code> arguments and responses. Modes: <code>off</code> (disabled), <code>warn</code> (warning header/field + <code>secret_warn</code> receipt), <code>block</code> (HTTP 403 / <code>-32006</code> + <code>secret_block</code> receipt), or <code>redact</code> (replaces spans with <code>[REDACTED:&lt;type&gt;]</code> + <code>secret_redact</code> receipt). Secret values are never stored or displayed.</p>
  {{if .KeySecretPolicies}}
  <div class="card table-card"><div class="table-wrap"><table id="secret-policies-table">
    <thead>
      <tr>
        <th>Key</th>
        <th>Mode</th>
        <th></th>
      </tr>
    </thead>
    <tbody>
    {{range .KeySecretPolicies}}
      <tr data-secret-policy-key-id="{{.KeyID}}">
        <td>{{.KeyName}} <span class="muted">(<code>{{.KeyID}}</code>)</span></td>
        <td><span class="{{.BadgeClass}}">{{.Mode}}</span></td>
        <td><button type="button" class="btn-sm" onclick="selectSecretPolicyKey('{{.KeyID}}')">Edit</button></td>
      </tr>
    {{end}}
    </tbody>
  </table></div></div>
  <div class="card form-card">
    <form id="secret-policy-form" class="form-row" onsubmit="saveKeySecretPolicy(event)">
      <select name="key_id" id="secret-policy-key-select" aria-label="API key" onchange="syncSecretPolicyInputs()">
        {{range .KeySecretPolicies}}
        <option value="{{.KeyID}}" data-mode="{{.Mode}}">{{.KeyName}} ({{.KeyID}})</option>
        {{end}}
      </select>
      <select name="mode" id="secret-policy-mode" aria-label="SecretGate mode">
        <option value="off">off — disabled</option>
        <option value="warn">warn — header + secret_warn receipt</option>
        <option value="block">block — reject (403 / -32006)</option>
        <option value="redact">redact — [REDACTED:&lt;type&gt;]</option>
      </select>
      <button type="submit" class="primary">Save secret policy</button>
    </form>
  </div>
  {{else}}
  <div class="empty-state"><p>Create an active API key above to configure per-key SecretGate policies.</p></div>
  {{end}}
  <div class="card" id="secret-events-card" style="margin-top: 1rem;">
    <div class="card-head">
      <h3>Recent Secret Events</h3>
      {{if .SecretEvents}}<span class="status-badge {{if .ReceiptsChainValid}}status-active{{else}}health-down{{end}}">{{if .ReceiptsChainValid}}Chain verified{{else}}Chain invalid{{end}}</span>{{else}}<span class="muted">No events</span>{{end}}
    </div>
    {{if .SecretEvents}}
    <div class="table-wrap"><table id="secret-events-table">
      <thead>
        <tr>
          <th>Time (UTC)</th>
          <th>Key</th>
          <th>Server</th>
          <th>Tool</th>
          <th>Decision</th>
          <th>Detectors</th>
          <th>Locations</th>
          <th>Hash</th>
        </tr>
      </thead>
      <tbody>
      {{range .SecretEvents}}
        <tr>
          <td>{{.TimestampText}}</td>
          <td><code>{{.KeyID}}</code></td>
          <td><code>{{.Server}}</code></td>
          <td><code>{{.Tool}}</code></td>
          <td><span class="{{.BadgeClass}}">{{.Decision}}</span></td>
          <td><code>{{.DetectorsText}}</code></td>
          <td><code>{{.LocationsText}}</code></td>
          <td><code title="{{.Hash}}">{{.HashShort}}</code></td>
        </tr>
      {{end}}
      </tbody>
    </table></div>
    {{else}}
    <p class="muted" style="margin: 0;">No secret events recorded yet. Enable <code>warn</code>, <code>block</code>, or <code>redact</code> on an API key to scan <code>tools/call</code> arguments and responses.</p>
    {{end}}
  </div>
</section>

<section id="receipts">
  <h2>Recent Receipts {{if .Receipts}}<span class="status-badge {{if .ReceiptsChainValid}}status-active{{else}}health-down{{end}}">{{if .ReceiptsChainValid}}Chain verified{{else}}Chain invalid{{end}}</span>{{end}}</h2>
  {{if .Receipts}}
  <div class="card table-card"><div class="table-wrap"><table id="receipts-table">
    <thead>
      <tr>
        <th>Time (UTC)</th>
        <th>Key</th>
        <th>Server</th>
        <th>Tool</th>
        <th>Decision</th>
        <th>Rule</th>
        <th>Hash</th>
      </tr>
    </thead>
    <tbody>
    {{range .Receipts}}
      <tr>
        <td>{{.TimestampText}}</td>
        <td><code>{{.KeyID}}</code></td>
        <td><code>{{.Server}}</code></td>
        <td><code>{{.Tool}}</code></td>
        <td><span class="{{.BadgeClass}}">{{.Decision}}</span></td>
        <td><code>{{.Rule}}</code></td>
        <td><code title="{{.Hash}}">{{.HashShort}}</code></td>
      </tr>
    {{end}}
    </tbody>
  </table></div></div>
  {{else}}
  <div class="empty-state"><p>No policy receipts yet. Every <code>tools/call</code> records a hash-chained evidence receipt.</p></div>
  {{end}}
</section>

<section id="quickstart">
  <h2>Quickstart</h2>
  <p>Authenticate requests with <code>X-API-Key: &lt;your-api-key&gt;</code> (or <code>Authorization: Bearer &lt;your-api-key&gt;</code>). Replace <code>&lt;your-api-key&gt;</code> with the key shown once at creation.</p>
  <div class="code-panels">
    <div class="code-panel">
      <div class="code-panel-bar">
        <span class="code-panel-label">List tools (tools/list)</span>
        <button type="button" class="btn-sm" onclick="copySnippet('qs-tools-list', this)">Copy</button>
      </div>
      <pre><code id="qs-tools-list">curl -X POST {{.QuickstartURL}} \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: &lt;your-api-key&gt;' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</code></pre>
    </div>
    <div class="code-panel">
      <div class="code-panel-bar">
        <span class="code-panel-label">Call a tool (tools/call, e.g. demo-echo)</span>
        <button type="button" class="btn-sm" onclick="copySnippet('qs-tools-call', this)">Copy</button>
      </div>
      <pre><code id="qs-tools-call">curl -X POST {{.QuickstartURL}} \
  -H 'Content-Type: application/json' \
  -H 'X-API-Key: &lt;your-api-key&gt;' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}'</code></pre>
    </div>
  </div>
</section>

<section id="plans">
  <h2>Plans &amp; Billing <span class="plan-badge plan-{{.Plan.ID}}">{{.Plan.Name}} plan</span></h2>
  <p class="muted">No overage billing: reaching your monthly quota returns HTTP 429 until the next UTC month reset or a plan upgrade.</p>
  <div class="card current-plan-card">
    <div>
      <div class="current-plan-head">
        <h3>Current plan: {{.Plan.Name}}</h3>
        <span class="plan-badge plan-{{.Plan.ID}}">{{.Plan.Name}} plan</span>
      </div>
      <p class="current-plan-meta">{{.Quota.QuotaText}} <code>tools/call</code>/mo &middot; {{.MaxServers}} servers &middot; {{.MaxKeys}} API keys &middot; {{.Plan.HistoryLabel}} usage history</p>
    </div>
    {{if and (eq .Plan.ID "pro") .Billing.CanOpenPortal}}
    <div class="plan-actions">
      <button type="button" class="primary" onclick="openBillingPortal()">Manage subscription</button>
    </div>
    {{else if and (eq .Plan.ID "free") .Billing.CheckoutEnabled}}
    <div class="plan-actions">
      {{if .Billing.MonthlyEnabled}}
      <button type="button" class="primary" onclick="startCheckout('monthly')">Upgrade to Pro ({{.Billing.ProMonthlyText}})</button>
      {{end}}
      {{if .Billing.YearlyEnabled}}
      <button type="button" onclick="startCheckout('yearly')">Upgrade to Pro ({{.Billing.ProYearlyText}})</button>
      {{end}}
    </div>
    {{end}}
  </div>
  <div class="plan-grid">
    {{range .Plans}}
    <article class="card plan-card{{if eq .ID "pro"}} plan-featured{{end}}{{if .IsCurrent}} plan-current{{end}}">
      <div class="plan-head">
        <h3>{{.Name}}</h3>
        {{if .IsCurrent}}
        <span class="plan-badge plan-{{.ID}}">Current</span>
        {{else if eq .ID "pro"}}
        <span class="plan-badge plan-pro">Recommended</span>
        {{end}}
      </div>
      <div class="plan-price">{{.PriceText}}</div>
      <ul class="plan-specs">
        <li><span><strong>{{.QuotaText}}</strong> <code>tools/call</code></span></li>
        <li><span>{{.MaxServers}} servers</span></li>
        <li><span>{{.MaxKeys}} API keys</span></li>
        <li><span>{{.RateLimitText}}</span></li>
        <li><span>{{.HistoryLabel}} usage history</span></li>
      </ul>
      <div class="plan-footer">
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
      </div>
    </article>
    {{end}}
  </div>
</section>

<section id="alerts-section">
  <h2>Alerts (Last 30 Days)</h2>
  {{if .AlertHistory}}
  <div class="card table-card"><div class="table-wrap"><table id="alerts-table">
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
  </table></div></div>
  {{else}}
  <div class="empty-state"><p>No alerts in the last 30 days.</p></div>
  {{end}}
</section>

</main>

<footer>
  <div class="container"><p>{{.Disclosure}}</p></div>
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
    var card = document.createElement('div');
    card.className = 'card table-card';
    var wrap = document.createElement('div');
    wrap.className = 'table-wrap';
    table = document.createElement('table');
    table.id = 'api-keys-table';
    var head = table.createTHead().insertRow();
    ['Name', 'Prefix', 'Status', 'Today Calls', 'Month Calls', 'Rate Limited', 'Last Used', 'Actions'].forEach(function(h) {
      var th = document.createElement('th');
      th.textContent = h;
      head.appendChild(th);
    });
    table.createTBody();
    wrap.appendChild(table);
    card.appendChild(wrap);
    var empty = document.getElementById('no-api-keys');
    if (empty) empty.replaceWith(card);
  }
  var row = table.tBodies[0].insertRow();
  row.setAttribute('data-key-id', data.id);
  var cells = [data.name, null, null, '0', '0', '0', 'never', null];
  cells.forEach(function(text) {
    var td = row.insertCell();
    if (text !== null) td.textContent = text;
  });
  var code = document.createElement('code');
  code.textContent = data.key_prefix + '...';
  row.cells[1].appendChild(code);
  var badge = document.createElement('span');
  badge.className = 'status-badge status-active';
  badge.textContent = 'Active';
  row.cells[2].appendChild(badge);
  var actions = document.createElement('div');
  actions.className = 'action-row';
  [['Roll', rollKey, 'btn-sm'], ['Revoke', revokeKey, 'btn-danger btn-sm']].forEach(function(item) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = item[2];
    btn.textContent = item[0];
    btn.addEventListener('click', function() { item[1](data.id); });
    actions.appendChild(btn);
  });
  row.cells[7].appendChild(actions);
  var count = document.getElementById('api-keys-count');
  if (count) count.textContent = String(parseInt(count.textContent, 10) + 1);
}
function markKeyRevoked(id) {
  if (!id) return;
  var row = document.querySelector('tr[data-key-id="' + id + '"]');
  if (!row) return;
  var badge = document.createElement('span');
  badge.className = 'status-badge status-revoked';
  badge.textContent = 'Revoked';
  row.cells[2].textContent = '';
  row.cells[2].appendChild(badge);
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
function splitPolicyCSV(raw) {
  if (!raw) return [];
  return raw.split(',').map(function(s) { return s.trim(); }).filter(function(s) { return s.length > 0; });
}
function syncPolicyInputs() {
  var sel = document.getElementById('policy-key-select');
  if (!sel || sel.selectedIndex < 0) return;
  var opt = sel.options[sel.selectedIndex];
  var allowed = document.getElementById('policy-allowed');
  var denied = document.getElementById('policy-denied');
  var confirmEl = document.getElementById('policy-confirm');
  if (allowed) allowed.value = opt.getAttribute('data-allowed') || '';
  if (denied) denied.value = opt.getAttribute('data-denied') || '';
  if (confirmEl) confirmEl.value = opt.getAttribute('data-confirm') || '';
}
function selectPolicyKey(id) {
  var sel = document.getElementById('policy-key-select');
  if (!sel) return;
  sel.value = id;
  syncPolicyInputs();
  var allowed = document.getElementById('policy-allowed');
  if (allowed) allowed.focus();
}
async function saveKeyPolicy(e) {
  e.preventDefault();
  var fd = new FormData(e.target);
  var keyID = fd.get('key_id');
  if (!keyID) return;
  var payload = {
    allowed_tools: splitPolicyCSV(fd.get('allowed_tools')),
    denied_tools: splitPolicyCSV(fd.get('denied_tools')),
    confirm_required_tools: splitPolicyCSV(fd.get('confirm_required_tools'))
  };
  var data = await apiCall('PUT', '/api/v1/keys/' + encodeURIComponent(keyID) + '/policy', payload);
  if (data) location.reload();
}
syncPolicyInputs();
function parseToolCostsCSV(raw) {
  var out = {};
  if (!raw) return out;
  var parts = raw.split(',');
  for (var i = 0; i < parts.length; i++) {
    var entry = parts[i].trim();
    if (!entry) continue;
    var eq = entry.indexOf('=');
    if (eq <= 0) {
      throw new Error('Invalid tool cost entry "' + entry + '": expected tool=usd (e.g. web_search=0.05)');
    }
    var name = entry.slice(0, eq).trim();
    var val = parseFloat(entry.slice(eq + 1).trim());
    if (!name || isNaN(val) || val < 0) {
      throw new Error('Invalid tool cost entry "' + entry + '"');
    }
    out[name] = val;
  }
  return out;
}
function syncBudgetInputs() {
  var sel = document.getElementById('budget-key-select');
  if (!sel || sel.selectedIndex < 0) return;
  var opt = sel.options[sel.selectedIndex];
  var fields = [
    ['budget-daily-req', 'data-daily-req'],
    ['budget-monthly-req', 'data-monthly-req'],
    ['budget-daily-cost', 'data-daily-cost'],
    ['budget-monthly-cost', 'data-monthly-cost'],
    ['budget-default-cost', 'data-default-cost'],
    ['budget-tool-costs', 'data-tool-costs']
  ];
  for (var i = 0; i < fields.length; i++) {
    var el = document.getElementById(fields[i][0]);
    if (el) el.value = opt.getAttribute(fields[i][1]) || '';
  }
}
function selectBudgetKey(id) {
  var sel = document.getElementById('budget-key-select');
  if (!sel) return;
  sel.value = id;
  syncBudgetInputs();
  var daily = document.getElementById('budget-daily-req');
  if (daily) daily.focus();
}
async function saveKeyBudget(e) {
  e.preventDefault();
  var fd = new FormData(e.target);
  var keyID = fd.get('key_id');
  if (!keyID) return;
  var numInt = function(v) { var n = parseInt(String(v || '').trim(), 10); return isNaN(n) ? 0 : n; };
  var numFloat = function(v) { var n = parseFloat(String(v || '').trim()); return isNaN(n) ? 0 : n; };
  var toolCosts;
  try {
    toolCosts = parseToolCostsCSV(fd.get('tool_costs'));
  } catch (err) {
    showFlash(err.message, true);
    return;
  }
  var payload = {
    daily_request_cap: numInt(fd.get('daily_request_cap')),
    monthly_request_cap: numInt(fd.get('monthly_request_cap')),
    daily_cost_cap_usd: numFloat(fd.get('daily_cost_cap_usd')),
    monthly_cost_cap_usd: numFloat(fd.get('monthly_cost_cap_usd')),
    default_tool_cost_usd: numFloat(fd.get('default_tool_cost_usd')),
    tool_costs: toolCosts
  };
  var data = await apiCall('PUT', '/api/v1/keys/' + encodeURIComponent(keyID) + '/budget', payload);
  if (data) location.reload();
}
syncBudgetInputs();
function syncSecretPolicyInputs() {
  var sel = document.getElementById('secret-policy-key-select');
  if (!sel || sel.selectedIndex < 0) return;
  var opt = sel.options[sel.selectedIndex];
  var modeEl = document.getElementById('secret-policy-mode');
  if (modeEl) modeEl.value = opt.getAttribute('data-mode') || 'off';
}
function selectSecretPolicyKey(id) {
  var sel = document.getElementById('secret-policy-key-select');
  if (!sel) return;
  sel.value = id;
  syncSecretPolicyInputs();
  var modeEl = document.getElementById('secret-policy-mode');
  if (modeEl) modeEl.focus();
}
async function saveKeySecretPolicy(e) {
  e.preventDefault();
  var fd = new FormData(e.target);
  var keyID = fd.get('key_id');
  if (!keyID) return;
  var data = await apiCall('PUT', '/api/v1/keys/' + encodeURIComponent(keyID) + '/secret-policy', {
    mode: fd.get('mode')
  });
  if (data) location.reload();
}
syncSecretPolicyInputs();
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

type keyPolicyRowView struct {
	KeyID      string
	KeyName    string
	AllowedCSV string
	DeniedCSV  string
	ConfirmCSV string
}

type keySecretPolicyRowView struct {
	KeyID      string
	KeyName    string
	Mode       string
	BadgeClass string
}

func secretModeBadgeClass(mode cloud.SecretMode) string {
	switch mode {
	case cloud.SecretModeWarn:
		return "health-badge health-degraded"
	case cloud.SecretModeBlock:
		return "health-badge health-down"
	case cloud.SecretModeRedact:
		return "status-badge status-redact"
	default:
		return "status-badge status-revoked"
	}
}

func buildKeySecretPolicyRows(keys []*cloud.APIKey) []keySecretPolicyRowView {
	var rows []keySecretPolicyRowView
	for _, k := range keys {
		if k.Revoked() {
			continue
		}
		mode := k.SecretPolicy.EffectiveMode()
		rows = append(rows, keySecretPolicyRowView{
			KeyID:      k.ID,
			KeyName:    k.Name,
			Mode:       string(mode),
			BadgeClass: secretModeBadgeClass(mode),
		})
	}
	return rows
}

type keyBudgetView struct {
	KeyID                   string
	KeyName                 string
	Configured              bool
	StatusLabel             string
	StatusBadgeClass        string
	BarClass                string
	BarWidthStyle           template.CSS
	PercentInt              int
	PercentText             string
	PeakSummary             string
	ProjectedExhaustionText string
	BurnRateText            string
	CapLines                []string
	DailyReqText            string
	MonthlyReqText          string
	DailyCostText           string
	MonthlyCostText         string
	DailyReqInput           string
	MonthlyReqInput         string
	DailyCostInput          string
	MonthlyCostInput        string
	DefaultCostInput        string
	DefaultCostLabel        string
	ToolCostsCSV            string
}

func formatToolCostsCSV(costs map[string]float64) string {
	if len(costs) == 0 {
		return ""
	}
	names := make([]string, 0, len(costs))
	for k := range costs {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, 0, len(names))
	for _, k := range names {
		parts = append(parts, fmt.Sprintf("%s=%s", k, strconv.FormatFloat(costs[k], 'f', -1, 64)))
	}
	return strings.Join(parts, ", ")
}

func formatUSDCompact(v float64) string {
	if v > 0 && v < 0.01 {
		return fmt.Sprintf("$%.4f", v)
	}
	return fmt.Sprintf("$%.2f", v)
}

func formatCapSummary(c cloud.BudgetCapStatus) string {
	label := strings.ReplaceAll(c.Name, "_", " ")
	if c.Unit == "usd" {
		return fmt.Sprintf("%s: %s / %s (%.1f%%)", label, formatUSDCompact(c.Used), formatUSDCompact(c.Limit), c.PercentUsed)
	}
	return fmt.Sprintf("%s: %s / %s (%.1f%%)", label, formatInt(int64(math.Round(c.Used))), formatInt(int64(math.Round(c.Limit))), c.PercentUsed)
}

func buildKeyBudgetViews(keys []*cloud.APIKey, spendByKey map[string]cloud.KeySpend, now time.Time) (all []keyBudgetView, configured []keyBudgetView) {
	for _, k := range keys {
		if k.Revoked() {
			continue
		}
		sp := spendByKey[k.ID]
		proj := k.Budget.Project(sp, now)

		v := keyBudgetView{
			KeyID:            k.ID,
			KeyName:          k.Name,
			Configured:       proj.Configured,
			StatusLabel:      "off",
			StatusBadgeClass: "status-badge",
			BarClass:         "quota-ok",
			DailyReqText:     "—",
			MonthlyReqText:   "—",
			DailyCostText:    "—",
			MonthlyCostText:  "—",
			DefaultCostLabel: fmt.Sprintf("default (%s)", formatUSDCompact(k.Budget.EffectiveDefaultToolCostUSD())),
			ToolCostsCSV:     formatToolCostsCSV(k.Budget.ToolCosts),
		}
		if k.Budget.DailyRequestCap > 0 {
			v.DailyReqText = fmt.Sprintf("%s / %s", formatInt(sp.DayRequests), formatInt(k.Budget.DailyRequestCap))
			v.DailyReqInput = strconv.FormatInt(k.Budget.DailyRequestCap, 10)
		}
		if k.Budget.MonthlyRequestCap > 0 {
			v.MonthlyReqText = fmt.Sprintf("%s / %s", formatInt(sp.MonthRequests), formatInt(k.Budget.MonthlyRequestCap))
			v.MonthlyReqInput = strconv.FormatInt(k.Budget.MonthlyRequestCap, 10)
		}
		if k.Budget.DailyCostCapUSD > 0 {
			v.DailyCostText = fmt.Sprintf("%s / %s", formatUSDCompact(cloud.MicrosToUSD(sp.DayCostMicros)), formatUSDCompact(k.Budget.DailyCostCapUSD))
			v.DailyCostInput = strconv.FormatFloat(k.Budget.DailyCostCapUSD, 'f', -1, 64)
		}
		if k.Budget.MonthlyCostCapUSD > 0 {
			v.MonthlyCostText = fmt.Sprintf("%s / %s", formatUSDCompact(cloud.MicrosToUSD(sp.MonthCostMicros)), formatUSDCompact(k.Budget.MonthlyCostCapUSD))
			v.MonthlyCostInput = strconv.FormatFloat(k.Budget.MonthlyCostCapUSD, 'f', -1, 64)
		}
		if k.Budget.DefaultToolCost > 0 {
			v.DefaultCostInput = strconv.FormatFloat(k.Budget.DefaultToolCost, 'f', -1, 64)
		}

		if proj.Configured {
			clamped := proj.MaxPercentUsed
			if clamped < 0 {
				clamped = 0
			}
			if clamped > 100 {
				clamped = 100
			}
			v.PercentInt = int(math.Round(clamped))
			v.PercentText = fmt.Sprintf("%.1f%%", proj.MaxPercentUsed)
			v.BarWidthStyle = template.CSS(fmt.Sprintf("width: %.1f%%;", clamped))

			switch proj.Status {
			case "exhausted":
				v.StatusLabel = "exhausted"
				v.StatusBadgeClass = "health-badge health-down"
				v.BarClass = "quota-exhausted"
			case "warning":
				v.StatusLabel = "warning"
				v.StatusBadgeClass = "health-badge health-degraded"
				v.BarClass = "quota-warning"
			default:
				v.StatusLabel = "ok"
				v.StatusBadgeClass = "status-badge status-active"
				v.BarClass = "quota-ok"
			}

			for _, c := range proj.Caps {
				line := formatCapSummary(c)
				v.CapLines = append(v.CapLines, line)
				if c.Name == proj.LimitingCap {
					v.PeakSummary = line
					if c.BurnRatePerHour > 0 {
						if c.Unit == "usd" {
							v.BurnRateText = fmt.Sprintf("$%.4f/hr", c.BurnRatePerHour)
						} else {
							v.BurnRateText = fmt.Sprintf("%.1f req/hr", c.BurnRatePerHour)
						}
					}
				}
			}

			switch {
			case proj.Status == "exhausted":
				v.ProjectedExhaustionText = "Exhausted now — circuit breaker open"
			case proj.ProjectedExhaustionAt != nil && proj.ExhaustsBeforeReset:
				v.ProjectedExhaustionText = proj.ProjectedExhaustionAt.UTC().Format("2006-01-02 15:04 UTC") + " (before reset)"
			case proj.ProjectedExhaustionAt != nil:
				v.ProjectedExhaustionText = proj.ProjectedExhaustionAt.UTC().Format("2006-01-02 15:04 UTC") + " (after reset — on track)"
			default:
				v.ProjectedExhaustionText = "No burn yet"
			}
			configured = append(configured, v)
		}
		all = append(all, v)
	}
	return all, configured
}

type receiptRowView struct {
	TimestampText string
	KeyID         string
	Server        string
	Tool          string
	Decision      string
	BadgeClass    string
	Rule          string
	Hash          string
	HashShort     string
}

func buildKeyPolicyRows(keys []*cloud.APIKey) []keyPolicyRowView {
	var rows []keyPolicyRowView
	for _, k := range keys {
		if k.Revoked() {
			continue
		}
		rows = append(rows, keyPolicyRowView{
			KeyID:      k.ID,
			KeyName:    k.Name,
			AllowedCSV: strings.Join(k.Policy.AllowedTools, ", "),
			DeniedCSV:  strings.Join(k.Policy.DeniedTools, ", "),
			ConfirmCSV: strings.Join(k.Policy.ConfirmRequiredTools, ", "),
		})
	}
	return rows
}

type secretEventRowView struct {
	TimestampText string
	KeyID         string
	Server        string
	Tool          string
	Decision      string
	BadgeClass    string
	DetectorsText string
	LocationsText string
	Hash          string
	HashShort     string
}

func receiptDecisionBadgeClass(d cloud.PolicyDecision) string {
	switch d {
	case cloud.DecisionDeny, cloud.DecisionBudgetDeny, cloud.DecisionSecretBlock:
		return "health-badge health-down"
	case cloud.DecisionConfirm, cloud.DecisionBudgetWarn, cloud.DecisionSecretWarn:
		return "health-badge health-degraded"
	case cloud.DecisionSecretRedact:
		return "status-badge status-redact"
	default:
		return "status-badge status-active"
	}
}

func buildSecretEventRows(receipts []*cloud.Receipt, limit int) []secretEventRowView {
	var rows []secretEventRowView
	for _, r := range receipts {
		if !cloud.IsSecretDecision(r.Decision) {
			continue
		}
		findings := cloud.ParseSecretRule(r.Rule)
		detectors := cloud.FormatSecretDetectorList(findings)
		locs := make([]string, 0, len(findings))
		for _, f := range findings {
			locs = append(locs, fmt.Sprintf("%s (#%s)", f.Path, f.Fingerprint))
		}
		locations := strings.Join(locs, ", ")
		if detectors == "" {
			detectors = r.Rule
		}
		if locations == "" {
			locations = "—"
		}
		short := r.Hash
		if len(short) > 12 {
			short = short[:12]
		}
		rows = append(rows, secretEventRowView{
			TimestampText: r.Timestamp.UTC().Format("2006-01-02 15:04:05"),
			KeyID:         r.KeyID,
			Server:        r.Server,
			Tool:          r.Tool,
			Decision:      string(r.Decision),
			BadgeClass:    receiptDecisionBadgeClass(r.Decision),
			DetectorsText: detectors,
			LocationsText: locations,
			Hash:          r.Hash,
			HashShort:     short,
		})
		if limit > 0 && len(rows) >= limit {
			break
		}
	}
	return rows
}

func buildReceiptRows(receipts []*cloud.Receipt) []receiptRowView {
	rows := make([]receiptRowView, 0, len(receipts))
	for _, r := range receipts {
		short := r.Hash
		if len(short) > 12 {
			short = short[:12]
		}
		rows = append(rows, receiptRowView{
			TimestampText: r.Timestamp.UTC().Format("2006-01-02 15:04:05"),
			KeyID:         r.KeyID,
			Server:        r.Server,
			Tool:          r.Tool,
			Decision:      string(r.Decision),
			BadgeClass:    receiptDecisionBadgeClass(r.Decision),
			Rule:          r.Rule,
			Hash:          r.Hash,
			HashShort:     short,
		})
	}
	return rows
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
	allReceipts, err := s.store.ReceiptsForUser(ctx, user.ID, "", 0)
	if err != nil {
		s.logger.Error("dashboard load receipts failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}
	recentReceipts := allReceipts
	if len(recentReceipts) > 25 {
		recentReceipts = recentReceipts[:25]
	}
	chronologicalReceipts := append([]*cloud.Receipt(nil), allReceipts...)
	slices.Reverse(chronologicalReceipts)
	receiptsChainValid := cloud.VerifyReceiptChain(chronologicalReceipts) == nil
	budgetSpendByKey, err := s.store.BudgetSpendForUser(ctx, user.ID, nowUTC)
	if err != nil {
		s.logger.Error("dashboard load budget spend failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}
	keyBudgets, configuredBudgets := buildKeyBudgetViews(keys, budgetSpendByKey, nowUTC)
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
		"KeyPolicies":           buildKeyPolicyRows(keys),
		"KeyBudgets":            keyBudgets,
		"ConfiguredBudgets":     configuredBudgets,
		"KeySecretPolicies":     buildKeySecretPolicyRows(keys),
		"SecretEvents":          buildSecretEventRows(allReceipts, 25),
		"Receipts":              buildReceiptRows(recentReceipts),
		"ReceiptsChainValid":    receiptsChainValid,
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
