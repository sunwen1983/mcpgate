package main

import (
	"html/template"
	"net/http"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

const sqliteDisclosureText = "M1 Beta Notice: Data is stored in a single SQLite database on one persistent volume with no automated backups yet. Volume loss means data loss (you can re-register servers and issue new API keys). Automated backups are planned for M2."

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
  button { padding: 0.4rem 0.8rem; cursor: pointer; border: 1px solid #ccc; border-radius: 4px; background: #fff; }
  button.primary { background: #111; color: #fff; border-color: #111; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; }
  .card { border: 1px solid #ddd; border-radius: 6px; padding: 1rem; }
  .alert { background: #fff8e1; border: 1px solid #f0c36d; padding: 0.75rem 1rem; border-radius: 6px; margin: 1rem 0; display: none; }
  .form-row { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-top: 0.75rem; }
  input, select { padding: 0.4rem; border: 1px solid #ccc; border-radius: 4px; }
  footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #ddd; font-size: 0.85rem; color: #555; }
</style>
</head>
<body>
<header>
  <div>
    <strong>mcpgate Cloud</strong> &middot; Signed in as <strong>{{.User.GitHubLogin}}</strong> (<code>{{.User.ID}}</code>)
  </div>
  <a href="/auth/logout">Sign out</a>
</header>

<div id="flash" class="alert" role="status"></div>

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
      <div>Quota used: <strong>{{.Usage.Month.Used}} / {{.Usage.Month.Quota}}</strong> tools/call</div>
      <div>tools/list calls: {{.Usage.Month.ListCalls}} (unmetered)</div>
      <div>Errors: {{.Usage.Month.Errors}} &middot; Total ms: {{.Usage.Month.TotalMS}}</div>
    </div>
  </div>
</section>

<section>
  <h2>Registered Servers ({{len .Servers}} / {{.MaxServers}})</h2>
  <p>
    <button type="button" class="primary" onclick="addDemoServer()">Add demo server</button>
    <span>Registers the built-in <code>demo-echo</code> MCP backend so you can test immediately.</span>
  </p>
  {{if .Servers}}
  <table>
    <thead>
      <tr><th>Name</th><th>Gateway URL</th><th>Upstream</th><th>Auth</th><th>Timeout</th><th></th></tr>
    </thead>
    <tbody>
    {{range .Servers}}
      <tr>
        <td><code>{{.Name}}</code></td>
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
  <h2>API Keys ({{len .Keys}} / {{.MaxKeys}})</h2>
  <p>Full key values are shown once at creation or rotation and never stored in plaintext.</p>
  {{if .Keys}}
  <table>
    <thead>
      <tr><th>Name</th><th>Prefix</th><th>Status</th><th>Last Used</th><th>Actions</th></tr>
    </thead>
    <tbody>
    {{range .Keys}}
      <tr>
        <td>{{.Name}}</td>
        <td><code>{{.KeyPrefix}}...</code></td>
        <td>{{if .Revoked}}Revoked{{else}}Active{{end}}</td>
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
  <p>No API keys yet.</p>
  {{end}}
  <form class="form-row" onsubmit="createKey(event)">
    <input name="name" placeholder="key name (e.g. claude-desktop)">
    <button type="submit">Create API key</button>
  </form>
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
async function createKey(e) {
  e.preventDefault();
  var fd = new FormData(e.target);
  var data = await apiCall('POST', '/api/v1/keys', { name: fd.get('name') });
  if (data && data.key) {
    showFlash('New API key (shown once — copy now): ' + data.key);
  }
}
async function rollKey(id) {
  var data = await apiCall('POST', '/api/v1/keys/' + encodeURIComponent(id) + '/roll');
  if (data && data.key) {
    showFlash('Rolled API key (old key revoked; copy new key now): ' + data.key);
  }
}
async function revokeKey(id) {
  var data = await apiCall('POST', '/api/v1/keys/' + encodeURIComponent(id) + '/revoke');
  if (data) location.reload();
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
<title>Sign in — mcpgate Cloud</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; max-width: 520px; margin: 4rem auto; padding: 0 1rem; color: #111; line-height: 1.5; }
  a.btn { display: inline-block; background: #111; color: #fff; text-decoration: none; padding: 0.65rem 1.2rem; border-radius: 6px; font-weight: 600; }
  footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #ddd; font-size: 0.85rem; color: #555; }
</style>
</head>
<body>
  <h1>mcpgate Cloud</h1>
  <p>Sign in with GitHub to register remote MCP servers, manage API keys, and view usage.</p>
  <p><a class="btn" href="/auth/github/login">Sign in with GitHub</a></p>
  <footer><p>{{.Disclosure}}</p></footer>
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

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.authenticateSession(r); ok {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = loginTmpl.Execute(w, map[string]any{
		"Disclosure": sqliteDisclosureText,
	})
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
	usage, status, errMsg := s.computeUsage(r, user.ID, "", 30)
	if errMsg != "" {
		s.logger.Error("dashboard load usage failed", "user_id", user.ID, "status", status)
		http.Error(w, "failed to load dashboard", http.StatusInternalServerError)
		return
	}

	serverDTOs := make([]serverDTO, 0, len(servers))
	for _, srv := range servers {
		serverDTOs = append(serverDTOs, toServerDTO(user.ID, srv))
	}
	keyDTOs := make([]apiKeyDTO, 0, len(keys))
	for _, k := range keys {
		keyDTOs = append(keyDTOs, toAPIKeyDTO(k))
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = dashboardTmpl.Execute(w, map[string]any{
		"User":       user,
		"Servers":    serverDTOs,
		"Keys":       keyDTOs,
		"Usage":      usage,
		"BaseURL":    s.publicBaseURL,
		"MaxServers": cloud.MaxServersPerUser,
		"MaxKeys":    cloud.MaxKeysPerUser,
		"Disclosure": sqliteDisclosureText,
	})
}
