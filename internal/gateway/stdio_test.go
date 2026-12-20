package gateway_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/sunwen1983/mcpgate/internal/backend"
	"github.com/sunwen1983/mcpgate/internal/config"
	"github.com/sunwen1983/mcpgate/internal/gateway"
)

// stdioConfig builds a config with the named backends and no API keys:
// stdio mode is a local trust boundary (no header auth is possible).
func stdioConfig(names ...string) *config.Config {
	cfg := &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
	}
	for _, n := range names {
		cfg.Backends = append(cfg.Backends, config.Backend{
			Name:      n,
			Transport: "http",
			URL:       "http://localhost:1/unused",
			Timeout:   config.Duration(5 * time.Second),
			Cache: config.CacheConfig{
				ToolsListTTL:   config.Duration(time.Minute),
				ToolsCallTTL:   config.Duration(time.Minute),
				CacheableTools: []string{"echo", "add"},
			},
			Breaker: config.BreakerConfig{FailureThreshold: 5, Cooldown: config.Duration(time.Minute)},
		})
	}
	return cfg
}

// toolsListFake returns a fake backend serving the given tool names.
func toolsListFake(tools ...string) *fakeBackend {
	list := make([]any, 0, len(tools))
	for _, name := range tools {
		list = append(list, map[string]any{"name": name})
	}
	return &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		if req.Method == "tools/list" {
			return &backend.Response{JSONRPC: "2.0", ID: req.ID,
				Result: map[string]any{"tools": list}}
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{"ok": true}}
	}}
}

// buildEchoBackend compiles examples/echo-backend into a temp binary,
// so stdio tests can drive the gateway against a real backend process
// instead of a mock (mocks echo "id":null for a missing id and hide
// id-handling bugs in the real backend path).
func buildEchoBackend(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "echo-backend")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	srcDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "examples", "echo-backend")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=mod")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build echo-backend: %v\n%s", err, out)
	}
	return bin
}

// realStdioConfig builds a config with one real stdio backend (the
// echo-backend binary). No cache TTLs: every tools/list round must
// reach the backend, so a caching layer cannot mask a broken list.
func realStdioConfig(bin string) *config.Config {
	return &config.Config{
		Listen:           ":0",
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
		Backends: []config.Backend{{
			Name:      "echo",
			Transport: "stdio",
			Command:   []string{bin},
			Timeout:   config.Duration(5 * time.Second),
			Breaker:   config.BreakerConfig{FailureThreshold: 5, Cooldown: config.Duration(time.Minute)},
		}},
	}
}

// realStdioGateway builds a Gateway whose backends are real processes
// spawned from the config, mirroring the production stdio binary.
func realStdioGateway(t *testing.T, cfg *config.Config) *gateway.Gateway {
	t.Helper()
	return gateway.NewTestGateway(t, cfg,
		func(c config.Backend) (backend.Backend, error) { return backend.New(c) })
}

// The gateway's internal tools/list requests (the aggregate list and
// the routing-index build) must carry a JSON-RPC id: without one the
// request is a notification, a compliant backend never answers it, and
// the echo backend answers without an id, which the stdio backend
// rejects ("response has no id") — so tools/list fails with "all
// backends unavailable" and every tools/call then reports "unknown
// tool". Regression test for v0.3.0, driven against the real backend.
func TestStdioToolsListWithRealBackend(t *testing.T) {
	g := realStdioGateway(t, realStdioConfig(buildEchoBackend(t)))

	input := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}` + "\n"
	resps := runStdio(t, g, input)
	if len(resps) != 3 {
		t.Fatalf("want 3 responses, got %+v", resps)
	}
	if resps[1].Error != nil {
		t.Fatalf("tools/list errored: %v", resps[1].Error)
	}
	tools, ok := resps[1].Result["tools"].([]any)
	if !ok || len(tools) != 2 {
		t.Fatalf("tools = %v, want echo and add", resps[1].Result["tools"])
	}
	if resps[2].Error != nil {
		t.Fatalf("tools/call errored: %v", resps[2].Error)
	}
	content, _ := resps[2].Result["content"].([]any)
	if len(content) != 1 || content[0].(map[string]any)["text"] != "hi" {
		t.Errorf("tools/call content = %v, want text hi", resps[2].Result["content"])
	}
}

// tools/call before any tools/list builds the routing index from an
// internal tools/list round; that round must carry an id too, or the
// index build fails and the call reports "unknown tool".
func TestStdioToolsCallWithoutListWithRealBackend(t *testing.T) {
	g := realStdioGateway(t, realStdioConfig(buildEchoBackend(t)))

	input := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}` + "\n" +
		`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi"}}}` + "\n"
	resps := runStdio(t, g, input)
	if len(resps) != 2 {
		t.Fatalf("want 2 responses, got %+v", resps)
	}
	if resps[1].Error != nil {
		t.Fatalf("tools/call errored: %v", resps[1].Error)
	}
	content, _ := resps[1].Result["content"].([]any)
	if len(content) != 1 || content[0].(map[string]any)["text"] != "hi" {
		t.Errorf("tools/call content = %v, want text hi", resps[1].Result["content"])
	}
}

// runStdio feeds lines to ServeStdio and parses every output line as a
// JSON-RPC response — which also proves stdout carries nothing but
// protocol messages.
func runStdio(t *testing.T, g *gateway.Gateway, input string) []backend.Response {
	t.Helper()
	var out strings.Builder
	if err := g.ServeStdio(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	var resps []backend.Response
	sc := bufio.NewScanner(strings.NewReader(out.String()))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var resp backend.Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("stdout line is not JSON-RPC: %q: %v", line, err)
		}
		resps = append(resps, resp)
	}
	return resps
}

func TestStdioInitialize(t *testing.T) {
	g := gateway.NewTestGateway(t, stdioConfig("fake"),
		func(c config.Backend) (backend.Backend, error) { return toolsListFake("echo"), nil })

	resps := runStdio(t, g,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`+"\n")
	if len(resps) != 1 {
		t.Fatalf("want 1 response, got %d", len(resps))
	}
	r := resps[0]
	if r.Error != nil {
		t.Fatalf("initialize errored: %v", r.Error)
	}
	if r.Result["protocolVersion"] != "2025-03-26" {
		t.Errorf("protocolVersion = %v, want echoed 2025-03-26", r.Result["protocolVersion"])
	}
	info, ok := r.Result["serverInfo"].(map[string]any)
	if !ok || info["name"] != "mcpgate" {
		t.Errorf("serverInfo = %v, want name mcpgate", r.Result["serverInfo"])
	}
}

func TestStdioToolsListAggregatesBackends(t *testing.T) {
	fakes := map[string]*fakeBackend{
		"one": toolsListFake("echo"),
		"two": toolsListFake("add", "mul"),
	}
	g := gateway.NewTestGateway(t, stdioConfig("one", "two"),
		func(c config.Backend) (backend.Backend, error) { return fakes[c.Name], nil })

	resps := runStdio(t, g, `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`+"\n")
	if len(resps) != 1 || resps[0].Error != nil {
		t.Fatalf("tools/list: %+v", resps)
	}
	tools, ok := resps[0].Result["tools"].([]any)
	if !ok || len(tools) != 3 {
		t.Fatalf("tools = %v, want 3 merged tools", resps[0].Result["tools"])
	}
	names := map[string]bool{}
	for _, tool := range tools {
		names[tool.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"echo", "add", "mul"} {
		if !names[want] {
			t.Errorf("merged tools/list missing %q: %v", want, names)
		}
	}
}

func TestStdioToolsListDedupesCollidingToolNames(t *testing.T) {
	fakes := map[string]*fakeBackend{
		"one": toolsListFake("echo", "shared"),
		"two": toolsListFake("shared", "add"),
	}
	g := gateway.NewTestGateway(t, stdioConfig("one", "two"),
		func(c config.Backend) (backend.Backend, error) { return fakes[c.Name], nil })

	input := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shared"}}` + "\n"
	resps := runStdio(t, g, input)
	if len(resps) != 2 || resps[1].Error != nil {
		t.Fatalf("responses: %+v", resps)
	}
	tools, ok := resps[0].Result["tools"].([]any)
	if !ok || len(tools) != 3 {
		t.Fatalf("tools = %v, want 3 (echo, shared once, add)", resps[0].Result["tools"])
	}
	names := map[string]int{}
	for _, tool := range tools {
		names[tool.(map[string]any)["name"].(string)]++
	}
	if names["shared"] != 1 {
		t.Errorf("shared listed %d times, want 1", names["shared"])
	}
	// The colliding tool routes to the first owner ("one"): "one"
	// served tools/list + tools/call, "two" only tools/list.
	if got := fakes["one"].Calls(); got != 2 {
		t.Errorf("backend one calls = %d, want 2 (tools/list + tools/call)", got)
	}
	if got := fakes["two"].Calls(); got != 1 {
		t.Errorf("backend two calls = %d, want 1 (tools/list only)", got)
	}
}

func TestStdioToolsCallRoutesToOwner(t *testing.T) {
	fakes := map[string]*fakeBackend{
		"one": toolsListFake("echo"),
		"two": toolsListFake("add"),
	}
	g := gateway.NewTestGateway(t, stdioConfig("one", "two"),
		func(c config.Backend) (backend.Backend, error) { return fakes[c.Name], nil })

	input := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add","arguments":{"a":1,"b":2}}}` + "\n"
	resps := runStdio(t, g, input)
	if len(resps) != 2 || resps[1].Error != nil {
		t.Fatalf("responses: %+v", resps)
	}
	// Both backends were listed once; only "two" got the extra tools/call.
	if got := fakes["one"].Calls(); got != 1 {
		t.Errorf("backend one calls = %d, want 1 (tools/list only)", got)
	}
	if got := fakes["two"].Calls(); got != 2 {
		t.Errorf("backend two calls = %d, want 2 (tools/list + tools/call)", got)
	}
}

// A tools/call that arrives before any tools/list builds the routing
// index from a tools/list round. That implicit list request must carry
// no tools/call params: sending the call's name/arguments as list
// params would leak call arguments into a list request (and pollute
// the tools/list cache key), and a strict backend that validates
// tools/list params could reject the index build outright.
func TestStdioToolsCallWithoutListDoesNotLeakCallParamsIntoToolsList(t *testing.T) {
	var listParams map[string]any
	listSeen := false
	fake := &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		if req.Method == "tools/list" {
			listSeen = true
			listParams = req.Params
			return &backend.Response{JSONRPC: "2.0", ID: req.ID,
				Result: map[string]any{"tools": []any{
					map[string]any{"name": "echo"},
				}}}
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{"ok": true}}
	}}
	g := gateway.NewTestGateway(t, stdioConfig("fake"),
		func(c config.Backend) (backend.Backend, error) { return fake, nil })

	resps := runStdio(t, g,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"a":1}}}`+"\n")
	if len(resps) != 1 || resps[0].Error != nil {
		t.Fatalf("tools/call without prior list: %+v", resps)
	}
	if !listSeen {
		t.Fatalf("no tools/list request was made to build the routing index")
	}
	if _, ok := listParams["name"]; ok {
		t.Errorf("tools/list params leaked call name: %v", listParams)
	}
	if _, ok := listParams["arguments"]; ok {
		t.Errorf("tools/list params leaked call arguments: %v", listParams)
	}
}

func TestStdioToolsCallUnknownTool(t *testing.T) {
	g := gateway.NewTestGateway(t, stdioConfig("fake"),
		func(c config.Backend) (backend.Backend, error) { return toolsListFake("echo"), nil })

	resps := runStdio(t, g,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nope"}}`+"\n")
	if len(resps) != 1 || resps[0].Error == nil {
		t.Fatalf("want one error response, got %+v", resps)
	}
	if resps[0].Error.Code != -32602 {
		t.Errorf("error code = %d, want -32602", resps[0].Error.Code)
	}
}

func TestStdioToolsCallFilteredToolIsNotAvailable(t *testing.T) {
	fake := toolsListFake("echo", "drop_table")
	cfg := stdioConfig("fake")
	cfg.Backends[0].ToolFilter = config.ToolFilter{Deny: []string{"drop_table"}}
	g := gateway.NewTestGateway(t, cfg,
		func(c config.Backend) (backend.Backend, error) { return fake, nil })

	input := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"drop_table"}}` + "\n"
	resps := runStdio(t, g, input)
	if len(resps) != 2 {
		t.Fatalf("want 2 responses, got %+v", resps)
	}
	// tools/list hides the filtered tool.
	tools, ok := resps[0].Result["tools"].([]any)
	if !ok || len(tools) != 1 {
		t.Fatalf("tools/list = %v, want only echo", resps[0].Result["tools"])
	}
	// tools/call for it must say "not available" (as on the HTTP path),
	// not "unknown tool", and must never reach the backend.
	if resps[1].Error == nil || resps[1].Error.Code != -32602 {
		t.Fatalf("tools/call error = %+v, want -32602", resps[1].Error)
	}
	if got := resps[1].Error.Message; got != `tool "drop_table" is not available` {
		t.Errorf("tools/call message = %q, want not-available wording", got)
	}
	if got := fake.Calls(); got != 1 {
		t.Errorf("backend calls = %d, want 1 (tools/list only)", got)
	}
}

func TestStdioNotificationProducesNoOutput(t *testing.T) {
	fake := toolsListFake("echo")
	g := gateway.NewTestGateway(t, stdioConfig("fake"),
		func(c config.Backend) (backend.Backend, error) { return fake, nil })

	resps := runStdio(t, g,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	if len(resps) != 0 {
		t.Fatalf("notification produced %d responses, want 0", len(resps))
	}
	if fake.NotificationCount() != 1 {
		t.Errorf("backend notifications = %d, want 1 forwarded", fake.NotificationCount())
	}
}

// A config reload that changes the visible tool list notifies the
// stdio client with notifications/tools/list_changed, so a connected
// client re-lists instead of keeping the old list until reconnect.
// Regression test for the gap QuanTradin reported on r/mcp (Dec 3,
// 2026): tool_scopes changed mid-flight and connected clients never
// heard about it — the gateway sent no list_changed at all.
func TestStdioReloadNotifiesToolsChanged(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(reloadTestConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	fake := toolsListBackend()
	g := gateway.NewTestGatewayWithConfigPath(t, cfg,
		func(c config.Backend) (backend.Backend, error) { return fake, nil }, path)

	// Interactive pipes: the test drives stdin and reads stdout line
	// by line while the reload lands from the test goroutine, the
	// way SIGHUP lands from the signal handler in production.
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(stdoutR)
		sc.Buffer(make([]byte, 0, 64<<10), 10<<20)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveErr := make(chan error, 1)
	go func() { serveErr <- g.ServeStdio(ctx, stdinR, stdoutW) }()

	nextLine := func(want string) string {
		t.Helper()
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("stdout closed, want a line for %s", want)
			}
			return line
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", want)
			return ""
		}
	}
	send := func(line string) {
		t.Helper()
		if _, err := io.WriteString(stdinW, line+"\n"); err != nil {
			t.Fatalf("write stdin: %v", err)
		}
	}
	listTools := func(line string) []string {
		t.Helper()
		var resp backend.Response
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			t.Fatalf("stdout line is not JSON-RPC: %q: %v", line, err)
		}
		if resp.Error != nil {
			t.Fatalf("tools/list errored: %v", resp.Error)
		}
		return toolNames(t, resp)
	}

	send(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	nextLine("initialize response")
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if got := listTools(nextLine("tools/list")); len(got) != 3 {
		t.Fatalf("tools before reload = %v, want 3", got)
	}
	if n := fake.Calls(); n != 1 {
		t.Fatalf("backend calls = %d, want 1 (list cached after first call)", n)
	}

	// Deny one tool and reload from the file, as SIGHUP would.
	next := strings.Replace(reloadTestConfig,
		"    timeout: 5s\n",
		"    timeout: 5s\n    tool_filter:\n      deny: [drop_table]\n", 1)
	if err := os.WriteFile(path, []byte(next), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, _, err := g.ReloadFromFile()
	if err != nil {
		t.Fatalf("ReloadFromFile: %v", err)
	}
	if !contains(reloaded, "backends.fake.tool_filter") {
		t.Errorf("reloaded = %v, want backends.fake.tool_filter", reloaded)
	}

	// The client is told the list changed, before it re-lists.
	var notif struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		ID      any    `json:"id"`
	}
	if err := json.Unmarshal([]byte(nextLine("list_changed notification")), &notif); err != nil {
		t.Fatalf("notification is not JSON-RPC: %v", err)
	}
	if notif.JSONRPC != "2.0" || notif.Method != "notifications/tools/list_changed" || notif.ID != nil {
		t.Errorf("notification = %+v, want a notifications/tools/list_changed notification (no id)", notif)
	}

	// And the re-list shows the new filter: the denied tool is gone,
	// which also proves the reload cleared the cached list.
	send(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	if got := listTools(nextLine("tools/list after reload")); len(got) != 2 {
		t.Errorf("tools after reload = %v, want 2 (drop_table denied)", got)
	}
	if n := fake.Calls(); n != 2 {
		t.Errorf("backend calls = %d, want 2 (cached list cleared on reload)", n)
	}

	// Clean EOF: closing stdin ends ServeStdio.
	_ = stdinW.Close()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Errorf("ServeStdio: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ServeStdio did not return after stdin EOF")
	}
}

func TestStdioUnsupportedMethod(t *testing.T) {
	g := gateway.NewTestGateway(t, stdioConfig("fake"),
		func(c config.Backend) (backend.Backend, error) { return toolsListFake("echo"), nil })

	resps := runStdio(t, g, `{"jsonrpc":"2.0","id":9,"method":"resources/list"}`+"\n")
	if len(resps) != 1 || resps[0].Error == nil || resps[0].Error.Code != -32601 {
		t.Fatalf("want -32601 error, got %+v", resps)
	}
}

func TestStdioParseError(t *testing.T) {
	g := gateway.NewTestGateway(t, stdioConfig("fake"),
		func(c config.Backend) (backend.Backend, error) { return toolsListFake("echo"), nil })

	resps := runStdio(t, g, "this is not json\n")
	if len(resps) != 1 || resps[0].Error == nil || resps[0].Error.Code != -32700 {
		t.Fatalf("want -32700 parse error, got %+v", resps)
	}
}

func TestStdioSchemaRewrite(t *testing.T) {
	var gotArgs map[string]any
	fake := &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		if req.Method == "tools/list" {
			return &backend.Response{JSONRPC: "2.0", ID: req.ID,
				Result: map[string]any{"tools": []any{
					map[string]any{"name": "add",
						"inputSchema": map[string]any{"type": "object",
							"properties": map[string]any{
								"a":     map[string]any{"type": "number"},
								"b":     map[string]any{"type": "number"},
								"debug": map[string]any{"type": "boolean"},
							},
							"required": []any{"a", "b", "debug"}}},
				}}}
		}
		if req.Method == "tools/call" {
			gotArgs, _ = req.Params["arguments"].(map[string]any)
		}
		return &backend.Response{JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{"ok": true}}
	}}
	cfg := stdioConfig("fake")
	cfg.Backends[0].SchemaRewrites = []config.SchemaRewrite{
		{Tool: "add",
			RenameArguments: map[string]string{"a": "first", "b": "second"},
			HideArguments:   []string{"debug"}},
	}
	g := gateway.NewTestGateway(t, cfg,
		func(c config.Backend) (backend.Backend, error) { return fake, nil })

	input := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"add","arguments":{"first":2,"second":3,"debug":true}}}` + "\n"
	resps := runStdio(t, g, input)
	if len(resps) != 2 || resps[0].Error != nil || resps[1].Error != nil {
		t.Fatalf("responses: %+v", resps)
	}
	add := toolByName(t, resps[0], "add")
	if got := schemaProps(t, add); !equalStrings(got, []string{"first", "second"}) {
		t.Errorf("stdio add properties = %v, want [first second]", got)
	}
	if got := schemaRequired(t, add); !equalStrings(got, []string{"first", "second"}) {
		t.Errorf("stdio add required = %v, want [first second]", got)
	}
	// The backend must receive backend names, with the hidden
	// argument stripped.
	if gotArgs["a"] != float64(2) || gotArgs["b"] != float64(3) {
		t.Errorf("backend arguments = %v, want a=2 b=3", gotArgs)
	}
	if _, ok := gotArgs["debug"]; ok {
		t.Errorf("backend arguments still contain hidden debug: %v", gotArgs)
	}
	if _, ok := gotArgs["first"]; ok {
		t.Errorf("backend arguments still contain client name first: %v", gotArgs)
	}
}

// handshakeSamples returns sample counts of
// mcpgate_handshake_duration_seconds for one backend, keyed
// "phase/outcome".
func handshakeSamples(t *testing.T, backendName string) map[string]uint64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]uint64{}
	for _, fam := range families {
		if fam.GetName() != "mcpgate_handshake_duration_seconds" {
			continue
		}
		for _, m := range fam.Metric {
			labels := map[string]string{}
			for _, l := range m.Label {
				labels[l.GetName()] = l.GetValue()
			}
			if labels["backend"] == backendName {
				out[labels["phase"]+"/"+labels["outcome"]] = m.Histogram.GetSampleCount()
			}
		}
	}
	return out
}

// Handshake timing: a stdio tools/list must record a
// mcpgate_handshake_duration_seconds sample (phase=tools_list) so a
// slow backend cold start is visible instead of hiding inside the
// first list. A second list served from cache records
// outcome=cache_hit, keeping cache speed out of the backend
// distribution.
func TestStdioToolsListRecordsHandshakeTiming(t *testing.T) {
	slow := &fakeBackend{resp: func(req *backend.Request) *backend.Response {
		time.Sleep(20 * time.Millisecond)
		return &backend.Response{JSONRPC: "2.0", ID: req.ID,
			Result: map[string]any{"tools": []any{map[string]any{"name": "echo"}}}}
	}}
	g := gateway.NewTestGateway(t, stdioConfig("handshake-slow"),
		func(c config.Backend) (backend.Backend, error) { return slow, nil })

	input := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"
	resps := runStdio(t, g, input)
	if len(resps) != 2 || resps[0].Error != nil || resps[1].Error != nil {
		t.Fatalf("responses: %+v", resps)
	}

	got := handshakeSamples(t, "handshake-slow")
	if got["tools_list/ok"] != 1 {
		t.Errorf("handshake tools_list/ok samples = %d, want 1 (all: %v)", got["tools_list/ok"], got)
	}
	if got["tools_list/cache_hit"] != 1 {
		t.Errorf("handshake tools_list/cache_hit samples = %d, want 1 (all: %v)", got["tools_list/cache_hit"], got)
	}
}
