package gateway_test

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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
