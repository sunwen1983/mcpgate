package gateway

import (
	"testing"
	"time"

	"github.com/sunwen1983/mcpgate/internal/config"
)

// diffConfigs is unexported, so its table test lives in this internal
// test file; the HTTP-level reload tests live in reload_test.go.
func TestDiffConfigs(t *testing.T) {
	base := &config.Config{
		Listen: ":0",
		APIKeys: []config.APIKey{
			{Key: "key-alice", Name: "alice"},
			{Key: "key-bob", Name: "bob"},
		},
		DefaultRateLimit: config.RateLimit{Rate: 100, Burst: 100},
		Backends: []config.Backend{
			{
				Name:      "fake",
				Transport: "http",
				URL:       "http://localhost:1/unused",
				Timeout:   config.Duration(5 * time.Second),
				Cache: config.CacheConfig{
					ToolsListTTL:   config.Duration(time.Minute),
					ToolsCallTTL:   config.Duration(time.Minute),
					CacheableTools: []string{"echo"},
				},
				Breaker: config.BreakerConfig{FailureThreshold: 2, Cooldown: config.Duration(time.Minute)},
			},
		},
	}
	with := func(mut func(*config.Config)) *config.Config {
		c := *base
		c.APIKeys = append([]config.APIKey(nil), base.APIKeys...)
		c.Backends = append([]config.Backend(nil), base.Backends...)
		mut(&c)
		return &c
	}
	containsStr := func(list []string, want string) bool {
		for _, s := range list {
			if s == want {
				return true
			}
		}
		return false
	}
	cases := []struct {
		name            string
		new             *config.Config
		wantReload      []string
		wantRestart     []string
		wantListChanged bool
	}{
		{"no change", with(func(*config.Config) {}), nil, nil, false},
		{"listen change", with(func(c *config.Config) { c.Listen = ":9090" }),
			nil, []string{"listen"}, false},
		{"api key added", with(func(c *config.Config) {
			c.APIKeys = append(c.APIKeys, config.APIKey{Key: "key-carol", Name: "carol"})
		}), []string{"api_keys"}, nil, false},
		{"tool scopes change", with(func(c *config.Config) {
			c.ToolScopes = map[string][]string{"echo": {"tools:read"}}
		}), []string{"tool_scopes"}, nil, true},
		{"default rate limit change", with(func(c *config.Config) {
			c.DefaultRateLimit = config.RateLimit{Rate: 50, Burst: 50}
		}), []string{"default_rate_limit"}, nil, false},
		{"tls change", with(func(c *config.Config) {
			c.TLS = &config.TLSConfig{CertFile: "cert.pem", KeyFile: "key.pem"}
		}), nil, []string{"tls"}, false},
		{"redis change", with(func(c *config.Config) {
			c.Redis = &config.RedisConfig{Addr: "localhost:6379"}
		}), nil, []string{"redis"}, false},
		{"backend added", with(func(c *config.Config) {
			c.Backends = append(c.Backends, config.Backend{Name: "second", Transport: "http", URL: "http://localhost:2"})
		}), []string{"backends.second.added"}, nil, true},
		{"backend removed", with(func(c *config.Config) {
			c.Backends = nil
		}), []string{"backends.fake.removed"}, nil, true},
		{"backend added and removed", with(func(c *config.Config) {
			c.Backends = []config.Backend{{Name: "second", Transport: "http", URL: "http://localhost:2"}}
		}), []string{"backends.fake.removed", "backends.second.added"}, nil, true},
		{"backend timeout change", with(func(c *config.Config) {
			c.Backends[0].Timeout = config.Duration(10 * time.Second)
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend url change", with(func(c *config.Config) {
			c.Backends[0].URL = "http://localhost:2/unused"
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend auth change", with(func(c *config.Config) {
			c.Backends[0].Auth = config.BackendAuth{Type: "bearer", Token: "x"}
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend transport change", with(func(c *config.Config) {
			c.Backends[0].Transport = "stdio"
			c.Backends[0].Command = []string{"server"}
			c.Backends[0].URL = ""
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend endpoints change", with(func(c *config.Config) {
			c.Backends[0].Endpoints = []string{"http://localhost:2", "http://localhost:3"}
			c.Backends[0].URL = ""
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend strategy change", with(func(c *config.Config) {
			c.Backends[0].Endpoints = []string{"http://localhost:1", "http://localhost:2"}
			c.Backends[0].URL = ""
			c.Backends[0].Strategy = "least_connections"
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend sticky sessions change", with(func(c *config.Config) {
			c.Backends[0].StickySessions = true
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend sticky session ttl change", with(func(c *config.Config) {
			c.Backends[0].StickySessionTTL = config.Duration(10 * time.Minute)
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend headers change", with(func(c *config.Config) {
			c.Backends[0].Headers = map[string]string{"X-Tenant": "acme"}
		}), []string{"backends.fake.connection"}, nil, true},
		{"backend url and tool filter change", with(func(c *config.Config) {
			c.Backends[0].URL = "http://localhost:2/unused"
			c.Backends[0].ToolFilter = config.ToolFilter{Deny: []string{"echo"}}
		}), []string{"backends.fake.connection", "backends.fake.tool_filter"}, nil, true},
		{"backend tool filter change", with(func(c *config.Config) {
			c.Backends[0].ToolFilter = config.ToolFilter{Deny: []string{"echo"}}
		}), []string{"backends.fake.tool_filter"}, nil, true},
		{"backend schema rewrites change", with(func(c *config.Config) {
			c.Backends[0].SchemaRewrites = []config.SchemaRewrite{
				{Tool: "echo", RenameArguments: map[string]string{"text": "message"}},
			}
		}), []string{"backends.fake.schema_rewrites"}, nil, true},
		{"backend breaker change", with(func(c *config.Config) {
			c.Backends[0].Breaker.FailureThreshold = 5
		}), []string{"backends.fake.breaker"}, nil, false},
		{"backend cache change", with(func(c *config.Config) {
			c.Backends[0].Cache.ToolsListTTL = config.Duration(2 * time.Minute)
		}), []string{"backends.fake.cache"}, nil, false},
		{"backend health check change", with(func(c *config.Config) {
			c.Backends[0].HealthCheck.Interval = config.Duration(time.Second)
		}), []string{"backends.fake.health_check"}, nil, false},
		{"backend response rewrites change", with(func(c *config.Config) {
			c.Backends[0].ResponseRewrites = []config.ResponseRewrite{
				{Tool: "echo", RenameFields: map[string]string{"user_id": "userId"}},
			}
		}), []string{"backends.fake.response_rewrites"}, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := diffConfigs(base, tc.new)
			for _, want := range tc.wantReload {
				if !containsStr(d.reloaded, want) {
					t.Errorf("reloaded = %v, want %q", d.reloaded, want)
				}
			}
			for _, want := range tc.wantRestart {
				if !containsStr(d.requiresRestart, want) {
					t.Errorf("requires_restart = %v, want %q", d.requiresRestart, want)
				}
			}
			if len(tc.wantReload) == 0 && len(d.reloaded) != 0 {
				t.Errorf("reloaded = %v, want empty", d.reloaded)
			}
			if len(tc.wantRestart) == 0 && len(d.requiresRestart) != 0 {
				t.Errorf("requires_restart = %v, want empty", d.requiresRestart)
			}
			if d.toolsListChanged() != tc.wantListChanged {
				t.Errorf("toolsListChanged() = %v, want %v", d.toolsListChanged(), tc.wantListChanged)
			}
		})
	}
}
