# Configuration

The full configuration reference for mcpgate: one YAML file. The guides that explain what each part does live in the [README](../README.md#configuration).

```yaml
listen: ":8080"

# Optional: terminate TLS in the gateway itself (direct HTTPS on the
# listen address) instead of a reverse proxy (see "TLS termination").
# The pair is loaded at startup, so a bad path or mismatched key fails
# fast; no effect in stdio mode.
# tls:
#   cert_file: "tls/cert.pem"  # PEM chain, leaf first
#   key_file: "tls/key.pem"    # PEM private key; never logged
#   # min_version: "1.2"       # "1.2" (default) or "1.3"

api_keys:
  - key: "test-only-demo-key"      # X-API-Key or Bearer token
    name: "demo"              # appears in logs/metrics, never the key itself
    # scopes: ["tools:read"]  # scopes this key holds (see "Per-tool authorization")
    rate_limit:               # optional per-key override
      requests_per_second: 5
      burst: 10

default_rate_limit:
  requests_per_second: 10
  burst: 20

# Optional: share rate-limit budgets and the response cache across
# replicas via Redis (see "Distributed rate limiting / shared cache
# (Redis)"). Without it, each replica enforces its own per-key budget
# and keeps its own cache.
# redis:
#   addr: "localhost:6379"
#   # password: "..."   # AUTH password; never logged
#   # db: 0             # logical database
#   # key_prefix: "mcpgate:"  # namespace for mcpgate's keys

# Optional: gate individual tools behind scopes (see "Per-tool authorization").
# tool_scopes:
#   drop_table: ["tools:admin"]   # any one listed scope grants the tool
#   truncate: ["tools:admin", "tools:write"]

# Optional: accept OIDC JWT bearer tokens as well as API keys.
# oidc:
#   issuer: "https://accounts.example.com"  # discovery via /.well-known/openid-configuration
#   audience: "mcpgate"                      # required aud claim
#   # jwks_url: "https://accounts.example.com/jwks"  # override discovery
#   # clock_skew: 60s                        # exp/nbf tolerance (default 60s)

# Optional: accept opaque OAuth2 bearer tokens via RFC 7662 introspection.
# oauth:
#   introspection_url: "https://auth.example.com/oauth/introspect"
#   client_id: "gateway"                     # gateway credential at the endpoint
#   client_secret: "s3cret"                  # never logged; rotate before real use
#   # cache_ttl: 60s                         # successful-introspection cache (default 60s, never past exp)

backends:
  - name: "echo"
    transport: "stdio"        # or "http"
    command: ["./echo-backend"]  # stdio: executable + args
    env: {}                   # stdio: extra env vars for the child
    # url: "http://localhost:9000/mcp"  # http: Streamable HTTP endpoint
    # endpoints:                        # http: pool of endpoints instead of one url
    #   - "http://localhost:9000/mcp"   #   (mutually exclusive with url; see "Load balancing")
    #   - "http://localhost:9001/mcp"
    # strategy: "round_robin"           # load-balancing strategy: round_robin (default),
    #                                     # weighted_round_robin, or least_connections
    # weights: [2, 1]                    # weighted_round_robin only: per-endpoint share,
    #                                     # in endpoints order; each >= 1, default 1
    # sticky_sessions: true               # pin each Mcp-Session-Id to the
    #                                     # endpoint that served its initialize
    # sticky_session_ttl: 30m             # idle time before a pin expires (default 30m)
    # auth: {type: "bearer", token: "..."}  # http: gateway -> backend auth
    # headers:                            # http: static headers injected into
    #   X-Gateway: "mcpgate"              #   every request to this backend
    timeout: 10s              # per-request backend timeout (default 10s)
    tool_filter:              # which tools clients may see and call
      # allow: ["echo", "add"]  # non-empty = only these tools are exposed
      deny: ["drop_table"]     # hidden from tools/list, rejected on tools/call
    schema_rewrites:          # reshape tool schemas for clients (see "Schema rewriting")
      - tool: "add"
        rename_arguments: {a: "first", b: "second"}  # client names; translated back on tools/call
        hide_arguments: ["debug"]                    # removed from the schema, stripped from calls
    response_rewrites:        # reshape tool results for clients (see "Response rewriting")
      - tool: "add"
        rename_fields: {user_id: "userId"}  # client names, at any depth in the payload
        hide_fields: ["internal_id"]       # removed from the result at any depth
    cache:
      tools_list_ttl: 60s
      tools_call_ttl: 30s     # 0 disables tools/call caching
      cacheable_tools: ["echo", "add"]
    breaker:
      failure_threshold: 5    # consecutive failures to trip open (0 = never)
      cooldown: 30s           # open duration before a probe is allowed
    health_check:             # active probing (see "Backend health checks")
      interval: 30s           # 0 disables (the default)
      # timeout: 5s           # per-probe timeout (default 5s)
      # failure_threshold: 3  # consecutive failed probes to mark unhealthy (default 3)
```

| Field | Required | Notes |
|---|---|---|
| `listen` | yes | Address the gateway binds, e.g. `:8080` |
| `tls.cert_file` | with `tls` | PEM certificate chain, leaf first; loaded at startup |
| `tls.key_file` | with `tls` | PEM private key matching `cert_file`; never logged |
| `tls.min_version` | no | Lowest TLS version accepted: `"1.2"` (default) or `"1.3"` |
| `api_keys` | yes | At least one; keys must be unique |
| `api_keys[].scopes` | no | Scopes this key holds for per-tool authorization |
| `default_rate_limit` | yes | Applies to keys without an override |
| `redis.addr` | no | Redis address (`host:port`); enables distributed rate limiting |
| `redis.password` | no | Redis AUTH password; never logged |
| `redis.db` | no | Redis logical database (default `0`) |
| `redis.key_prefix` | no | Namespace for mcpgate's keys (default `mcpgate:`) |
| `tool_scopes` | no | Tool name → scopes; holding any listed scope grants the tool |
| `oidc.issuer` | with `oidc` | OIDC issuer URL; JWKS discovered via `/.well-known/openid-configuration` |
| `oidc.audience` | with `oidc` | Required `aud` claim value |
| `oidc.jwks_url` | no | Overrides the discovered JWKS endpoint |
| `oidc.clock_skew` | no | `exp`/`nbf` tolerance; default `60s` |
| `oauth.introspection_url` | with `oauth` | RFC 7662 introspection endpoint |
| `oauth.client_id` | with `oauth` | Gateway credential at the introspection endpoint (HTTP Basic) |
| `oauth.client_secret` | with `oauth` | Gateway credential at the introspection endpoint; never logged |
| `oauth.cache_ttl` | no | Successful-introspection cache; default `60s`, never past the token's `exp` |
| `backends` | yes | At least one; names must be unique |
| `backends[].transport` | yes | `stdio` or `http` |
| `backends[].command` | stdio | Executable + args for the child process |
| `backends[].url` | http | Absolute `http(s)` URL of the Streamable HTTP endpoint |
| `backends[].endpoints` | no | http only: pool of endpoint URLs instead of `url` (mutually exclusive; see "Load balancing") |
| `backends[].strategy` | no | Load-balancing strategy across `endpoints`: `round_robin` (default), `weighted_round_robin`, or `least_connections` (see "Load balancing") |
| `backends[].weights` | no | `weighted_round_robin` only: per-endpoint share, in `endpoints` order; each ≥ 1, default 1 |
| `backends[].sticky_sessions` | no | http only: pin each `Mcp-Session-Id` to the endpoint that served its `initialize` (default off; see "Session affinity") |
| `backends[].sticky_session_ttl` | no | Idle time before a pin expires; default `30m`; requires `sticky_sessions` |
| `backends[].auth` | no | `bearer` (token) or `basic` (username/password) |
| `backends[].headers` | no | http only: static headers injected into every backend request; backend auth wins on name clashes |
| `backends[].tool_filter.allow` | no | Non-empty: only these tools are exposed |
| `backends[].tool_filter.deny` | no | Hidden from `tools/list`, rejected on `tools/call` (deny wins) |
| `backends[].schema_rewrites` | no | Per-tool argument renames and hidden arguments (see "Schema rewriting") |
| `backends[].response_rewrites` | no | Per-tool result field renames and hidden fields (see "Response rewriting") |
| `backends[].timeout` | no | Default `10s` |
| `backends[].cache.tools_list_ttl` | no | `0` disables |
| `backends[].cache.tools_call_ttl` | no | `0` disables; only listed tools cached |
| `backends[].breaker.failure_threshold` | no | `0` disables tripping |
| `backends[].breaker.cooldown` | no | Time before a probe is allowed |
| `backends[].health_check.interval` | no | Probe interval; `0` disables health checks |
| `backends[].health_check.timeout` | no | Per-probe timeout; default `5s` |
| `backends[].health_check.failure_threshold` | no | Consecutive failed probes to mark unhealthy; default `3` |

