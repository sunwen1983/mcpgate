package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

const (
	defaultGatewayHealthURL   = "http://127.0.0.1:8080/admin/tenants/health"
	gatewayHealthTimeout      = 1 * time.Second
	maxGatewayHealthBodyBytes = 1 << 20

	healthStateHealthy  = "healthy"
	healthStateDegraded = "degraded"
	healthStateDown     = "down"
	healthStateUnknown  = "unknown"
)

type gatewayHealthSnapshot struct {
	AsOf           string                `json:"as_of"`
	TenantBackends int                   `json:"tenant_backends"`
	Servers        []gatewayServerHealth `json:"servers"`
}

type gatewayServerHealth struct {
	UserID        string  `json:"user_id"`
	ServerID      string  `json:"server_id"`
	Server        string  `json:"server"`
	Breaker       string  `json:"breaker"`
	Requests5m    int     `json:"requests_5m"`
	Errors5xx5m   int     `json:"errors_5xx_5m"`
	LastSuccessAt *string `json:"last_success_at"`
	LastFailureAt *string `json:"last_failure_at"`
}

// serverHealthDTO is the §2.2 E4 health object attached to each server in
// GET /api/v1/servers. When the gateway is unreachable (or the server is not
// present in the snapshot), State is "unknown" and all other fields are omitted.
type serverHealthDTO struct {
	State         string  `json:"state"`
	Breaker       string  `json:"breaker,omitempty"`
	Requests5m    *int    `json:"requests_5m,omitempty"`
	Errors5xx5m   *int    `json:"errors_5xx_5m,omitempty"`
	LastSuccessAt *string `json:"last_success_at,omitempty"`
	LastFailureAt *string `json:"last_failure_at,omitempty"`
	AsOf          string  `json:"as_of,omitempty"`
}

func mapBreakerToHealthState(breaker string) string {
	switch breaker {
	case "closed":
		return healthStateHealthy
	case "half-open":
		return healthStateDegraded
	case "open":
		return healthStateDown
	default:
		return healthStateUnknown
	}
}

func nonEmptyStringPtr(s *string) *string {
	if s == nil || *s == "" {
		return nil
	}
	v := *s
	return &v
}

// fetchGatewayHealth pulls the local gateway's in-memory tenant health
// snapshot with a 1s timeout, authenticating with X-Tenant-Reload-Secret.
// Failure is logged and non-fatal; the reload secret is never logged.
func (s *Server) fetchGatewayHealth(ctx context.Context) *gatewayHealthSnapshot {
	return s.fetchGatewayHealthWithTimeout(ctx, gatewayHealthTimeout)
}

// fetchGatewayHealthWithTimeout pulls the local gateway's in-memory tenant
// health snapshot using the given timeout, authenticating with
// X-Tenant-Reload-Secret. Failure is logged and non-fatal; the reload secret
// is never logged.
func (s *Server) fetchGatewayHealthWithTimeout(ctx context.Context, timeout time.Duration) *gatewayHealthSnapshot {
	if s.gatewayHealthURL == "" || s.tenantReloadSecret == "" {
		return nil
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, s.gatewayHealthURL, nil)
	if err != nil {
		s.logger.Warn("gateway health request build failed", "error", err)
		return nil
	}
	req.Header.Set("X-Tenant-Reload-Secret", s.tenantReloadSecret)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		s.logger.Warn("gateway health fetch failed", "error", err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		s.logger.Warn("gateway health returned error status", "status", resp.StatusCode)
		return nil
	}

	var snap gatewayHealthSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxGatewayHealthBodyBytes)).Decode(&snap); err != nil {
		s.logger.Warn("gateway health decode failed", "error", err)
		return nil
	}
	return &snap
}

// serverHealthForUser fetches the gateway health snapshot (when the user has
// servers) and returns a per-server health map strictly filtered to userID.
func (s *Server) serverHealthForUser(ctx context.Context, userID string, servers []*cloud.Server) map[string]serverHealthDTO {
	out := make(map[string]serverHealthDTO, len(servers))
	if len(servers) == 0 {
		return out
	}

	snap := s.fetchGatewayHealth(ctx)
	var byServerID map[string]gatewayServerHealth
	if snap != nil {
		byServerID = make(map[string]gatewayServerHealth, len(servers))
		for _, entry := range snap.Servers {
			if entry.UserID != userID || entry.ServerID == "" {
				continue
			}
			byServerID[entry.ServerID] = entry
		}
	}

	for _, srv := range servers {
		entry, ok := byServerID[srv.ID]
		if !ok {
			out[srv.ID] = serverHealthDTO{State: healthStateUnknown}
			continue
		}
		req5m := entry.Requests5m
		err5m := entry.Errors5xx5m
		out[srv.ID] = serverHealthDTO{
			State:         mapBreakerToHealthState(entry.Breaker),
			Breaker:       entry.Breaker,
			Requests5m:    &req5m,
			Errors5xx5m:   &err5m,
			LastSuccessAt: nonEmptyStringPtr(entry.LastSuccessAt),
			LastFailureAt: nonEmptyStringPtr(entry.LastFailureAt),
			AsOf:          snap.AsOf,
		}
	}
	return out
}
