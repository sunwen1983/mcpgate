package main

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

const (
	operatorTenantsPageSize = 50
	operatorAlertsMaxLimit  = 200
	maxKeyPrefixLen         = 8
)

// extractHostOnly parses rawURL and returns Host only (no scheme, userinfo,
// path, or query) per spec §5.8 and OQ-10. Invalid URLs return empty string.
func extractHostOnly(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return u.Host
}

// safeKeyPrefix caps key prefixes at 8 chars (mgk_ + 4 chars) as defense in
// depth against leaking key material beyond the documented prefix length.
func safeKeyPrefix(prefix string) string {
	if len(prefix) > maxKeyPrefixLen {
		return prefix[:maxKeyPrefixLen]
	}
	return prefix
}

func computeQuotaMetrics(used int64, planID string) (quota, remaining int64, percentUsed float64, status string) {
	quota = cloud.PlanFor(planID).MonthlyCallQuota
	remaining = quota - used
	if remaining < 0 {
		remaining = 0
	}
	status = "ok"
	if quota > 0 {
		percentUsed = math.Round(float64(used)*1000/float64(quota)) / 10
		switch {
		case used*100 >= quota*cloud.QuotaExhaustedPercent:
			status = "exhausted"
		case used*100 >= quota*cloud.QuotaWarnPercent:
			status = "warning"
		}
	}
	return quota, remaining, percentUsed, status
}

func parseSnapshotAgeSeconds(asOf string, now time.Time) *int64 {
	if strings.TrimSpace(asOf) == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, asOf)
	if err != nil {
		return nil
	}
	age := int64(now.UTC().Sub(t.UTC()).Seconds())
	if age < 0 {
		age = 0
	}
	return &age
}

// --- GET /api/v1/operator/summary ---

type operatorSummaryDTO struct {
	AsOf                      string `json:"as_of"`
	Month                     string `json:"month"`
	Day                       string `json:"day"`
	TotalUsers                int    `json:"total_users"`
	ActiveUsersToday          int    `json:"active_users_today"`
	ActiveUsersMonth          int    `json:"active_users_month"`
	TotalCallsToday           int64  `json:"total_calls_today"`
	TotalCallsMonth           int64  `json:"total_calls_month"`
	UsersQuota80Plus          int    `json:"users_quota_80_plus"`
	UsersQuota100Plus         int    `json:"users_quota_100_plus"`
	TenantBackendsLoaded      int    `json:"tenant_backends_loaded"`
	BreakersOpen              int    `json:"breakers_open"`
	GatewayState              string `json:"gateway_state"`
	GatewaySnapshotAsOf       string `json:"gateway_snapshot_as_of,omitempty"`
	GatewaySnapshotAgeSeconds *int64 `json:"gateway_snapshot_age_seconds"`
}

func (s *Server) computeOperatorSummary(ctx context.Context) (*operatorSummaryDTO, error) {
	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)

	users, err := s.store.AllUsers(ctx)
	if err != nil {
		return nil, err
	}
	monthUsage, err := s.store.MonthUsageAllUsers(ctx, today)
	if err != nil {
		return nil, err
	}

	planByUser := make(map[string]string, len(users))
	for _, u := range users {
		planByUser[u.ID] = u.Plan
	}
	var (
		activeToday     int
		totalCallsToday int64
		totalCallsMonth int64
		users80         int
		users100        int
	)
	// Every user with a usage_daily row today necessarily appears in monthUsage
	// for the current UTC month, so checking today's rows for users in monthUsage
	// is exact and avoids querying inactive tenants.
	for userID, monthCalls := range monthUsage {
		totalCallsMonth += monthCalls
		quota := cloud.PlanFor(planByUser[userID]).MonthlyCallQuota
		if quota > 0 {
			if monthCalls*100 >= quota*cloud.QuotaWarnPercent {
				users80++
			}
			if monthCalls*100 >= quota*cloud.QuotaExhaustedPercent {
				users100++
			}
		}
		todayRows, err := s.store.UsageByServer(ctx, userID, today, today)
		if err != nil {
			return nil, err
		}
		if len(todayRows) > 0 {
			activeToday++
			for _, row := range todayRows {
				totalCallsToday += int64(row.Calls)
			}
		}
	}

	resp := &operatorSummaryDTO{
		AsOf:              nowUTC.Format(time.RFC3339),
		Month:             today.Format("2006-01"),
		Day:               today.Format("2006-01-02"),
		TotalUsers:        len(users),
		ActiveUsersToday:  activeToday,
		ActiveUsersMonth:  len(monthUsage),
		TotalCallsToday:   totalCallsToday,
		TotalCallsMonth:   totalCallsMonth,
		UsersQuota80Plus:  users80,
		UsersQuota100Plus: users100,
		GatewayState:      healthStateUnknown,
	}

	if snap := s.fetchGatewayHealth(ctx); snap != nil {
		resp.GatewayState = "ok"
		resp.TenantBackendsLoaded = snap.TenantBackends
		resp.GatewaySnapshotAsOf = snap.AsOf
		resp.GatewaySnapshotAgeSeconds = parseSnapshotAgeSeconds(snap.AsOf, nowUTC)
		for _, srv := range snap.Servers {
			if srv.Breaker == alerts.BreakerOpen {
				resp.BreakersOpen++
			}
		}
	}

	return resp, nil
}

func (s *Server) handleOperatorSummary(w http.ResponseWriter, r *http.Request) {
	resp, err := s.computeOperatorSummary(r.Context())
	if err != nil {
		s.logger.Error("operator summary failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to compute operator summary")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- GET /api/v1/operator/tenants ---

type operatorTenantDTO struct {
	UserID            string     `json:"user_id"`
	GitHubLogin       string     `json:"github_login"`
	CreatedAt         time.Time  `json:"created_at"`
	Plan              string     `json:"plan"`
	ServersCount      int        `json:"servers_count"`
	ActiveKeysCount   int        `json:"active_keys_count"`
	MonthUsed         int64      `json:"month_used"`
	Quota             int64      `json:"quota"`
	PercentUsed       float64    `json:"percent_used"`
	Status            string     `json:"status"`
	LastActivity      *time.Time `json:"last_activity"`
	FiringAlertsCount int        `json:"firing_alerts_count"`
}

type operatorTenantsResponseDTO struct {
	AsOf       string              `json:"as_of"`
	Month      string              `json:"month"`
	Sort       string              `json:"sort"`
	Page       int                 `json:"page"`
	PageSize   int                 `json:"page_size"`
	Total      int                 `json:"total"`
	TotalPages int                 `json:"total_pages"`
	Tenants    []operatorTenantDTO `json:"tenants"`
}

func normalizeOperatorTenantsSort(raw string) (string, bool) {
	switch strings.TrimSpace(raw) {
	case "", "month_used", "month_used_desc":
		return "month_used_desc", true
	case "month_used_asc":
		return "month_used_asc", true
	case "created_desc":
		return "created_desc", true
	case "created", "created_asc":
		return "created_asc", true
	case "login", "login_asc":
		return "login_asc", true
	case "login_desc":
		return "login_desc", true
	case "last_activity", "last_activity_desc":
		return "last_activity_desc", true
	case "alerts", "alerts_desc":
		return "alerts_desc", true
	default:
		return "", false
	}
}

func (s *Server) computeOperatorTenants(ctx context.Context, sortKey string, page int) (*operatorTenantsResponseDTO, error) {
	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)

	users, err := s.store.AllUsers(ctx)
	if err != nil {
		return nil, err
	}
	monthUsage, err := s.store.MonthUsageAllUsers(ctx, today)
	if err != nil {
		return nil, err
	}
	allServers, err := s.store.AllServers(ctx)
	if err != nil {
		return nil, err
	}
	serverCountByUser := make(map[string]int, len(users))
	for _, srv := range allServers {
		serverCountByUser[srv.UserID]++
	}

	firingAlerts, err := s.store.AlertsAll(ctx, "", string(alerts.StateFiring), time.Time{}, 0)
	if err != nil {
		return nil, err
	}
	firingByUser := make(map[string]int)
	for _, a := range firingAlerts {
		if a != nil && a.UserID != "" {
			firingByUser[a.UserID]++
		}
	}

	rows := make([]operatorTenantDTO, 0, len(users))
	for _, u := range users {
		keys, err := s.store.KeysForUser(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		activeKeys := 0
		var lastActivity *time.Time
		for _, k := range keys {
			if !k.Revoked() {
				activeKeys++
			}
			if k.LastUsedAt != nil {
				lu := k.LastUsedAt.UTC()
				if lastActivity == nil || lu.After(*lastActivity) {
					t := lu
					lastActivity = &t
				}
			}
		}

		used := monthUsage[u.ID]
		quota, _, pct, status := computeQuotaMetrics(used, u.Plan)
		rows = append(rows, operatorTenantDTO{
			UserID:            u.ID,
			GitHubLogin:       u.GitHubLogin,
			CreatedAt:         u.CreatedAt.UTC(),
			Plan:              u.Plan,
			ServersCount:      serverCountByUser[u.ID],
			ActiveKeysCount:   activeKeys,
			MonthUsed:         used,
			Quota:             quota,
			PercentUsed:       pct,
			Status:            status,
			LastActivity:      lastActivity,
			FiringAlertsCount: firingByUser[u.ID],
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch sortKey {
		case "month_used_asc":
			if a.MonthUsed != b.MonthUsed {
				return a.MonthUsed < b.MonthUsed
			}
		case "created_desc":
			if !a.CreatedAt.Equal(b.CreatedAt) {
				return a.CreatedAt.After(b.CreatedAt)
			}
		case "created_asc":
			if !a.CreatedAt.Equal(b.CreatedAt) {
				return a.CreatedAt.Before(b.CreatedAt)
			}
		case "login_asc":
			la, lb := strings.ToLower(a.GitHubLogin), strings.ToLower(b.GitHubLogin)
			if la != lb {
				return la < lb
			}
		case "login_desc":
			la, lb := strings.ToLower(a.GitHubLogin), strings.ToLower(b.GitHubLogin)
			if la != lb {
				return la > lb
			}
		case "last_activity_desc":
			if (a.LastActivity == nil) != (b.LastActivity == nil) {
				return a.LastActivity != nil
			}
			if a.LastActivity != nil && b.LastActivity != nil && !a.LastActivity.Equal(*b.LastActivity) {
				return a.LastActivity.After(*b.LastActivity)
			}
		case "alerts_desc":
			if a.FiringAlertsCount != b.FiringAlertsCount {
				return a.FiringAlertsCount > b.FiringAlertsCount
			}
		default: // "month_used_desc"
			if a.MonthUsed != b.MonthUsed {
				return a.MonthUsed > b.MonthUsed
			}
		}
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return a.CreatedAt.Before(b.CreatedAt)
		}
		return a.UserID < b.UserID
	})

	total := len(rows)
	totalPages := 0
	if total > 0 {
		totalPages = (total + operatorTenantsPageSize - 1) / operatorTenantsPageSize
	}
	start := (page - 1) * operatorTenantsPageSize
	var pageRows []operatorTenantDTO
	if start >= total {
		pageRows = []operatorTenantDTO{}
	} else {
		end := start + operatorTenantsPageSize
		if end > total {
			end = total
		}
		pageRows = rows[start:end]
	}

	return &operatorTenantsResponseDTO{
		AsOf:       nowUTC.Format(time.RFC3339),
		Month:      today.Format("2006-01"),
		Sort:       sortKey,
		Page:       page,
		PageSize:   operatorTenantsPageSize,
		Total:      total,
		TotalPages: totalPages,
		Tenants:    pageRows,
	}, nil
}

func (s *Server) handleOperatorTenants(w http.ResponseWriter, r *http.Request) {
	sortKey, ok := normalizeOperatorTenantsSort(r.URL.Query().Get("sort"))
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "invalid sort value")
		return
	}
	page := 1
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			writeJSONError(w, http.StatusBadRequest, "page must be an integer >= 1")
			return
		}
		page = n
	}

	resp, err := s.computeOperatorTenants(r.Context(), sortKey, page)
	if err != nil {
		s.logger.Error("operator tenants failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to list tenants")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- GET /api/v1/operator/tenants/{user_id} ---

type operatorTenantUserDTO struct {
	UserID      string    `json:"user_id"`
	GitHubID    int64     `json:"github_id"`
	GitHubLogin string    `json:"github_login"`
	Plan        string    `json:"plan"`
	CreatedAt   time.Time `json:"created_at"`
}

type operatorServerDTO struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Transport    string    `json:"transport"`
	UpstreamHost string    `json:"upstream_host"`
	AuthType     string    `json:"auth_type"`
	HasAuthToken bool      `json:"has_auth_token"`
	HasAuthBasic bool      `json:"has_auth_basic"`
	HeaderCount  int       `json:"header_count"`
	TimeoutMS    int       `json:"timeout_ms"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type operatorKeyDTO struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	KeyPrefix  string     `json:"key_prefix"`
	Revoked    bool       `json:"revoked"`
	LastUsedAt *time.Time `json:"last_used_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

type operatorTenantMonthUsageDTO struct {
	Month       string  `json:"month"`
	Quota       int64   `json:"quota"`
	Used        int64   `json:"used"`
	Remaining   int64   `json:"remaining"`
	PercentUsed float64 `json:"percent_used"`
	Status      string  `json:"status"`
	Calls       int     `json:"calls"`
	ListCalls   int     `json:"list_calls"`
	Errors      int     `json:"errors"`
	Http5xx     int     `json:"http_5xx"`
	TotalMS     int64   `json:"total_ms"`
	ResetAt     string  `json:"reset_at"`
}

type operatorTenantDetailDTO struct {
	AsOf       string                      `json:"as_of"`
	User       operatorTenantUserDTO       `json:"user"`
	Servers    []operatorServerDTO         `json:"servers"`
	Keys       []operatorKeyDTO            `json:"keys"`
	MonthUsage operatorTenantMonthUsageDTO `json:"month_usage"`
	Alerts     []operatorAlertDTO          `json:"alerts"`
}

func (s *Server) computeOperatorTenantDetail(ctx context.Context, userID string) (*operatorTenantDetailDTO, error) {
	user, err := s.store.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}

	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	monthStart := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC)
	monthEnd := monthStart.AddDate(0, 1, -1)
	resetAt := monthStart.AddDate(0, 1, 0)

	servers, err := s.store.ServersForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	serverDTOs := make([]operatorServerDTO, 0, len(servers))
	for _, srv := range servers {
		serverDTOs = append(serverDTOs, operatorServerDTO{
			ID:           srv.ID,
			Name:         srv.Name,
			Transport:    srv.Transport,
			UpstreamHost: extractHostOnly(srv.URL),
			AuthType:     srv.AuthType,
			HasAuthToken: srv.AuthToken != "",
			HasAuthBasic: srv.AuthUser != "" || srv.AuthPass != "",
			HeaderCount:  len(srv.Headers),
			TimeoutMS:    srv.TimeoutMS,
			CreatedAt:    srv.CreatedAt.UTC(),
			UpdatedAt:    srv.UpdatedAt.UTC(),
		})
	}

	keys, err := s.store.KeysForUser(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	keyDTOs := make([]operatorKeyDTO, 0, len(keys))
	for _, k := range keys {
		keyDTOs = append(keyDTOs, operatorKeyDTO{
			ID:         k.ID,
			Name:       k.Name,
			KeyPrefix:  safeKeyPrefix(k.KeyPrefix),
			Revoked:    k.Revoked(),
			LastUsedAt: cloneUTCTimePtr(k.LastUsedAt),
			CreatedAt:  k.CreatedAt.UTC(),
		})
	}

	monthUsed, err := s.store.QuotaForUser(ctx, user.ID, today)
	if err != nil {
		return nil, err
	}
	usageRows, err := s.store.UsageByServer(ctx, user.ID, monthStart, monthEnd)
	if err != nil {
		return nil, err
	}
	quota, remaining, pct, status := computeQuotaMetrics(monthUsed, user.Plan)
	monthUsage := operatorTenantMonthUsageDTO{
		Month:       today.Format("2006-01"),
		Quota:       quota,
		Used:        monthUsed,
		Remaining:   remaining,
		PercentUsed: pct,
		Status:      status,
		ResetAt:     resetAt.Format(time.RFC3339),
	}
	for _, row := range usageRows {
		monthUsage.Calls += row.Calls
		monthUsage.ListCalls += row.ListCalls
		monthUsage.Errors += row.Errors
		monthUsage.Http5xx += row.Http5xx
		monthUsage.TotalMS += row.TotalMS
	}

	since := nowUTC.AddDate(0, 0, -alertsWindowDays)
	allAlerts, err := s.store.AlertsAll(ctx, "", "", since, 0)
	if err != nil {
		return nil, err
	}
	userAlerts := make([]*cloud.Alert, 0)
	for _, a := range allAlerts {
		if a != nil && a.UserID == user.ID {
			userAlerts = append(userAlerts, a)
			if len(userAlerts) >= operatorAlertsMaxLimit {
				break
			}
		}
	}
	alertDTOs, err := s.toOperatorAlertDTOs(ctx, userAlerts)
	if err != nil {
		return nil, err
	}

	return &operatorTenantDetailDTO{
		AsOf: nowUTC.Format(time.RFC3339),
		User: operatorTenantUserDTO{
			UserID:      user.ID,
			GitHubID:    user.GitHubID,
			GitHubLogin: user.GitHubLogin,
			Plan:        user.Plan,
			CreatedAt:   user.CreatedAt.UTC(),
		},
		Servers:    serverDTOs,
		Keys:       keyDTOs,
		MonthUsage: monthUsage,
		Alerts:     alertDTOs,
	}, nil
}

func (s *Server) handleOperatorTenantDetail(w http.ResponseWriter, r *http.Request) {
	userID := strings.TrimSpace(r.PathValue("user_id"))
	if userID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing user id")
		return
	}
	resp, err := s.computeOperatorTenantDetail(r.Context(), userID)
	if err != nil {
		if errors.Is(err, cloud.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		s.logger.Error("operator tenant detail failed", "user_id", userID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load tenant detail")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- GET /api/v1/operator/health ---

type operatorHealthServerDTO struct {
	UserID        string  `json:"user_id"`
	ServerID      string  `json:"server_id"`
	Server        string  `json:"server"`
	UpstreamHost  string  `json:"upstream_host"`
	State         string  `json:"state"`
	Breaker       string  `json:"breaker"`
	Requests5m    int     `json:"requests_5m"`
	Errors5xx5m   int     `json:"errors_5xx_5m"`
	LastSuccessAt *string `json:"last_success_at"`
	LastFailureAt *string `json:"last_failure_at"`
	IsDemo        bool    `json:"is_demo,omitempty"`
}

type operatorHealthResponseDTO struct {
	State              string                    `json:"state"`
	AsOf               string                    `json:"as_of,omitempty"`
	SnapshotAgeSeconds *int64                    `json:"snapshot_age_seconds"`
	TenantBackends     int                       `json:"tenant_backends"`
	GatewayRequests5m  int                       `json:"gateway_requests_5m"`
	GatewayErrors5xx5m int                       `json:"gateway_errors_5xx_5m"`
	CountsByState      map[string]int            `json:"counts_by_state"`
	Servers            []operatorHealthServerDTO `json:"servers"`
}

func healthStateSeverity(state string) int {
	switch state {
	case healthStateDown:
		return 0
	case healthStateDegraded:
		return 1
	case healthStateUnknown:
		return 2
	case healthStateHealthy:
		return 3
	default:
		return 4
	}
}

func (s *Server) computeOperatorHealth(ctx context.Context) (*operatorHealthResponseDTO, error) {
	nowUTC := s.now().UTC()
	counts := map[string]int{
		healthStateHealthy:  0,
		healthStateDegraded: 0,
		healthStateDown:     0,
		healthStateUnknown:  0,
	}

	snap := s.fetchGatewayHealth(ctx)
	if snap == nil {
		return &operatorHealthResponseDTO{
			State:         healthStateUnknown,
			CountsByState: counts,
			Servers:       []operatorHealthServerDTO{},
		}, nil
	}

	allServers, err := s.store.AllServers(ctx)
	if err != nil {
		return nil, err
	}
	hostByServerID := make(map[string]string, len(allServers))
	for _, srv := range allServers {
		hostByServerID[srv.ID] = extractHostOnly(srv.URL)
	}
	demoHost := extractHostOnly(s.demoServerURL)

	out := make([]operatorHealthServerDTO, 0, len(snap.Servers))
	var totalReq5m, totalErr5m int
	for _, entry := range snap.Servers {
		state := mapBreakerToHealthState(entry.Breaker)
		counts[state]++
		totalReq5m += entry.Requests5m
		totalErr5m += entry.Errors5xx5m

		host := hostByServerID[entry.ServerID]
		isDemo := entry.Server == demoServerName
		if host == "" && isDemo {
			host = demoHost
		}

		out = append(out, operatorHealthServerDTO{
			UserID:        entry.UserID,
			ServerID:      entry.ServerID,
			Server:        entry.Server,
			UpstreamHost:  host,
			State:         state,
			Breaker:       entry.Breaker,
			Requests5m:    entry.Requests5m,
			Errors5xx5m:   entry.Errors5xx5m,
			LastSuccessAt: nonEmptyStringPtr(entry.LastSuccessAt),
			LastFailureAt: nonEmptyStringPtr(entry.LastFailureAt),
			IsDemo:        isDemo,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.IsDemo != b.IsDemo {
			return a.IsDemo
		}
		sa, sb := healthStateSeverity(a.State), healthStateSeverity(b.State)
		if sa != sb {
			return sa < sb
		}
		if a.Errors5xx5m != b.Errors5xx5m {
			return a.Errors5xx5m > b.Errors5xx5m
		}
		if a.UserID != b.UserID {
			return a.UserID < b.UserID
		}
		if a.Server != b.Server {
			return a.Server < b.Server
		}
		return a.ServerID < b.ServerID
	})

	return &operatorHealthResponseDTO{
		State:              "ok",
		AsOf:               snap.AsOf,
		SnapshotAgeSeconds: parseSnapshotAgeSeconds(snap.AsOf, nowUTC),
		TenantBackends:     snap.TenantBackends,
		GatewayRequests5m:  totalReq5m,
		GatewayErrors5xx5m: totalErr5m,
		CountsByState:      counts,
		Servers:            out,
	}, nil
}

func (s *Server) handleOperatorHealth(w http.ResponseWriter, r *http.Request) {
	resp, err := s.computeOperatorHealth(r.Context())
	if err != nil {
		s.logger.Error("operator health failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load gateway health")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- GET /api/v1/operator/alerts ---

type operatorAlertDTO struct {
	ID             string     `json:"id"`
	Scope          string     `json:"scope"`
	UserID         string     `json:"user_id"`
	Rule           string     `json:"rule"`
	Subject        string     `json:"subject"`
	PeriodKey      string     `json:"period_key"`
	State          string     `json:"state"`
	Value          float64    `json:"value"`
	Threshold      float64    `json:"threshold"`
	FirstFiredAt   time.Time  `json:"first_fired_at"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	LastNotifiedAt *time.Time `json:"last_notified_at"`
	ResolvedAt     *time.Time `json:"resolved_at"`
	AckedAt        *time.Time `json:"acked_at"`
	DeliveryStatus string     `json:"delivery_status,omitempty"`
}

type operatorAlertsResponseDTO struct {
	AsOf   string             `json:"as_of"`
	Scope  string             `json:"scope"`
	State  string             `json:"state"`
	Alerts []operatorAlertDTO `json:"alerts"`
}

func (s *Server) toOperatorAlertDTOs(ctx context.Context, rows []*cloud.Alert) ([]operatorAlertDTO, error) {
	out := make([]operatorAlertDTO, 0, len(rows))
	for _, a := range rows {
		if a == nil {
			continue
		}
		var deliveryStatus string
		deliveries, err := s.store.AlertDeliveriesForAlert(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		if len(deliveries) > 0 {
			deliveryStatus = deliveries[len(deliveries)-1].Status
		}
		out = append(out, operatorAlertDTO{
			ID:             a.ID,
			Scope:          a.Scope,
			UserID:         a.UserID,
			Rule:           a.Rule,
			Subject:        a.Subject,
			PeriodKey:      a.PeriodKey,
			State:          a.State,
			Value:          a.Value,
			Threshold:      a.Threshold,
			FirstFiredAt:   a.FirstFiredAt.UTC(),
			LastSeenAt:     a.LastSeenAt.UTC(),
			LastNotifiedAt: cloneUTCTimePtr(a.LastNotifiedAt),
			ResolvedAt:     cloneUTCTimePtr(a.ResolvedAt),
			AckedAt:        cloneUTCTimePtr(a.AckedAt),
			DeliveryStatus: deliveryStatus,
		})
	}
	return out, nil
}

func (s *Server) computeOperatorAlerts(ctx context.Context, scopeFilter, stateFilter string) (*operatorAlertsResponseDTO, error) {
	nowUTC := s.now().UTC()
	since := nowUTC.AddDate(0, 0, -alertsWindowDays)

	rows, err := s.store.AlertsAll(ctx, scopeFilter, stateFilter, since, operatorAlertsMaxLimit)
	if err != nil {
		return nil, err
	}
	dtos, err := s.toOperatorAlertDTOs(ctx, rows)
	if err != nil {
		return nil, err
	}

	scopeLabel := scopeFilter
	if scopeLabel == "" {
		scopeLabel = "all"
	}
	stateLabel := stateFilter
	if stateLabel == "" {
		stateLabel = "all"
	}

	return &operatorAlertsResponseDTO{
		AsOf:   nowUTC.Format(time.RFC3339),
		Scope:  scopeLabel,
		State:  stateLabel,
		Alerts: dtos,
	}, nil
}

func (s *Server) handleOperatorAlerts(w http.ResponseWriter, r *http.Request) {
	rawScope := strings.TrimSpace(r.URL.Query().Get("scope"))
	var scopeFilter string
	switch rawScope {
	case "", "all":
		scopeFilter = ""
	case string(alerts.ScopeTenant), string(alerts.ScopeOperator):
		scopeFilter = rawScope
	default:
		writeJSONError(w, http.StatusBadRequest, "scope must be tenant, operator, or all")
		return
	}

	rawState := strings.TrimSpace(r.URL.Query().Get("state"))
	var stateFilter string
	switch rawState {
	case "", "all":
		stateFilter = ""
	case string(alerts.StateFiring), string(alerts.StateResolved), string(alerts.StateSuppressed):
		stateFilter = rawState
	default:
		writeJSONError(w, http.StatusBadRequest, "state must be firing, resolved, suppressed, or all")
		return
	}

	resp, err := s.computeOperatorAlerts(r.Context(), scopeFilter, stateFilter)
	if err != nil {
		s.logger.Error("operator alerts failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load alerts")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// --- GET /api/v1/operator/abuse ---

type operatorAbuseRowDTO struct {
	UserID      string `json:"user_id"`
	GitHubLogin string `json:"github_login"`
	KeyID       string `json:"key_id"`
	KeyName     string `json:"key_name"`
	RateLimited int    `json:"rate_limited"`
	WrongTenant int    `json:"wrong_tenant"`
}

type operatorAbuseResponseDTO struct {
	AsOf                 string                `json:"as_of"`
	Day                  string                `json:"day"`
	RateLimitedThreshold int                   `json:"rate_limited_threshold"`
	WrongTenantThreshold int                   `json:"wrong_tenant_threshold"`
	Candidates           []operatorAbuseRowDTO `json:"candidates"`
}

func (s *Server) computeOperatorAbuse(ctx context.Context) (*operatorAbuseResponseDTO, error) {
	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)

	rows, err := s.store.KeyAbuseCandidates(
		ctx,
		today,
		alerts.KeyRateLimitedThreshold,
		alerts.KeyWrongTenantThreshold,
	)
	if err != nil {
		return nil, err
	}

	loginCache := make(map[string]string)
	keyNameCache := make(map[string]map[string]string)

	out := make([]operatorAbuseRowDTO, 0, len(rows))
	for _, row := range rows {
		login, ok := loginCache[row.UserID]
		if !ok {
			u, err := s.store.UserByID(ctx, row.UserID)
			if err != nil && !errors.Is(err, cloud.ErrNotFound) {
				return nil, err
			}
			if u != nil {
				login = u.GitHubLogin
			}
			loginCache[row.UserID] = login
		}

		names, ok := keyNameCache[row.UserID]
		if !ok {
			keys, err := s.store.KeysForUser(ctx, row.UserID)
			if err != nil {
				return nil, err
			}
			names = make(map[string]string, len(keys))
			for _, k := range keys {
				names[k.ID] = k.Name
			}
			keyNameCache[row.UserID] = names
		}

		out = append(out, operatorAbuseRowDTO{
			UserID:      row.UserID,
			GitHubLogin: login,
			KeyID:       row.KeyID,
			KeyName:     names[row.KeyID],
			RateLimited: row.RateLimited,
			WrongTenant: row.WrongTenant,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].WrongTenant != out[j].WrongTenant {
			return out[i].WrongTenant > out[j].WrongTenant
		}
		if out[i].RateLimited != out[j].RateLimited {
			return out[i].RateLimited > out[j].RateLimited
		}
		if out[i].UserID != out[j].UserID {
			return out[i].UserID < out[j].UserID
		}
		return out[i].KeyID < out[j].KeyID
	})

	return &operatorAbuseResponseDTO{
		AsOf:                 nowUTC.Format(time.RFC3339),
		Day:                  today.Format("2006-01-02"),
		RateLimitedThreshold: alerts.KeyRateLimitedThreshold,
		WrongTenantThreshold: alerts.KeyWrongTenantThreshold,
		Candidates:           out,
	}, nil
}

func (s *Server) handleOperatorAbuse(w http.ResponseWriter, r *http.Request) {
	resp, err := s.computeOperatorAbuse(r.Context())
	if err != nil {
		s.logger.Error("operator abuse failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load abuse candidates")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOperatorAPIFallback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSONError(w, http.StatusNotFound, "not found")
}
