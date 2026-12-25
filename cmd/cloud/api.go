package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
	"github.com/sunwen1983/mcpgate/internal/cloud/alerts"
)

var validServerNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type serverDTO struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Transport    string            `json:"transport"`
	URL          string            `json:"url"`
	AuthType     string            `json:"auth_type"`
	HasAuthToken bool              `json:"has_auth_token"`
	HasAuthBasic bool              `json:"has_auth_basic"`
	Headers      map[string]string `json:"headers,omitempty"`
	TimeoutMS    int               `json:"timeout_ms"`
	ToolFilter   []string          `json:"tool_filter,omitempty"`
	GatewayPath  string            `json:"gateway_path"`
	Health       *serverHealthDTO  `json:"health,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
	UpdatedAt    time.Time         `json:"updated_at"`
}

func toServerDTO(userID string, srv *cloud.Server) serverDTO {
	return serverDTO{
		ID:           srv.ID,
		Name:         srv.Name,
		Transport:    srv.Transport,
		URL:          srv.URL,
		AuthType:     srv.AuthType,
		HasAuthToken: srv.AuthToken != "",
		HasAuthBasic: srv.AuthUser != "" || srv.AuthPass != "",
		Headers:      srv.Headers,
		TimeoutMS:    srv.TimeoutMS,
		ToolFilter:   srv.ToolFilter,
		GatewayPath:  "/mcp/" + userID + "/" + srv.Name,
		CreatedAt:    srv.CreatedAt.UTC(),
		UpdatedAt:    srv.UpdatedAt.UTC(),
	}
}

type serverInput struct {
	Name       string            `json:"name"`
	URL        string            `json:"url"`
	AuthType   string            `json:"auth_type"`
	AuthToken  string            `json:"auth_token"`
	AuthUser   string            `json:"auth_user"`
	AuthPass   string            `json:"auth_pass"`
	Headers    map[string]string `json:"headers"`
	TimeoutMS  int               `json:"timeout_ms"`
	ToolFilter []string          `json:"tool_filter"`
}

func validateServerInput(in *serverInput) string {
	in.Name = strings.TrimSpace(in.Name)
	in.URL = strings.TrimSpace(in.URL)
	in.AuthType = strings.TrimSpace(in.AuthType)
	if !validServerNameRe.MatchString(in.Name) {
		return "server name must be 1-64 alphanumeric, dot, dash, or underscore characters"
	}
	if in.URL == "" {
		return "server url is required"
	}
	switch in.AuthType {
	case "", "bearer", "basic":
	default:
		return "auth_type must be empty, bearer, or basic"
	}
	if in.TimeoutMS < 0 || in.TimeoutMS > 300000 {
		return "timeout_ms must be between 0 and 300000"
	}
	return ""
}

func (s *Server) handleListServers(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	servers, err := s.store.ServersForUser(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("list servers failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to list servers")
		return
	}
	healthByServer := s.serverHealthForUser(r.Context(), user.ID, servers)
	out := make([]serverDTO, 0, len(servers))
	for _, srv := range servers {
		dto := toServerDTO(user.ID, srv)
		h := healthByServer[srv.ID]
		dto.Health = &h
		out = append(out, dto)
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": out})
}

func (s *Server) handleCreateServer(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	var in serverInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if msg := validateServerInput(&in); msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	// User-registered URLs must be public (allowLoopback=false).
	if err := cloud.ValidateUpstreamURL(r.Context(), in.URL, s.ssrfLookup, false); err != nil {
		writeJSONError(w, http.StatusBadRequest, "upstream URL is not allowed: must be a public http(s) address")
		return
	}
	srv := &cloud.Server{
		Name:       in.Name,
		Transport:  "http",
		URL:        in.URL,
		AuthType:   in.AuthType,
		AuthToken:  in.AuthToken,
		AuthUser:   in.AuthUser,
		AuthPass:   in.AuthPass,
		Headers:    in.Headers,
		TimeoutMS:  in.TimeoutMS,
		ToolFilter: in.ToolFilter,
	}
	if srv.AuthType == "" {
		srv.AuthToken, srv.AuthUser, srv.AuthPass = "", "", ""
	}
	created, err := s.store.CreateServer(r.Context(), user.ID, srv)
	if err != nil {
		switch {
		case errors.Is(err, cloud.ErrTooManyServers):
			plan := cloud.PlanFor(user.Plan)
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("server limit reached (max %d servers on %s plan)", plan.MaxServers, plan.Name))
		case errors.Is(err, cloud.ErrDuplicateServerName):
			writeJSONError(w, http.StatusConflict, "server name already exists")
		default:
			s.logger.Error("create server failed", "user_id", user.ID, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to create server")
		}
		return
	}
	s.pokeGateway(r.Context())
	s.logger.Info("server created", "user_id", user.ID, "server_id", created.ID, "server_name", created.Name)
	writeJSON(w, http.StatusCreated, toServerDTO(user.ID, created))
}

func (s *Server) handleCreateDemoServer(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	// The one-click demo server is the ONLY path permitted to register a
	// loopback upstream (pointing to the operator's localhost echo backend).
	if err := cloud.ValidateUpstreamURL(r.Context(), s.demoServerURL, s.ssrfLookup, true); err != nil {
		s.logger.Error("demo server URL invalid", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "demo server is not configured properly")
		return
	}
	created, err := s.store.CreateServer(r.Context(), user.ID, &cloud.Server{
		Name:      demoServerName,
		Transport: "http",
		URL:       s.demoServerURL,
		TimeoutMS: 10000,
	})
	if err != nil {
		switch {
		case errors.Is(err, cloud.ErrDuplicateServerName):
			writeJSONError(w, http.StatusConflict, "demo-echo server is already registered")
		case errors.Is(err, cloud.ErrTooManyServers):
			plan := cloud.PlanFor(user.Plan)
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("server limit reached (max %d servers on %s plan)", plan.MaxServers, plan.Name))
		default:
			s.logger.Error("create demo server failed", "user_id", user.ID, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to create demo server")
		}
		return
	}
	s.pokeGateway(r.Context())
	s.logger.Info("demo server created", "user_id", user.ID, "server_id", created.ID)
	writeJSON(w, http.StatusCreated, toServerDTO(user.ID, created))
}

func (s *Server) handleUpdateServer(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing server id")
		return
	}
	var in serverInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if msg := validateServerInput(&in); msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}

	existingList, err := s.store.ServersForUser(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("load servers for update failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load server")
		return
	}
	var existing *cloud.Server
	for _, srv := range existingList {
		if srv.ID == id {
			existing = srv
			break
		}
	}
	if existing == nil {
		writeJSONError(w, http.StatusNotFound, "server not found")
		return
	}

	// Only allow keeping the exact operator demo URL on an existing demo server;
	// every other URL must pass strict public-IP SSRF validation.
	allowLoopback := existing.Name == demoServerName && existing.URL == s.demoServerURL && in.URL == s.demoServerURL
	if err := cloud.ValidateUpstreamURL(r.Context(), in.URL, s.ssrfLookup, allowLoopback); err != nil {
		writeJSONError(w, http.StatusBadRequest, "upstream URL is not allowed: must be a public http(s) address")
		return
	}

	// Preserve stored credentials when editing other fields without resending secrets.
	authToken := in.AuthToken
	authUser := in.AuthUser
	authPass := in.AuthPass
	switch in.AuthType {
	case "":
		authToken, authUser, authPass = "", "", ""
	case "bearer":
		if authToken == "" && existing.AuthType == "bearer" {
			authToken = existing.AuthToken
		}
		authUser, authPass = "", ""
	case "basic":
		if authUser == "" && existing.AuthType == "basic" {
			authUser = existing.AuthUser
		}
		if authPass == "" && existing.AuthType == "basic" {
			authPass = existing.AuthPass
		}
		authToken = ""
	}

	updated, err := s.store.UpdateServer(r.Context(), user.ID, &cloud.Server{
		ID:         id,
		Name:       in.Name,
		Transport:  "http",
		URL:        in.URL,
		AuthType:   in.AuthType,
		AuthToken:  authToken,
		AuthUser:   authUser,
		AuthPass:   authPass,
		Headers:    in.Headers,
		TimeoutMS:  in.TimeoutMS,
		ToolFilter: in.ToolFilter,
	})
	if err != nil {
		switch {
		case errors.Is(err, cloud.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "server not found")
		case errors.Is(err, cloud.ErrDuplicateServerName):
			writeJSONError(w, http.StatusConflict, "server name already exists")
		default:
			s.logger.Error("update server failed", "user_id", user.ID, "server_id", id, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to update server")
		}
		return
	}
	s.pokeGateway(r.Context())
	s.logger.Info("server updated", "user_id", user.ID, "server_id", updated.ID, "server_name", updated.Name)
	writeJSON(w, http.StatusOK, toServerDTO(user.ID, updated))
}

func (s *Server) handleDeleteServer(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing server id")
		return
	}
	if err := s.store.DeleteServer(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, cloud.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "server not found")
			return
		}
		s.logger.Error("delete server failed", "user_id", user.ID, "server_id", id, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to delete server")
		return
	}
	s.pokeGateway(r.Context())
	s.logger.Info("server deleted", "user_id", user.ID, "server_id", id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "id": id})
}

type apiKeyDTO struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	KeyPrefix  string     `json:"key_prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	Revoked    bool       `json:"revoked"`
}

type apiKeyCreatedDTO struct {
	apiKeyDTO
	Key          string `json:"key"`
	RevokedKeyID string `json:"revoked_key_id,omitempty"`
}

func toAPIKeyDTO(k *cloud.APIKey) apiKeyDTO {
	return apiKeyDTO{
		ID:         k.ID,
		Name:       k.Name,
		KeyPrefix:  k.KeyPrefix,
		CreatedAt:  k.CreatedAt.UTC(),
		LastUsedAt: k.LastUsedAt,
		RevokedAt:  k.RevokedAt,
		Revoked:    k.Revoked(),
	}
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	keys, err := s.store.KeysForUser(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("list api keys failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to list keys")
		return
	}
	out := make([]apiKeyDTO, 0, len(keys))
	for _, k := range keys {
		out = append(out, toAPIKeyDTO(k))
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": out})
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	var in struct {
		Name string `json:"name"`
	}
	if err := decodeJSONBody(w, r, &in); err != nil && !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = "default"
	}
	if len(name) > 64 {
		writeJSONError(w, http.StatusBadRequest, "key name must be at most 64 characters")
		return
	}
	plain, k, err := s.store.CreateAPIKey(r.Context(), user.ID, name)
	if err != nil {
		if errors.Is(err, cloud.ErrTooManyKeys) {
			plan := cloud.PlanFor(user.Plan)
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("API key limit reached (max %d keys on %s plan)", plan.MaxKeys, plan.Name))
			return
		}
		s.logger.Error("create api key failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to create API key")
		return
	}
	s.pokeGateway(r.Context())
	s.logger.Info("api key created", "user_id", user.ID, "key_id", k.ID, "key_prefix", k.KeyPrefix)
	writeJSON(w, http.StatusCreated, apiKeyCreatedDTO{
		apiKeyDTO: toAPIKeyDTO(k),
		Key:       plain,
	})
}

func (s *Server) handleRollKey(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing key id")
		return
	}
	keys, err := s.store.KeysForUser(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("load keys for roll failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load keys")
		return
	}
	var oldKey *cloud.APIKey
	for _, k := range keys {
		if k.ID == id {
			oldKey = k
			break
		}
	}
	if oldKey == nil {
		writeJSONError(w, http.StatusNotFound, "API key not found")
		return
	}
	if oldKey.Revoked() {
		writeJSONError(w, http.StatusConflict, "API key is already revoked")
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := decodeJSONBody(w, r, &in); err != nil && !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = oldKey.Name
	}
	if len(name) > 64 {
		writeJSONError(w, http.StatusBadRequest, "key name must be at most 64 characters")
		return
	}

	plain, newKey, err := s.store.CreateAPIKey(r.Context(), user.ID, name)
	if err != nil {
		if errors.Is(err, cloud.ErrTooManyKeys) {
			plan := cloud.PlanFor(user.Plan)
			writeJSONError(w, http.StatusConflict, fmt.Sprintf("API key limit reached (max %d keys on %s plan)", plan.MaxKeys, plan.Name))
			return
		}
		s.logger.Error("roll create api key failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to create replacement API key")
		return
	}
	if err := s.store.RevokeAPIKey(r.Context(), user.ID, oldKey.ID); err != nil {
		s.logger.Error("roll revoke old key failed", "user_id", user.ID, "key_id", oldKey.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to revoke old API key")
		return
	}
	s.pokeGateway(r.Context())
	s.logger.Info("api key rolled", "user_id", user.ID, "new_key_id", newKey.ID, "revoked_key_id", oldKey.ID)
	writeJSON(w, http.StatusOK, apiKeyCreatedDTO{
		apiKeyDTO:    toAPIKeyDTO(newKey),
		Key:          plain,
		RevokedKeyID: oldKey.ID,
	})
}

func (s *Server) handleRevokeKey(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing key id")
		return
	}
	if err := s.store.RevokeAPIKey(r.Context(), user.ID, id); err != nil {
		switch {
		case errors.Is(err, cloud.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "API key not found")
		case errors.Is(err, cloud.ErrAlreadyRevoked):
			writeJSONError(w, http.StatusConflict, "API key is already revoked")
		default:
			s.logger.Error("revoke api key failed", "user_id", user.ID, "key_id", id, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to revoke API key")
		}
		return
	}
	s.pokeGateway(r.Context())
	s.logger.Info("api key revoked", "user_id", user.ID, "key_id", id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "id": id})
}

type usageDayDTO struct {
	Day       string `json:"day"`
	Calls     int    `json:"calls"`
	ListCalls int    `json:"list_calls"`
	Errors    int    `json:"errors"`
	TotalMS   int64  `json:"total_ms"`
}

type usageMonthDTO struct {
	Month       string  `json:"month"`
	Calls       int     `json:"calls"`
	ListCalls   int     `json:"list_calls"`
	Errors      int     `json:"errors"`
	TotalMS     int64   `json:"total_ms"`
	Quota       int64   `json:"quota"`
	Used        int64   `json:"used"`
	Remaining   int64   `json:"remaining"`
	PercentUsed float64 `json:"percent_used"`
	Status      string  `json:"status"`
	ResetAt     string  `json:"reset_at"`
}

type usageResponseDTO struct {
	ServerID  string        `json:"server_id"`
	Calls     int           `json:"calls"`
	ListCalls int           `json:"list_calls"`
	Errors    int           `json:"errors"`
	TotalMS   int64         `json:"total_ms"`
	Today     usageDayDTO   `json:"today"`
	Month     usageMonthDTO `json:"month"`
	Days      []usageDayDTO `json:"days"`
	AsOf      string        `json:"as_of"`
}

func (s *Server) computeUsage(r *http.Request, user *cloud.User, serverID string, days int) (*usageResponseDTO, int, string) {
	ctx := r.Context()
	userID := user.ID
	servers, err := s.store.ServersForUser(ctx, userID)
	if err != nil {
		return nil, http.StatusInternalServerError, "failed to load servers"
	}
	targetSet := make(map[string]struct{}, len(servers))
	if serverID != "" {
		found := false
		for _, srv := range servers {
			if srv.ID == serverID {
				found = true
				break
			}
		}
		if !found {
			return nil, http.StatusNotFound, "server not found"
		}
		targetSet[serverID] = struct{}{}
	} else {
		for _, srv := range servers {
			targetSet[srv.ID] = struct{}{}
		}
	}

	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	windowStart := today.AddDate(0, 0, -(days - 1))
	monthStart := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC)
	rangeFrom := windowStart
	if monthStart.Before(rangeFrom) {
		rangeFrom = monthStart
	}

	byDay := make(map[string]usageDayDTO)
	if len(targetSet) > 0 {
		rows, err := s.store.UsageRange(ctx, userID, serverID, rangeFrom, today)
		if err != nil {
			return nil, http.StatusInternalServerError, "failed to read usage"
		}
		for _, row := range rows {
			if _, ok := targetSet[row.ServerID]; !ok {
				continue
			}
			dto := byDay[row.Day]
			dto.Day = row.Day
			dto.Calls += row.Calls
			dto.ListCalls += row.ListCalls
			dto.Errors += row.Errors
			dto.TotalMS += row.TotalMS
			byDay[row.Day] = dto
		}
	}

	dayDTO := func(day time.Time) usageDayDTO {
		key := day.Format("2006-01-02")
		if dto, ok := byDay[key]; ok {
			return dto
		}
		return usageDayDTO{Day: key}
	}

	resp := &usageResponseDTO{
		ServerID: serverID,
		Today:    dayDTO(today),
		Days:     make([]usageDayDTO, 0, days),
		AsOf:     nowUTC.Format(time.RFC3339),
	}
	for i := days - 1; i >= 0; i-- {
		d := today.AddDate(0, 0, -i)
		dto := dayDTO(d)
		resp.Days = append(resp.Days, dto)
		resp.Calls += dto.Calls
		resp.ListCalls += dto.ListCalls
		resp.Errors += dto.Errors
		resp.TotalMS += dto.TotalMS
	}

	monthUsed, err := s.store.QuotaForUser(ctx, userID, today)
	if err != nil {
		return nil, http.StatusInternalServerError, "failed to read monthly quota"
	}
	resetAt := monthStart.AddDate(0, 1, 0)
	quota := cloud.PlanFor(user.Plan).MonthlyCallQuota
	remaining := quota - monthUsed
	if remaining < 0 {
		remaining = 0
	}
	var percentUsed float64
	status := "ok"
	if quota > 0 {
		percentUsed = math.Round(float64(monthUsed)*1000/float64(quota)) / 10
		switch {
		case monthUsed*100 >= quota*cloud.QuotaExhaustedPercent:
			status = "exhausted"
		case monthUsed*100 >= quota*cloud.QuotaWarnPercent:
			status = "warning"
		}
	}
	monthDTO := usageMonthDTO{
		Month:       today.Format("2006-01"),
		Quota:       quota,
		Used:        monthUsed,
		Remaining:   remaining,
		PercentUsed: percentUsed,
		Status:      status,
		ResetAt:     resetAt.Format(time.RFC3339),
	}
	for d := monthStart; !d.After(today); d = d.AddDate(0, 0, 1) {
		dto := dayDTO(d)
		monthDTO.Calls += dto.Calls
		monthDTO.ListCalls += dto.ListCalls
		monthDTO.Errors += dto.Errors
		monthDTO.TotalMS += dto.TotalMS
	}
	resp.Month = monthDTO
	return resp, http.StatusOK, ""
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	serverID := strings.TrimSpace(r.URL.Query().Get("server"))
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > cloud.UsageRetentionDays {
			writeJSONError(w, http.StatusBadRequest, "days must be an integer between 1 and 90")
			return
		}
		days = n
	}
	resp, status, errMsg := s.computeUsage(r, user, serverID, days)
	if errMsg != "" {
		writeJSONError(w, status, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

type usageServerDTO struct {
	ServerID          string  `json:"server_id"`
	Name              string  `json:"name"`
	TodayCalls        int     `json:"today_calls"`
	Calls             int     `json:"calls"`
	ListCalls         int     `json:"list_calls"`
	Errors            int     `json:"errors"`
	TotalMS           int64   `json:"total_ms"`
	QuotaSharePercent float64 `json:"quota_share_percent"`
}

type usageUnattributedDTO struct {
	Calls     int   `json:"calls"`
	ListCalls int   `json:"list_calls"`
	Errors    int   `json:"errors"`
	TotalMS   int64 `json:"total_ms"`
}

type usageServersResponseDTO struct {
	Month        string               `json:"month"`
	Servers      []usageServerDTO     `json:"servers"`
	Unattributed usageUnattributedDTO `json:"unattributed"`
}

func (s *Server) computeUsageServers(ctx context.Context, user *cloud.User, monthStart time.Time, servers []*cloud.Server) (*usageServersResponseDTO, error) {
	userID := user.ID
	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	monthEnd := monthStart.AddDate(0, 1, -1)

	monthRows, err := s.store.UsageByServer(ctx, userID, monthStart, monthEnd)
	if err != nil {
		return nil, err
	}

	todayByServer := map[string]int{}
	if !today.Before(monthStart) && !today.After(monthEnd) {
		todayRows, err := s.store.UsageByServer(ctx, userID, today, today)
		if err != nil {
			return nil, err
		}
		for _, row := range todayRows {
			todayByServer[row.ServerID] = row.Calls
		}
	}

	monthByServer := make(map[string]cloud.UsageRow, len(monthRows))
	for _, row := range monthRows {
		monthByServer[row.ServerID] = row
	}

	known := make(map[string]struct{}, len(servers))
	out := make([]usageServerDTO, 0, len(servers))
	quota := float64(cloud.PlanFor(user.Plan).MonthlyCallQuota)
	for _, srv := range servers {
		known[srv.ID] = struct{}{}
		m := monthByServer[srv.ID]
		var share float64
		if quota > 0 {
			share = math.Round(float64(m.Calls)*1000/quota) / 10
		}
		out = append(out, usageServerDTO{
			ServerID:          srv.ID,
			Name:              srv.Name,
			TodayCalls:        todayByServer[srv.ID],
			Calls:             m.Calls,
			ListCalls:         m.ListCalls,
			Errors:            m.Errors,
			TotalMS:           m.TotalMS,
			QuotaSharePercent: share,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ServerID < out[j].ServerID
	})

	var unattributed usageUnattributedDTO
	for _, row := range monthRows {
		if _, ok := known[row.ServerID]; ok {
			continue
		}
		unattributed.Calls += row.Calls
		unattributed.ListCalls += row.ListCalls
		unattributed.Errors += row.Errors
		unattributed.TotalMS += row.TotalMS
	}

	return &usageServersResponseDTO{
		Month:        monthStart.Format("2006-01"),
		Servers:      out,
		Unattributed: unattributed,
	}, nil
}

func parseUsageMonth(raw string, today time.Time) (time.Time, string) {
	monthStart := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC)
	if raw != "" {
		if len(raw) != 7 {
			return time.Time{}, "month must be in YYYY-MM format"
		}
		parsed, err := time.Parse("2006-01", raw)
		if err != nil {
			return time.Time{}, "month must be in YYYY-MM format"
		}
		monthStart = time.Date(parsed.Year(), parsed.Month(), 1, 0, 0, 0, 0, time.UTC)
	}
	monthEnd := monthStart.AddDate(0, 1, -1)
	retentionCutoff := today.AddDate(0, 0, -cloud.UsageRetentionDays)
	if monthEnd.Before(retentionCutoff) {
		return time.Time{}, "month is outside the 90-day retention window"
	}
	return monthStart, ""
}

func (s *Server) handleUsageServers(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	ctx := r.Context()
	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)

	monthStart, errMsg := parseUsageMonth(strings.TrimSpace(r.URL.Query().Get("month")), today)
	if errMsg != "" {
		writeJSONError(w, http.StatusBadRequest, errMsg)
		return
	}

	servers, err := s.store.ServersForUser(ctx, user.ID)
	if err != nil {
		s.logger.Error("usage servers list failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load servers")
		return
	}
	resp, err := s.computeUsageServers(ctx, user, monthStart, servers)
	if err != nil {
		s.logger.Error("usage by server failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to read usage")
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

type usageKeyDTO struct {
	KeyID       string     `json:"key_id"`
	Name        string     `json:"name"`
	KeyPrefix   string     `json:"key_prefix"`
	Revoked     bool       `json:"revoked"`
	TodayCalls  int        `json:"today_calls"`
	Calls       int        `json:"calls"`
	ListCalls   int        `json:"list_calls"`
	Errors      int        `json:"errors"`
	RateLimited int        `json:"rate_limited"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

type usageKeysResponseDTO struct {
	Month string        `json:"month"`
	Keys  []usageKeyDTO `json:"keys"`
}

func (s *Server) computeUsageKeys(ctx context.Context, userID string, monthStart time.Time, keys []*cloud.APIKey) (*usageKeysResponseDTO, error) {
	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)
	todayStr := today.Format("2006-01-02")
	monthEnd := monthStart.AddDate(0, 1, -1)
	inCurrentMonth := !today.Before(monthStart) && !today.After(monthEnd)

	rows, err := s.store.KeyUsageForUser(ctx, userID, monthStart, monthEnd)
	if err != nil {
		return nil, err
	}

	type keyTotals struct {
		todayCalls  int
		calls       int
		listCalls   int
		errors      int
		rateLimited int
	}
	byKey := make(map[string]*keyTotals, len(keys))
	for _, row := range rows {
		tot := byKey[row.KeyID]
		if tot == nil {
			tot = &keyTotals{}
			byKey[row.KeyID] = tot
		}
		tot.calls += row.Calls
		tot.listCalls += row.ListCalls
		tot.errors += row.Errors
		tot.rateLimited += row.RateLimited
		if inCurrentMonth && row.Day == todayStr {
			tot.todayCalls += row.Calls
		}
	}

	out := make([]usageKeyDTO, 0, len(keys))
	for _, k := range keys {
		var tot keyTotals
		if t := byKey[k.ID]; t != nil {
			tot = *t
		}
		var lastUsed *time.Time
		if k.LastUsedAt != nil {
			t := k.LastUsedAt.UTC()
			lastUsed = &t
		}
		out = append(out, usageKeyDTO{
			KeyID:       k.ID,
			Name:        k.Name,
			KeyPrefix:   k.KeyPrefix,
			Revoked:     k.Revoked(),
			TodayCalls:  tot.todayCalls,
			Calls:       tot.calls,
			ListCalls:   tot.listCalls,
			Errors:      tot.errors,
			RateLimited: tot.rateLimited,
			LastUsedAt:  lastUsed,
		})
	}

	return &usageKeysResponseDTO{
		Month: monthStart.Format("2006-01"),
		Keys:  out,
	}, nil
}

func (s *Server) handleUsageKeys(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	ctx := r.Context()
	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)

	monthStart, errMsg := parseUsageMonth(strings.TrimSpace(r.URL.Query().Get("month")), today)
	if errMsg != "" {
		writeJSONError(w, http.StatusBadRequest, errMsg)
		return
	}

	keys, err := s.store.KeysForUser(ctx, user.ID)
	if err != nil {
		s.logger.Error("usage keys list failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load keys")
		return
	}
	resp, err := s.computeUsageKeys(ctx, user.ID, monthStart, keys)
	if err != nil {
		s.logger.Error("usage by key failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to read key usage")
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

const (
	alertsWindowDays = 30
	alertsMaxLimit   = 100
)

type alertDTO struct {
	ID           string     `json:"id"`
	Rule         string     `json:"rule"`
	Subject      string     `json:"subject"`
	SubjectLabel string     `json:"subject_label"`
	State        string     `json:"state"`
	Value        float64    `json:"value"`
	Threshold    float64    `json:"threshold"`
	FirstFiredAt time.Time  `json:"first_fired_at"`
	LastFiredAt  time.Time  `json:"last_fired_at"`
	ResolvedAt   *time.Time `json:"resolved_at"`
	AckedAt      *time.Time `json:"acked_at"`
	Notified     bool       `json:"notified"`
}

func resolveAlertSubjectLabel(a *cloud.Alert, serverNames, keyNames map[string]string, channelHost string) string {
	switch alerts.RuleID(a.Rule) {
	case alerts.RuleQuota80, alerts.RuleQuota100:
		return "monthly quota"
	case alerts.RuleBackendDown, alerts.RuleBackendDegraded, alerts.RuleServer5xxRate:
		if name := serverNames[a.Subject]; name != "" {
			return name
		}
		return a.Subject
	case alerts.RuleKeyRateLimited:
		if name := keyNames[a.Subject]; name != "" {
			return name
		}
		return a.Subject
	case alerts.RuleChannelFailing:
		if channelHost != "" {
			return channelHost
		}
		return "webhook channel"
	default:
		return a.Subject
	}
}

func cloneUTCTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

func (s *Server) computeTenantAlerts(
	ctx context.Context,
	userID, stateFilter string,
	servers []*cloud.Server,
	keys []*cloud.APIKey,
) ([]alertDTO, error) {
	since := s.now().UTC().AddDate(0, 0, -alertsWindowDays)
	rows, err := s.store.AlertsForUser(ctx, userID, since, stateFilter)
	if err != nil {
		return nil, err
	}

	// Defense in depth: strictly tenant-scope rows owned by this user, capped at 100.
	filtered := make([]*cloud.Alert, 0, len(rows))
	var needServers, needKeys, needChannel bool
	for _, a := range rows {
		if a == nil || a.Scope != string(alerts.ScopeTenant) || a.UserID != userID {
			continue
		}
		filtered = append(filtered, a)
		switch alerts.RuleID(a.Rule) {
		case alerts.RuleBackendDown, alerts.RuleBackendDegraded, alerts.RuleServer5xxRate:
			needServers = true
		case alerts.RuleKeyRateLimited:
			needKeys = true
		case alerts.RuleChannelFailing:
			needChannel = true
		}
		if len(filtered) >= alertsMaxLimit {
			break
		}
	}

	var serverNames map[string]string
	if needServers {
		if servers == nil {
			servers, err = s.store.ServersForUser(ctx, userID)
			if err != nil {
				return nil, err
			}
		}
		serverNames = make(map[string]string, len(servers))
		for _, srv := range servers {
			serverNames[srv.ID] = srv.Name
		}
	}

	var keyNames map[string]string
	if needKeys {
		if keys == nil {
			keys, err = s.store.KeysForUser(ctx, userID)
			if err != nil {
				return nil, err
			}
		}
		keyNames = make(map[string]string, len(keys))
		for _, k := range keys {
			if k.Name != "" {
				keyNames[k.ID] = k.Name
			} else {
				keyNames[k.ID] = k.KeyPrefix
			}
		}
	}

	var channelHost string
	if needChannel {
		ch, err := s.store.AlertChannelForUser(ctx, userID)
		if err != nil && !errors.Is(err, cloud.ErrNotFound) {
			return nil, err
		}
		if ch != nil {
			channelHost = ch.URLHost
		}
	}

	out := make([]alertDTO, 0, len(filtered))
	for _, a := range filtered {
		out = append(out, alertDTO{
			ID:           a.ID,
			Rule:         a.Rule,
			Subject:      a.Subject,
			SubjectLabel: resolveAlertSubjectLabel(a, serverNames, keyNames, channelHost),
			State:        a.State,
			Value:        a.Value,
			Threshold:    a.Threshold,
			FirstFiredAt: a.FirstFiredAt.UTC(),
			LastFiredAt:  a.LastSeenAt.UTC(),
			ResolvedAt:   cloneUTCTimePtr(a.ResolvedAt),
			AckedAt:      cloneUTCTimePtr(a.AckedAt),
			Notified:     a.LastNotifiedAt != nil,
		})
	}
	return out, nil
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	state := strings.TrimSpace(r.URL.Query().Get("state"))
	switch state {
	case "", "all":
		state = "all"
	case "firing":
	default:
		writeJSONError(w, http.StatusBadRequest, "state must be firing or all")
		return
	}

	list, err := s.computeTenantAlerts(r.Context(), user.ID, state, nil, nil)
	if err != nil {
		s.logger.Error("list alerts failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to list alerts")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": list})
}

func hasJSONContentType(r *http.Request) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func (s *Server) handleAckAlert(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	if !hasJSONContentType(r) {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	if r.Body != nil {
		var ignored struct{}
		if err := decodeJSONBody(w, r, &ignored); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing alert id")
		return
	}
	ackedAt := s.now().UTC()
	if err := s.store.AckAlert(r.Context(), user.ID, id, ackedAt); err != nil {
		switch {
		case errors.Is(err, cloud.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "alert not found")
		case errors.Is(err, cloud.ErrAlreadyAcked):
			writeJSONError(w, http.StatusConflict, "alert is already acknowledged")
		default:
			s.logger.Error("ack alert failed", "user_id", user.ID, "alert_id", id, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to acknowledge alert")
		}
		return
	}
	s.logger.Info("alert acknowledged", "user_id", user.ID, "alert_id", id)
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"status":   "acked",
		"acked_at": ackedAt,
	})
}

type alertChannelDTO struct {
	Configured          bool       `json:"configured"`
	Kind                string     `json:"kind"`
	Format              string     `json:"format"`
	URLHost             string     `json:"url_host"`
	Enabled             bool       `json:"enabled"`
	LastSuccessAt       *time.Time `json:"last_success_at"`
	LastFailureAt       *time.Time `json:"last_failure_at"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
}

type alertChannelPutDTO struct {
	alertChannelDTO
	Secret string `json:"secret,omitempty"`
}

type alertChannelInput struct {
	URL          string `json:"url"`
	Format       string `json:"format"`
	Enabled      *bool  `json:"enabled"`
	RotateSecret bool   `json:"rotate_secret"`
}

type alertChannelTestDTO struct {
	Delivered  bool   `json:"delivered"`
	HTTPStatus int    `json:"http_status"`
	ErrorClass string `json:"error_class"`
}

func toAlertChannelDTO(ch *cloud.AlertChannel) alertChannelDTO {
	if ch == nil {
		return alertChannelDTO{
			Configured: false,
			Kind:       "webhook",
		}
	}
	kind := ch.Kind
	if kind == "" {
		kind = "webhook"
	}
	return alertChannelDTO{
		Configured:          true,
		Kind:                kind,
		Format:              ch.Format,
		URLHost:             ch.URLHost,
		Enabled:             ch.Enabled,
		LastSuccessAt:       cloneUTCTimePtr(ch.LastSuccessAt),
		LastFailureAt:       cloneUTCTimePtr(ch.LastFailureAt),
		ConsecutiveFailures: ch.ConsecutiveFailures,
	}
}

func (s *Server) handleGetAlertChannel(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	ch, err := s.store.AlertChannelForUser(r.Context(), user.ID)
	if err != nil {
		if errors.Is(err, cloud.ErrNotFound) {
			writeJSON(w, http.StatusOK, toAlertChannelDTO(nil))
			return
		}
		s.logger.Error("get alert channel failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load alert channel")
		return
	}
	writeJSON(w, http.StatusOK, toAlertChannelDTO(ch))
}

func (s *Server) handlePutAlertChannel(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	if !hasJSONContentType(r) {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	var in alertChannelInput
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	existing, err := s.store.AlertChannelForUser(r.Context(), user.ID)
	if err != nil && !errors.Is(err, cloud.ErrNotFound) {
		s.logger.Error("load alert channel for update failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load alert channel")
		return
	}

	rawURL := strings.TrimSpace(in.URL)
	format := strings.TrimSpace(in.Format)

	var targetURL, targetHost string
	urlChanged := false
	if rawURL != "" {
		host, err := validateWebhookURL(r.Context(), rawURL, s.ssrfLookup)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "webhook URL is not allowed: must be a public https address")
			return
		}
		targetURL = rawURL
		targetHost = host
		urlChanged = existing != nil && existing.URL != targetURL
	} else if existing != nil {
		targetURL = existing.URL
		targetHost = existing.URLHost
	} else {
		writeJSONError(w, http.StatusBadRequest, "webhook URL is not allowed: must be a public https address")
		return
	}

	switch format {
	case "":
		if existing != nil && existing.Format != "" {
			format = existing.Format
		} else {
			format = "json"
		}
	case "json", "slack", "discord":
	default:
		writeJSONError(w, http.StatusBadRequest, "format must be json, slack, or discord")
		return
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	} else if existing != nil {
		enabled = existing.Enabled
	}

	var secret, returnedSecret string
	if existing == nil || in.RotateSecret {
		secret, err = generateWebhookSecret()
		if err != nil {
			s.logger.Error("generate webhook secret failed", "user_id", user.ID, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to generate signing secret")
			return
		}
		returnedSecret = secret
	} else {
		secret = existing.Secret
	}

	now := s.now().UTC()
	ch := &cloud.AlertChannel{
		UserID:    user.ID,
		Kind:      "webhook",
		Format:    format,
		URL:       targetURL,
		URLHost:   targetHost,
		Secret:    secret,
		Enabled:   enabled,
		UpdatedAt: now,
	}
	if existing == nil {
		ch.CreatedAt = now
	} else {
		ch.LastSuccessAt = existing.LastSuccessAt
		ch.LastFailureAt = existing.LastFailureAt
		if urlChanged || (!existing.Enabled && enabled) {
			ch.ConsecutiveFailures = 0
		} else {
			ch.ConsecutiveFailures = existing.ConsecutiveFailures
		}
	}

	saved, err := s.store.UpsertAlertChannel(r.Context(), ch)
	if err != nil {
		s.logger.Error("upsert alert channel failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to save alert channel")
		return
	}

	// Never log URL or signing secret; url_host only.
	s.logger.Info("alert channel saved",
		"user_id", user.ID,
		"channel_id", saved.ID,
		"format", saved.Format,
		"url_host", saved.URLHost,
		"enabled", saved.Enabled,
		"secret_rotated", returnedSecret != "",
	)
	writeJSON(w, http.StatusOK, alertChannelPutDTO{
		alertChannelDTO: toAlertChannelDTO(saved),
		Secret:          returnedSecret,
	})
}

func (s *Server) handleDeleteAlertChannel(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	if !hasJSONContentType(r) {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	if r.Body != nil {
		var ignored struct{}
		if err := decodeJSONBody(w, r, &ignored); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if err := s.store.DeleteAlertChannel(r.Context(), user.ID); err != nil {
		if errors.Is(err, cloud.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "alert channel not found")
			return
		}
		s.logger.Error("delete alert channel failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to delete alert channel")
		return
	}
	s.logger.Info("alert channel deleted", "user_id", user.ID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleTestAlertChannel(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	if !hasJSONContentType(r) {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	if r.Body != nil {
		var ignored struct{}
		if err := decodeJSONBody(w, r, &ignored); err != nil && !errors.Is(err, io.EOF) {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}

	ch, err := s.store.AlertChannelForUser(r.Context(), user.ID)
	if err != nil {
		if errors.Is(err, cloud.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "alert channel not found")
			return
		}
		s.logger.Error("load alert channel for test failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load alert channel")
		return
	}

	if !s.testChannelLimiter.allow(user.ID) {
		writeJSONError(w, http.StatusTooManyRequests, "test webhook rate limit exceeded (max 5 per hour)")
		return
	}

	now := s.now().UTC()
	eventID, err := generateWebhookEventID()
	if err != nil {
		s.logger.Error("generate webhook event id failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to create test event")
		return
	}
	var dashboardURL string
	if s.publicBaseURL != "" {
		dashboardURL = s.publicBaseURL + "/dashboard"
	}
	payload := webhookPayload{
		Version:      webhookPayloadVersion,
		ID:           eventID,
		Event:        "test",
		Rule:         "test",
		Scope:        string(alerts.ScopeTenant),
		UserID:       user.ID,
		Subject:      user.ID,
		SubjectLabel: "webhook channel",
		Value:        0,
		Threshold:    0,
		Period:       now.Format("2006-01-02"),
		FiredAt:      now,
		ResolvedAt:   nil,
		DashboardURL: dashboardURL,
	}

	res := s.webhookSender.Send(r.Context(), ch, eventID, payload)
	// Never log URL, signing secret, or raw transport error (url.Error includes full URL).
	s.logger.Info("alert channel test send",
		"user_id", user.ID,
		"channel_id", ch.ID,
		"url_host", ch.URLHost,
		"delivered", res.Delivered,
		"http_status", res.HTTPStatus,
		"error_class", res.ErrorClass,
	)
	writeJSON(w, http.StatusOK, alertChannelTestDTO{
		Delivered:  res.Delivered,
		HTTPStatus: res.HTTPStatus,
		ErrorClass: res.ErrorClass,
	})
}
