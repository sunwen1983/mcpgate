package main

import (
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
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
	out := make([]serverDTO, 0, len(servers))
	for _, srv := range servers {
		out = append(out, toServerDTO(user.ID, srv))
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
			writeJSONError(w, http.StatusConflict, "server limit reached (max 5 servers per user)")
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
			writeJSONError(w, http.StatusConflict, "server limit reached (max 5 servers per user)")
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
			writeJSONError(w, http.StatusConflict, "API key limit reached (max 3 keys per user)")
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
			writeJSONError(w, http.StatusConflict, "API key limit reached (max 3 keys per user)")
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
	Month     string `json:"month"`
	Calls     int    `json:"calls"`
	ListCalls int    `json:"list_calls"`
	Errors    int    `json:"errors"`
	TotalMS   int64  `json:"total_ms"`
	Quota     int64  `json:"quota"`
	Used      int64  `json:"used"`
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
}

func (s *Server) computeUsage(r *http.Request, userID, serverID string, days int) (*usageResponseDTO, int, string) {
	ctx := r.Context()
	servers, err := s.store.ServersForUser(ctx, userID)
	if err != nil {
		return nil, http.StatusInternalServerError, "failed to load servers"
	}
	var targetServerIDs []string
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
		targetServerIDs = []string{serverID}
	} else {
		for _, srv := range servers {
			targetServerIDs = append(targetServerIDs, srv.ID)
		}
	}

	nowUTC := s.now().UTC()
	today := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC)

	sumDay := func(day time.Time) (usageDayDTO, error) {
		dto := usageDayDTO{Day: day.Format("2006-01-02")}
		for _, sid := range targetServerIDs {
			c, l, e, ms, err := s.store.UsageDay(ctx, userID, sid, day)
			if err != nil {
				return dto, err
			}
			dto.Calls += c
			dto.ListCalls += l
			dto.Errors += e
			dto.TotalMS += ms
		}
		return dto, nil
	}

	todayDTO, err := sumDay(today)
	if err != nil {
		return nil, http.StatusInternalServerError, "failed to read today usage"
	}

	resp := &usageResponseDTO{
		ServerID: serverID,
		Today:    todayDTO,
		Days:     make([]usageDayDTO, 0, days),
	}
	for i := days - 1; i >= 0; i-- {
		d := today.AddDate(0, 0, -i)
		dto, err := sumDay(d)
		if err != nil {
			return nil, http.StatusInternalServerError, "failed to read usage"
		}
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
	monthDTO := usageMonthDTO{
		Month: today.Format("2006-01"),
		Quota: cloud.FreeTierMonthlyQuota,
		Used:  monthUsed,
	}
	monthStart := time.Date(today.Year(), today.Month(), 1, 0, 0, 0, 0, time.UTC)
	for d := monthStart; !d.After(today); d = d.AddDate(0, 0, 1) {
		dto, err := sumDay(d)
		if err != nil {
			return nil, http.StatusInternalServerError, "failed to read monthly usage"
		}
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
	resp, status, errMsg := s.computeUsage(r, user.ID, serverID, days)
	if errMsg != "" {
		writeJSONError(w, status, errMsg)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
