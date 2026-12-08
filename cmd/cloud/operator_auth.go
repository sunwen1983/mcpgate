package main

import (
	"crypto/subtle"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/sunwen1983/mcpgate/internal/auth"
	"github.com/sunwen1983/mcpgate/internal/cloud"
)

// parseOperatorGitHubIDs parses a comma-separated list of positive numeric
// GitHub user IDs from MGK_OPERATOR_GITHUB_IDS. Whitespace is trimmed, empty
// entries are skipped, and unparseable or non-positive entries are ignored
// with a WARN log.
func parseOperatorGitHubIDs(raw string, logger *slog.Logger) map[int64]struct{} {
	ids := make(map[int64]struct{})
	if strings.TrimSpace(raw) == "" {
		return ids
	}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			if logger != nil {
				logger.Warn("ignoring invalid MGK_OPERATOR_GITHUB_IDS entry", "entry", part)
			}
			continue
		}
		ids[id] = struct{}{}
	}
	return ids
}

// operatorKeyMatches checks presented against expected in constant time.
// It fails closed when either side is empty or lengths differ.
func operatorKeyMatches(presented, expected string) bool {
	if presented == "" || expected == "" {
		return false
	}
	if len(presented) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(presented), []byte(expected)) == 1
}

func (s *Server) authenticateOperatorSession(r *http.Request) (*cloud.User, bool) {
	if len(s.operatorGitHubIDs) == 0 {
		return nil, false
	}
	user, _, ok := s.authenticateSession(r)
	if !ok {
		return nil, false
	}
	if _, allowed := s.operatorGitHubIDs[user.GitHubID]; !allowed {
		return nil, false
	}
	return user, true
}

func (s *Server) authenticateOperatorAPI(r *http.Request) bool {
	if operatorKeyMatches(auth.ExtractAPIKey(r), s.operatorKey) {
		return true
	}
	_, ok := s.authenticateOperatorSession(r)
	return ok
}

// requireOperator guards operator JSON API routes (/api/v1/operator/*).
// It allows either a constant-time matching MGK_OPERATOR_KEY header
// (X-API-Key or Authorization: Bearer) or a valid GitHub session whose
// github_id is in MGK_OPERATOR_GITHUB_IDS. Responses set Cache-Control: no-store.
func (s *Server) requireOperator(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.authenticateOperatorAPI(r) {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

// requireOperatorPage guards the operator HTML page (GET /operator).
// Only an allowlisted GitHub session is accepted; all other requests receive
// a plain 404 to avoid revealing that the page exists.
func (s *Server) requireOperatorPage(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.authenticateOperatorSession(r); !ok {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}
