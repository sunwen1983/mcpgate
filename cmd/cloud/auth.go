package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/oauth2"
)

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) checkAuthRateLimit(w http.ResponseWriter, r *http.Request) bool {
	if !s.authLimiter.allow(clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many authentication attempts, please try again later", http.StatusTooManyRequests)
		return false
	}
	return true
}

func (s *Server) handleGitHubLogin(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthRateLimit(w, r) {
		return
	}
	if s.oauthCfg == nil {
		s.renderOAuthUnavailable(w)
		return
	}
	state, err := randomHex(32)
	if err != nil {
		s.logger.Error("failed to generate oauth state", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookieName,
		Value:    state,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})
	http.Redirect(w, r, s.oauthCfg.AuthCodeURL(state), http.StatusFound)
}

type githubUserProfile struct {
	ID        int64  `json:"id"`
	Login     string `json:"login"`
	AvatarURL string `json:"avatar_url"`
}

func (s *Server) handleGitHubCallback(w http.ResponseWriter, r *http.Request) {
	if !s.checkAuthRateLimit(w, r) {
		return
	}
	if s.oauthCfg == nil {
		s.renderOAuthUnavailable(w)
		return
	}

	// Always clear the one-time state cookie.
	stateCookie, err := r.Cookie(oauthStateCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     oauthStateCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
	queryState := r.URL.Query().Get("state")
	if err != nil || stateCookie.Value == "" || queryState == "" ||
		subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(queryState)) != 1 {
		http.Error(w, "invalid OAuth state", http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "missing OAuth code", http.StatusBadRequest)
		return
	}

	oauthCtx := context.WithValue(r.Context(), oauth2.HTTPClient, s.httpClient)
	tok, err := s.oauthCfg.Exchange(oauthCtx, code)
	if err != nil {
		s.logger.Warn("github oauth token exchange failed")
		http.Error(w, "GitHub authentication failed", http.StatusBadGateway)
		return
	}

	ghUser, err := s.fetchGitHubUser(r.Context(), tok.AccessToken)
	if err != nil {
		s.logger.Warn("github user profile lookup failed", "error", err)
		http.Error(w, "GitHub user lookup failed", http.StatusBadGateway)
		return
	}

	user, err := s.store.UpsertUser(r.Context(), ghUser.ID, ghUser.Login, ghUser.AvatarURL)
	if err != nil {
		s.logger.Error("user upsert failed", "error", err)
		http.Error(w, "failed to create user account", http.StatusInternalServerError)
		return
	}

	expiresAt := s.now().UTC().Add(s.sessionTTL)
	sess, err := s.store.CreateSession(r.Context(), user.ID, expiresAt)
	if err != nil {
		s.logger.Error("session creation failed", "user_id", user.ID, "error", err)
		http.Error(w, "failed to create session", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt.UTC(),
	})
	s.logger.Info("user signed in", "user_id", user.ID)
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func (s *Server) fetchGitHubUser(ctx context.Context, accessToken string) (*githubUserProfile, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.githubAPIBaseURL+"/user", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "mcpgate-cloud")

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github api returned status %d", resp.StatusCode)
	}
	var profile githubUserProfile
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&profile); err != nil {
		return nil, err
	}
	if profile.ID <= 0 || profile.Login == "" {
		return nil, fmt.Errorf("github api returned incomplete user profile")
	}
	return &profile, nil
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		_ = s.store.DeleteSession(r.Context(), c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
	http.Redirect(w, r, "/login", http.StatusFound)
}
