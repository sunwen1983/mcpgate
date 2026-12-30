package main

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

type secretPolicyDTO struct {
	KeyID   string `json:"key_id"`
	KeyName string `json:"key_name"`
	Mode    string `json:"mode"`
}

type secretEventDTO struct {
	ID        string                `json:"id"`
	Seq       int64                 `json:"seq"`
	KeyID     string                `json:"key_id"`
	Server    string                `json:"server"`
	Tool      string                `json:"tool"`
	Decision  string                `json:"decision"`
	Rule      string                `json:"rule"`
	Findings  []cloud.SecretFinding `json:"findings"`
	Timestamp time.Time             `json:"timestamp"`
	Hash      string                `json:"hash"`
}

type secretEventsResponseDTO struct {
	Events     []secretEventDTO `json:"events"`
	ChainValid bool             `json:"chain_valid"`
}

func toSecretPolicyDTO(k *cloud.APIKey) secretPolicyDTO {
	return secretPolicyDTO{
		KeyID:   k.ID,
		KeyName: k.Name,
		Mode:    string(k.SecretPolicy.EffectiveMode()),
	}
}

func (s *Server) handleGetKeySecretPolicy(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing key id")
		return
	}
	keys, err := s.store.KeysForUser(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("load keys for secret policy failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load keys")
		return
	}
	for _, k := range keys {
		if k.ID == id {
			writeJSON(w, http.StatusOK, toSecretPolicyDTO(k))
			return
		}
	}
	writeJSONError(w, http.StatusNotFound, "API key not found")
}

func (s *Server) handlePutKeySecretPolicy(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing key id")
		return
	}
	var in cloud.SecretPolicy
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	updated, err := s.store.UpdateAPIKeySecretPolicy(r.Context(), user.ID, id, in)
	if err != nil {
		switch {
		case errors.Is(err, cloud.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "API key not found")
		case errors.Is(err, cloud.ErrInvalidSecretPolicy):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("update key secret policy failed", "user_id", user.ID, "key_id", id, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to update API key secret policy")
		}
		return
	}
	s.logger.Info("api key secret policy updated", "user_id", user.ID, "key_id", id, "mode", updated.SecretPolicy.EffectiveMode())
	writeJSON(w, http.StatusOK, toSecretPolicyDTO(updated))
}

func (s *Server) handleListSecretEvents(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	keyID := strings.TrimSpace(r.URL.Query().Get("key_id"))
	limit := defaultReceiptsLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxReceiptsLimit {
			writeJSONError(w, http.StatusBadRequest, "limit must be an integer between 1 and 500")
			return
		}
		limit = n
	}

	rows, err := s.store.ReceiptsForUser(r.Context(), user.ID, keyID, 0)
	if err != nil {
		s.logger.Error("list secret events failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load secret events")
		return
	}
	chainValid, err := s.verifyUserReceiptChain(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("verify receipt chain failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to verify receipt chain")
		return
	}

	out := make([]secretEventDTO, 0)
	for _, rec := range rows {
		if !cloud.IsSecretDecision(rec.Decision) {
			continue
		}
		findings := cloud.ParseSecretRule(rec.Rule)
		if findings == nil {
			findings = []cloud.SecretFinding{}
		}
		out = append(out, secretEventDTO{
			ID:        rec.ID,
			Seq:       rec.Seq,
			KeyID:     rec.KeyID,
			Server:    rec.Server,
			Tool:      rec.Tool,
			Decision:  string(rec.Decision),
			Rule:      rec.Rule,
			Findings:  findings,
			Timestamp: rec.Timestamp.UTC(),
			Hash:      rec.Hash,
		})
		if len(out) >= limit {
			break
		}
	}
	writeJSON(w, http.StatusOK, secretEventsResponseDTO{
		Events:     out,
		ChainValid: chainValid,
	})
}
