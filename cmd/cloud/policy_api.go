package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

const (
	defaultReceiptsLimit = 50
	maxReceiptsLimit     = 500
)

type policyDTO struct {
	KeyID                string   `json:"key_id"`
	AllowedTools         []string `json:"allowed_tools"`
	DeniedTools          []string `json:"denied_tools"`
	ConfirmRequiredTools []string `json:"confirm_required_tools"`
}

func nonNilSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return append([]string(nil), in...)
}

func toPolicyDTO(keyID string, p cloud.ToolPolicy) policyDTO {
	return policyDTO{
		KeyID:                keyID,
		AllowedTools:         nonNilSlice(p.AllowedTools),
		DeniedTools:          nonNilSlice(p.DeniedTools),
		ConfirmRequiredTools: nonNilSlice(p.ConfirmRequiredTools),
	}
}

func (s *Server) handleGetKeyPolicy(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing key id")
		return
	}
	keys, err := s.store.KeysForUser(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("load keys for policy failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load keys")
		return
	}
	for _, k := range keys {
		if k.ID == id {
			writeJSON(w, http.StatusOK, toPolicyDTO(k.ID, k.Policy))
			return
		}
	}
	writeJSONError(w, http.StatusNotFound, "API key not found")
}

func (s *Server) handlePutKeyPolicy(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing key id")
		return
	}
	var in cloud.ToolPolicy
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	updated, err := s.store.UpdateAPIKeyPolicy(r.Context(), user.ID, id, in)
	if err != nil {
		switch {
		case errors.Is(err, cloud.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "API key not found")
		case errors.Is(err, cloud.ErrInvalidPolicy):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("update key policy failed", "user_id", user.ID, "key_id", id, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to update API key policy")
		}
		return
	}
	s.logger.Info("api key policy updated", "user_id", user.ID, "key_id", id)
	writeJSON(w, http.StatusOK, toPolicyDTO(updated.ID, updated.Policy))
}

type receiptDTO struct {
	ID        string    `json:"id"`
	Seq       int64     `json:"seq"`
	KeyID     string    `json:"key_id"`
	Server    string    `json:"server"`
	Tool      string    `json:"tool"`
	Decision  string    `json:"decision"`
	Rule      string    `json:"rule"`
	Timestamp time.Time `json:"timestamp"`
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `json:"hash"`
}

type receiptsResponseDTO struct {
	Receipts   []receiptDTO `json:"receipts"`
	ChainValid bool         `json:"chain_valid"`
}

// verifyUserReceiptChain verifies the user's complete receipt hash chain from
// genesis (seq == 1) through the latest entry so tampering or deletion anywhere
// in the audit log — including outside a recent limit window or key filter —
// is always detected.
func (s *Server) verifyUserReceiptChain(ctx context.Context, userID string) (bool, error) {
	all, err := s.store.ReceiptsForUser(ctx, userID, "", 0)
	if err != nil {
		return false, err
	}
	slices.Reverse(all)
	return cloud.VerifyReceiptChain(all) == nil, nil
}

func (s *Server) handleListReceipts(w http.ResponseWriter, r *http.Request, user *cloud.User) {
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

	rows, err := s.store.ReceiptsForUser(r.Context(), user.ID, keyID, limit)
	if err != nil {
		s.logger.Error("list receipts failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load receipts")
		return
	}
	chainValid, err := s.verifyUserReceiptChain(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("verify receipt chain failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to verify receipt chain")
		return
	}

	out := make([]receiptDTO, 0, len(rows))
	for _, rec := range rows {
		out = append(out, receiptDTO{
			ID:        rec.ID,
			Seq:       rec.Seq,
			KeyID:     rec.KeyID,
			Server:    rec.Server,
			Tool:      rec.Tool,
			Decision:  string(rec.Decision),
			Rule:      rec.Rule,
			Timestamp: rec.Timestamp.UTC(),
			PrevHash:  rec.PrevHash,
			Hash:      rec.Hash,
		})
	}
	writeJSON(w, http.StatusOK, receiptsResponseDTO{
		Receipts:   out,
		ChainValid: chainValid,
	})
}
