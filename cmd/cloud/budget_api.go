package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

type keyBudgetSpendDTO struct {
	DayRequests   int64   `json:"day_requests"`
	DayCostUSD    float64 `json:"day_cost_usd"`
	MonthRequests int64   `json:"month_requests"`
	MonthCostUSD  float64 `json:"month_cost_usd"`
}

type keyBudgetResponseDTO struct {
	KeyID                       string                 `json:"key_id"`
	KeyName                     string                 `json:"key_name"`
	Budget                      cloud.KeyBudget        `json:"budget"`
	EffectiveDefaultToolCostUSD float64                `json:"effective_default_tool_cost_usd"`
	Spend                       keyBudgetSpendDTO      `json:"spend"`
	Projection                  cloud.BudgetProjection `json:"projection"`
	AsOf                        time.Time              `json:"as_of"`
}

type budgetsListResponseDTO struct {
	Budgets []keyBudgetResponseDTO `json:"budgets"`
	AsOf    time.Time              `json:"as_of"`
}

func toKeyBudgetResponseDTO(k *cloud.APIKey, spend cloud.KeySpend, now time.Time) keyBudgetResponseDTO {
	b := k.Budget
	if b.ToolCosts == nil {
		b.ToolCosts = map[string]float64{}
	}
	nowUTC := now.UTC()
	return keyBudgetResponseDTO{
		KeyID:                       k.ID,
		KeyName:                     k.Name,
		Budget:                      b,
		EffectiveDefaultToolCostUSD: b.EffectiveDefaultToolCostUSD(),
		Spend: keyBudgetSpendDTO{
			DayRequests:   spend.DayRequests,
			DayCostUSD:    cloud.MicrosToUSD(spend.DayCostMicros),
			MonthRequests: spend.MonthRequests,
			MonthCostUSD:  cloud.MicrosToUSD(spend.MonthCostMicros),
		},
		Projection: k.Budget.Project(spend, nowUTC),
		AsOf:       nowUTC,
	}
}

func (s *Server) handleGetKeyBudget(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing key id")
		return
	}
	keys, err := s.store.KeysForUser(r.Context(), user.ID)
	if err != nil {
		s.logger.Error("load keys for budget failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load keys")
		return
	}
	for _, k := range keys {
		if k.ID == id {
			now := s.now().UTC()
			spend, err := s.store.KeyBudgetSpend(r.Context(), k.ID, now)
			if err != nil {
				s.logger.Error("load key budget spend failed", "user_id", user.ID, "key_id", id, "error", err)
				writeJSONError(w, http.StatusInternalServerError, "failed to load budget spend")
				return
			}
			writeJSON(w, http.StatusOK, toKeyBudgetResponseDTO(k, spend, now))
			return
		}
	}
	writeJSONError(w, http.StatusNotFound, "API key not found")
}

func (s *Server) handlePutKeyBudget(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "missing key id")
		return
	}
	var in cloud.KeyBudget
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	updated, err := s.store.UpdateAPIKeyBudget(r.Context(), user.ID, id, in)
	if err != nil {
		switch {
		case errors.Is(err, cloud.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "API key not found")
		case errors.Is(err, cloud.ErrInvalidBudget):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			s.logger.Error("update key budget failed", "user_id", user.ID, "key_id", id, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to update API key budget")
		}
		return
	}
	now := s.now().UTC()
	spend, err := s.store.KeyBudgetSpend(r.Context(), updated.ID, now)
	if err != nil {
		s.logger.Error("load updated key budget spend failed", "user_id", user.ID, "key_id", id, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load budget spend")
		return
	}
	s.logger.Info("api key budget updated", "user_id", user.ID, "key_id", id)
	writeJSON(w, http.StatusOK, toKeyBudgetResponseDTO(updated, spend, now))
}

func (s *Server) handleListBudgets(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	ctx := r.Context()
	keys, err := s.store.KeysForUser(ctx, user.ID)
	if err != nil {
		s.logger.Error("list keys for budgets failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load keys")
		return
	}
	now := s.now().UTC()
	spendByKey, err := s.store.BudgetSpendForUser(ctx, user.ID, now)
	if err != nil {
		s.logger.Error("load user budget spend failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load budget spend")
		return
	}
	out := make([]keyBudgetResponseDTO, 0, len(keys))
	for _, k := range keys {
		if k.Revoked() {
			continue
		}
		out = append(out, toKeyBudgetResponseDTO(k, spendByKey[k.ID], now))
	}
	writeJSON(w, http.StatusOK, budgetsListResponseDTO{
		Budgets: out,
		AsOf:    now,
	})
}
