package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

const (
	defaultStripeAPIBaseURL  = "https://api.stripe.com"
	stripeWebhookTolerance   = 5 * time.Minute
	maxStripeWebhookBodySize = 1 << 20 // 1 MiB
	maxStripeResponseSize    = 256 * 1024
)

// stripeClient talks to the Stripe REST API over stdlib HTTPS (no external
// SDK dependency). Every credential stays in memory and is never logged.
type stripeClient struct {
	secretKey       string
	webhookSecret   string
	priceProMonthly string
	priceProYearly  string
	apiBaseURL      string
	httpClient      *http.Client
}

func newStripeClient(opts Options, httpClient *http.Client) *stripeClient {
	base := strings.TrimRight(strings.TrimSpace(opts.StripeAPIBaseURL), "/")
	if base == "" {
		base = defaultStripeAPIBaseURL
	}
	return &stripeClient{
		secretKey:       strings.TrimSpace(opts.StripeSecretKey),
		webhookSecret:   strings.TrimSpace(opts.StripeWebhookSecret),
		priceProMonthly: strings.TrimSpace(opts.StripePriceProMonthly),
		priceProYearly:  strings.TrimSpace(opts.StripePriceProYearly),
		apiBaseURL:      base,
		httpClient:      httpClient,
	}
}

func (c *stripeClient) monthlyEnabled() bool {
	return c != nil && c.secretKey != "" && c.webhookSecret != "" && c.priceProMonthly != ""
}

func (c *stripeClient) yearlyEnabled() bool {
	return c != nil && c.secretKey != "" && c.webhookSecret != "" && c.priceProYearly != ""
}

func (c *stripeClient) checkoutEnabled() bool {
	return c.monthlyEnabled() || c.yearlyEnabled()
}

func (c *stripeClient) portalEnabled() bool {
	return c != nil && c.secretKey != ""
}

func (c *stripeClient) webhookEnabled() bool {
	return c != nil && c.webhookSecret != ""
}

func (c *stripeClient) priceForInterval(interval string) (priceID string, validInterval bool) {
	switch interval {
	case "monthly":
		return c.priceProMonthly, true
	case "yearly":
		return c.priceProYearly, true
	default:
		return "", false
	}
}

func (c *stripeClient) postForm(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.apiBaseURL+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.secretKey)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStripeResponseSize))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp struct {
			Error struct {
				Type    string `json:"type"`
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(body, &errResp) == nil && errResp.Error.Message != "" {
			return fmt.Errorf("stripe %s status %d (%s): %s", path, resp.StatusCode, errResp.Error.Type, errResp.Error.Message)
		}
		return fmt.Errorf("stripe %s status %d", path, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("stripe %s decode response: %w", path, err)
		}
	}
	return nil
}

func (c *stripeClient) createCustomer(ctx context.Context, user *cloud.User) (string, error) {
	form := url.Values{}
	form.Set("name", user.GitHubLogin)
	form.Set("metadata[user_id]", user.ID)
	form.Set("metadata[github_login]", user.GitHubLogin)

	var resp struct {
		ID string `json:"id"`
	}
	if err := c.postForm(ctx, "/v1/customers", form, &resp); err != nil {
		return "", err
	}
	if resp.ID == "" {
		return "", errors.New("stripe /v1/customers returned empty id")
	}
	return resp.ID, nil
}

func (c *stripeClient) createCheckoutSession(ctx context.Context, userID, customerID, priceID, successURL, cancelURL string) (sessionID, sessionURL string, err error) {
	form := url.Values{}
	form.Set("mode", "subscription")
	form.Set("customer", customerID)
	form.Set("client_reference_id", userID)
	form.Set("line_items[0][price]", priceID)
	form.Set("line_items[0][quantity]", "1")
	form.Set("success_url", successURL)
	form.Set("cancel_url", cancelURL)
	form.Set("metadata[user_id]", userID)
	form.Set("subscription_data[metadata][user_id]", userID)

	var resp struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	}
	if err := c.postForm(ctx, "/v1/checkout/sessions", form, &resp); err != nil {
		return "", "", err
	}
	if resp.ID == "" || resp.URL == "" {
		return "", "", errors.New("stripe /v1/checkout/sessions returned incomplete session")
	}
	return resp.ID, resp.URL, nil
}

func (c *stripeClient) createPortalSession(ctx context.Context, customerID, returnURL string) (string, error) {
	form := url.Values{}
	form.Set("customer", customerID)
	form.Set("return_url", returnURL)

	var resp struct {
		URL string `json:"url"`
	}
	if err := c.postForm(ctx, "/v1/billing_portal/sessions", form, &resp); err != nil {
		return "", err
	}
	if resp.URL == "" {
		return "", errors.New("stripe /v1/billing_portal/sessions returned empty url")
	}
	return resp.URL, nil
}

// verifyStripeWebhookSignature validates the Stripe-Signature header using
// HMAC-SHA256 over "<timestamp>.<raw_payload>" with a 5-minute replay window.
func verifyStripeWebhookSignature(payload []byte, sigHeader, secret string, now time.Time) error {
	if secret == "" || strings.TrimSpace(sigHeader) == "" {
		return errors.New("missing signature or secret")
	}
	var (
		tsStr string
		v1s   []string
	)
	for _, part := range strings.Split(sigHeader, ",") {
		part = strings.TrimSpace(part)
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "t":
			tsStr = strings.TrimSpace(v)
		case "v1":
			if v = strings.TrimSpace(v); v != "" {
				v1s = append(v1s, v)
			}
		}
	}
	if tsStr == "" || len(v1s) == 0 {
		return errors.New("incomplete Stripe-Signature header")
	}
	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid signature timestamp")
	}
	diff := now.UTC().Sub(time.Unix(tsUnix, 0).UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff > stripeWebhookTolerance {
		return errors.New("webhook signature timestamp outside tolerance")
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(payload)
	expected := mac.Sum(nil)

	for _, candidateHex := range v1s {
		candidate, err := hex.DecodeString(candidateHex)
		if err != nil {
			continue
		}
		if hmac.Equal(candidate, expected) {
			return nil
		}
	}
	return errors.New("webhook signature mismatch")
}

func (s *Server) dashboardReturnBaseURL(r *http.Request) string {
	if s.publicBaseURL != "" {
		return s.publicBaseURL
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host != "" && !strings.ContainsAny(host, "/\\@ \t\r\n") {
		return (&url.URL{Scheme: scheme, Host: host}).String()
	}
	return "http://localhost:8081"
}

func (s *Server) handleBillingCheckout(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	if !s.billing.checkoutEnabled() {
		writeJSONError(w, http.StatusServiceUnavailable, "billing is not enabled")
		return
	}
	var in struct {
		Interval string `json:"interval"`
	}
	if err := decodeJSONBody(w, r, &in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	interval := strings.ToLower(strings.TrimSpace(in.Interval))
	priceID, valid := s.billing.priceForInterval(interval)
	if !valid {
		writeJSONError(w, http.StatusBadRequest, "interval must be monthly or yearly")
		return
	}
	if priceID == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "selected billing interval is not configured")
		return
	}
	if user.Plan == cloud.PlanPro || user.Plan == cloud.PlanTeam {
		writeJSONError(w, http.StatusConflict, "already on a paid plan")
		return
	}

	ctx := r.Context()
	customerID := user.StripeCustomerID
	if customerID == "" {
		var err error
		customerID, err = s.billing.createCustomer(ctx, user)
		if err != nil {
			s.logger.Error("stripe create customer failed", "user_id", user.ID, "error", err)
			writeJSONError(w, http.StatusBadGateway, "failed to initialize billing customer")
			return
		}
		if err := s.store.SetUserStripeCustomerID(ctx, user.ID, customerID); err != nil {
			s.logger.Error("save stripe customer id failed", "user_id", user.ID, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to save billing customer")
			return
		}
	}

	base := s.dashboardReturnBaseURL(r)
	sessionID, sessionURL, err := s.billing.createCheckoutSession(
		ctx,
		user.ID,
		customerID,
		priceID,
		base+"/dashboard?billing=success",
		base+"/dashboard?billing=canceled",
	)
	if err != nil {
		s.logger.Error("stripe create checkout session failed", "user_id", user.ID, "interval", interval, "error", err)
		writeJSONError(w, http.StatusBadGateway, "failed to create checkout session")
		return
	}

	s.logger.Info("stripe checkout session created", "user_id", user.ID, "interval", interval, "session_id", sessionID)
	writeJSON(w, http.StatusOK, map[string]string{
		"url":        sessionURL,
		"session_id": sessionID,
	})
}

func (s *Server) handleBillingPortal(w http.ResponseWriter, r *http.Request, user *cloud.User) {
	if !s.billing.portalEnabled() {
		writeJSONError(w, http.StatusServiceUnavailable, "billing is not enabled")
		return
	}
	if user.StripeCustomerID == "" {
		writeJSONError(w, http.StatusBadRequest, "no billing account found for this user")
		return
	}
	base := s.dashboardReturnBaseURL(r)
	portalURL, err := s.billing.createPortalSession(r.Context(), user.StripeCustomerID, base+"/dashboard")
	if err != nil {
		s.logger.Error("stripe create portal session failed", "user_id", user.ID, "error", err)
		writeJSONError(w, http.StatusBadGateway, "failed to create billing portal session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": portalURL})
}

type stripeWebhookEvent struct {
	ID   string `json:"id"`
	Type string `json:"type"`
	Data struct {
		Object json.RawMessage `json:"object"`
	} `json:"data"`
}

type stripeCheckoutSessionObj struct {
	ID                string            `json:"id"`
	Mode              string            `json:"mode"`
	PaymentStatus     string            `json:"payment_status"`
	Customer          string            `json:"customer"`
	Subscription      string            `json:"subscription"`
	ClientReferenceID string            `json:"client_reference_id"`
	Metadata          map[string]string `json:"metadata"`
}

type stripeSubscriptionObj struct {
	ID       string            `json:"id"`
	Customer string            `json:"customer"`
	Status   string            `json:"status"`
	Metadata map[string]string `json:"metadata"`
}

func (s *Server) resolveWebhookUser(ctx context.Context, userIDHint, customerID string) (*cloud.User, error) {
	if userIDHint != "" {
		u, err := s.store.UserByID(ctx, userIDHint)
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, cloud.ErrNotFound) {
			return nil, err
		}
	}
	if customerID != "" {
		u, err := s.store.UserByStripeCustomerID(ctx, customerID)
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, cloud.ErrNotFound) {
			return nil, err
		}
	}
	return nil, cloud.ErrNotFound
}

func planForStripeSubscriptionStatus(status string) (plan string, apply bool) {
	switch status {
	case "active", "trialing":
		return cloud.PlanPro, true
	case "canceled", "unpaid", "past_due", "incomplete_expired", "paused":
		return cloud.PlanFree, true
	default:
		return "", false
	}
}

func (s *Server) lookupWebhookUserOrRespond(w http.ResponseWriter, ctx context.Context, ev stripeWebhookEvent, userIDHint, customerID string) (*cloud.User, bool) {
	user, err := s.resolveWebhookUser(ctx, userIDHint, customerID)
	if err == nil {
		return user, true
	}
	if errors.Is(err, cloud.ErrNotFound) {
		s.logger.Warn("stripe webhook user not found", "event_id", ev.ID, "event_type", ev.Type)
		writeJSON(w, http.StatusOK, map[string]bool{"received": true})
		return nil, false
	}
	s.logger.Error("stripe webhook user lookup failed", "event_id", ev.ID, "error", err)
	writeJSONError(w, http.StatusInternalServerError, "failed to process webhook")
	return nil, false
}

func isStaleSubscription(user *cloud.User, incomingSubID string) bool {
	return user.StripeSubscriptionID != "" && incomingSubID != "" && user.StripeSubscriptionID != incomingSubID
}

func (s *Server) handleBillingWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.billing.webhookEnabled() {
		writeJSONError(w, http.StatusServiceUnavailable, "billing webhook is not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxStripeWebhookBodySize)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "failed to read request body")
		return
	}
	if err := verifyStripeWebhookSignature(rawBody, r.Header.Get("Stripe-Signature"), s.billing.webhookSecret, s.now()); err != nil {
		s.logger.Warn("stripe webhook signature rejected", "error", err)
		writeJSONError(w, http.StatusBadRequest, "invalid webhook signature")
		return
	}

	var ev stripeWebhookEvent
	if err := json.Unmarshal(rawBody, &ev); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid webhook payload")
		return
	}

	ctx := r.Context()
	switch ev.Type {
	case "checkout.session.completed":
		var obj stripeCheckoutSessionObj
		if err := json.Unmarshal(ev.Data.Object, &obj); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid checkout session object")
			return
		}
		if obj.Mode != "subscription" || obj.PaymentStatus == "unpaid" {
			writeJSON(w, http.StatusOK, map[string]bool{"received": true})
			return
		}
		userHint := obj.ClientReferenceID
		if userHint == "" {
			userHint = obj.Metadata["user_id"]
		}
		user, ok := s.lookupWebhookUserOrRespond(w, ctx, ev, userHint, obj.Customer)
		if !ok {
			return
		}
		if err := s.store.SetUserStripeSubscription(ctx, user.ID, obj.Customer, obj.Subscription, cloud.PlanPro); err != nil {
			s.logger.Error("stripe webhook plan update failed", "event_id", ev.ID, "user_id", user.ID, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to update plan")
			return
		}
		s.logger.Info("stripe plan upgraded via checkout", "event_id", ev.ID, "user_id", user.ID, "plan", cloud.PlanPro)

	case "customer.subscription.updated":
		var obj stripeSubscriptionObj
		if err := json.Unmarshal(ev.Data.Object, &obj); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid subscription object")
			return
		}
		targetPlan, apply := planForStripeSubscriptionStatus(obj.Status)
		if !apply {
			writeJSON(w, http.StatusOK, map[string]bool{"received": true})
			return
		}
		user, ok := s.lookupWebhookUserOrRespond(w, ctx, ev, obj.Metadata["user_id"], obj.Customer)
		if !ok {
			return
		}
		if targetPlan == cloud.PlanFree && isStaleSubscription(user, obj.ID) {
			writeJSON(w, http.StatusOK, map[string]bool{"received": true})
			return
		}
		subID := obj.ID
		if targetPlan == cloud.PlanFree && obj.Status == "canceled" {
			subID = ""
		}
		if err := s.store.SetUserStripeSubscription(ctx, user.ID, obj.Customer, subID, targetPlan); err != nil {
			s.logger.Error("stripe webhook subscription update failed", "event_id", ev.ID, "user_id", user.ID, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to update plan")
			return
		}
		s.logger.Info("stripe plan updated via subscription event", "event_id", ev.ID, "user_id", user.ID, "status", obj.Status, "plan", targetPlan)

	case "customer.subscription.deleted":
		var obj stripeSubscriptionObj
		if err := json.Unmarshal(ev.Data.Object, &obj); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid subscription object")
			return
		}
		user, ok := s.lookupWebhookUserOrRespond(w, ctx, ev, obj.Metadata["user_id"], obj.Customer)
		if !ok {
			return
		}
		if isStaleSubscription(user, obj.ID) {
			writeJSON(w, http.StatusOK, map[string]bool{"received": true})
			return
		}
		if err := s.store.SetUserStripeSubscription(ctx, user.ID, obj.Customer, "", cloud.PlanFree); err != nil {
			s.logger.Error("stripe webhook subscription delete failed", "event_id", ev.ID, "user_id", user.ID, "error", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to update plan")
			return
		}
		s.logger.Info("stripe plan reverted via subscription delete", "event_id", ev.ID, "user_id", user.ID, "plan", cloud.PlanFree)
	}

	writeJSON(w, http.StatusOK, map[string]bool{"received": true})
}
