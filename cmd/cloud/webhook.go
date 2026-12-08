package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sunwen1983/mcpgate/internal/cloud"
)

const (
	webhookPayloadVersion = 1
	webhookUserAgent      = "mcpgate-cloud-alerts/1"
	webhookTimeout        = 5 * time.Second
	webhookMaxRespBytes   = 4 * 1024
	webhookSecretPrefix   = "whsec_"
	webhookSecretLength   = 32
	webhookMaxURLLength   = 2048

	alertChannelTestRateLimitMax    = 5
	alertChannelTestRateLimitWindow = time.Hour
)

var webhookSecretAlphabet = []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

// generateWebhookSecret returns a fresh HMAC signing secret:
// "whsec_" + 32 random alphanumeric characters from crypto/rand.
func generateWebhookSecret() (string, error) {
	buf := make([]byte, webhookSecretLength)
	limit := big.NewInt(int64(len(webhookSecretAlphabet)))
	for i := range buf {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", err
		}
		buf[i] = webhookSecretAlphabet[n.Int64()]
	}
	return webhookSecretPrefix + string(buf), nil
}

func generateWebhookEventID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "evt_" + hex.EncodeToString(buf), nil
}

// validateWebhookURL checks that rawURL is a valid public HTTPS webhook URL.
// It uses the same SSRF guard as upstream server registration (allowLoopback=false)
// and additionally requires the https scheme. Returned errors never contain rawURL.
func validateWebhookURL(ctx context.Context, rawURL string, lookup cloud.LookupFunc) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", errors.New("webhook url is required")
	}
	if len(rawURL) > webhookMaxURLLength {
		return "", errors.New("webhook url is too long")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("webhook url is not an absolute https URL")
	}
	if u.Scheme != "https" {
		return "", errors.New("webhook url must use https")
	}
	if err := cloud.ValidateUpstreamURL(ctx, rawURL, lookup, false); err != nil {
		return "", err
	}
	return u.Host, nil
}

// webhookPayload is the version 1 JSON webhook payload defined in spec §4.4.
// Tenant payloads must never set GitHubLogin or contain backend URLs, headers,
// upstream error bodies, or API key prefixes/hashes.
type webhookPayload struct {
	Version      int        `json:"version"`
	ID           string     `json:"id"`
	Event        string     `json:"event"`
	Rule         string     `json:"rule"`
	Scope        string     `json:"scope"`
	UserID       string     `json:"user_id,omitempty"`
	GitHubLogin  string     `json:"github_login,omitempty"`
	Subject      string     `json:"subject"`
	SubjectLabel string     `json:"subject_label"`
	Value        float64    `json:"value"`
	Threshold    float64    `json:"threshold"`
	Period       string     `json:"period"`
	FiredAt      time.Time  `json:"fired_at"`
	ResolvedAt   *time.Time `json:"resolved_at"`
	DashboardURL string     `json:"dashboard_url"`
}

func formatWebhookSummary(p webhookPayload) string {
	label := p.SubjectLabel
	if label == "" {
		label = p.Subject
	}
	var msg string
	switch p.Event {
	case "test":
		msg = "[mcpgate Cloud] Test webhook notification."
	case "resolved":
		msg = fmt.Sprintf("[mcpgate Cloud] Alert resolved: %s (%s).", p.Rule, label)
	default:
		msg = fmt.Sprintf("[mcpgate Cloud] Alert firing: %s (%s) value=%g threshold=%g.", p.Rule, label, p.Value, p.Threshold)
	}
	if p.DashboardURL != "" {
		msg += " " + p.DashboardURL
	}
	return msg
}

func formatWebhookBody(format string, p webhookPayload) ([]byte, error) {
	switch format {
	case "", "json":
		return json.Marshal(p)
	case "slack":
		return json.Marshal(struct {
			Text string `json:"text"`
		}{Text: formatWebhookSummary(p)})
	case "discord":
		return json.Marshal(struct {
			Content string `json:"content"`
		}{Content: formatWebhookSummary(p)})
	default:
		return nil, errors.New("unsupported webhook format")
	}
}

// signWebhookBody computes "sha256=" + hex(HMAC-SHA256(secret, timestamp + "." + body)).
func signWebhookBody(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

type webhookResult struct {
	Delivered  bool
	HTTPStatus int
	ErrorClass string
}

type webhookSender struct {
	lookup        cloud.LookupFunc
	now           func() time.Time
	testTransport *http.Transport // nil in production; set only in tests
	timeout       time.Duration
}

func newWebhookSender(lookup cloud.LookupFunc, now func() time.Time, testTransport *http.Transport, timeout time.Duration) *webhookSender {
	if now == nil {
		now = time.Now
	}
	if timeout <= 0 {
		timeout = webhookTimeout
	}
	return &webhookSender{
		lookup:        lookup,
		now:           now,
		testTransport: testTransport,
		timeout:       timeout,
	}
}

// Send delivers one webhook event synchronously with HMAC-SHA256 signing,
// https-only enforcement, dial-time SSRF protection, no redirect following,
// a 5s timeout, and a 4 KiB response body read cap.
func (w *webhookSender) Send(ctx context.Context, ch *cloud.AlertChannel, eventID string, payload webhookPayload) webhookResult {
	if ch == nil || strings.TrimSpace(ch.URL) == "" {
		return webhookResult{ErrorClass: "conn"}
	}
	u, err := url.Parse(strings.TrimSpace(ch.URL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return webhookResult{ErrorClass: "ssrf_blocked"}
	}
	if payload.Version == 0 {
		payload.Version = webhookPayloadVersion
	}
	body, err := formatWebhookBody(ch.Format, payload)
	if err != nil {
		return webhookResult{ErrorClass: "conn"}
	}
	if eventID == "" {
		eventID, err = generateWebhookEventID()
		if err != nil {
			return webhookResult{ErrorClass: "conn"}
		}
	}

	reqCtx, cancel := context.WithTimeout(ctx, w.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return webhookResult{ErrorClass: "conn"}
	}
	ts := strconv.FormatInt(w.now().UTC().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", webhookUserAgent)
	req.Header.Set("X-Mcpgate-Event-Id", eventID)
	req.Header.Set("X-Mcpgate-Timestamp", ts)
	if ch.Secret != "" {
		req.Header.Set("X-Mcpgate-Signature", signWebhookBody(ch.Secret, ts, body))
	}

	var tr *http.Transport
	if w.testTransport != nil {
		tr = w.testTransport
	} else {
		resolver := cloud.NewSSRFResolver(w.lookup, false)
		tr = &http.Transport{
			DialContext:           resolver.DialContext,
			TLSHandshakeTimeout:   w.timeout,
			ResponseHeaderTimeout: w.timeout,
			DisableKeepAlives:     true,
			Proxy:                 nil,
		}
		defer tr.CloseIdleConnections()
	}

	client := &http.Client{
		Transport: tr,
		Timeout:   w.timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		return webhookResult{
			Delivered:  false,
			HTTPStatus: 0,
			ErrorClass: classifyWebhookError(err),
		}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxRespBytes))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return webhookResult{Delivered: true, HTTPStatus: resp.StatusCode}
	case resp.StatusCode >= 300 && resp.StatusCode <= 399:
		return webhookResult{Delivered: false, HTTPStatus: resp.StatusCode, ErrorClass: "http_3xx"}
	case resp.StatusCode >= 400 && resp.StatusCode <= 499:
		return webhookResult{Delivered: false, HTTPStatus: resp.StatusCode, ErrorClass: "http_4xx"}
	case resp.StatusCode >= 500 && resp.StatusCode <= 599:
		return webhookResult{Delivered: false, HTTPStatus: resp.StatusCode, ErrorClass: "http_5xx"}
	default:
		return webhookResult{Delivered: false, HTTPStatus: resp.StatusCode, ErrorClass: "http_other"}
	}
}

func classifyWebhookError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, cloud.ErrSSRFBlocked) {
		return "ssrf_blocked"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns"
	}
	if isTLSError(err) {
		return "tls"
	}
	return "conn"
}

func isTLSError(err error) bool {
	var (
		unknownAuth   x509.UnknownAuthorityError
		hostnameErr   x509.HostnameError
		certInvalid   x509.CertificateInvalidError
		sysRootsErr   x509.SystemRootsError
		insecureAlg   x509.InsecureAlgorithmError
		unhandledExt  x509.UnhandledCriticalExtension
		recordHeader  tls.RecordHeaderError
		alertErr      tls.AlertError
		certVerifyErr *tls.CertificateVerificationError
	)
	return errors.As(err, &unknownAuth) ||
		errors.As(err, &hostnameErr) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &sysRootsErr) ||
		errors.As(err, &insecureAlg) ||
		errors.As(err, &unhandledExt) ||
		errors.As(err, &recordHeader) ||
		errors.As(err, &alertErr) ||
		errors.As(err, &certVerifyErr)
}
