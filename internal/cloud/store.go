package cloud

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"net/url"
	"time"
)

// QuotaWarnPercent and QuotaExhaustedPercent are the monthly quota
// status thresholds (percentages of the user's plan quota). Both the
// tenant dashboard and the alert rules share them so they cannot drift.
const (
	QuotaWarnPercent      = 80
	QuotaExhaustedPercent = 100
)

// Sentinel errors returned by Store methods.
var (
	// ErrNotFound is returned when the requested row does not exist.
	ErrNotFound = errors.New("cloud: not found")
	// ErrTooManyKeys is returned when a user already has their plan's max API keys.
	ErrTooManyKeys = errors.New("cloud: too many API keys")
	// ErrTooManyServers is returned when a user already has their plan's max servers.
	ErrTooManyServers = errors.New("cloud: too many servers")
	// ErrDuplicateServerName is returned when a server name already exists for the user.
	ErrDuplicateServerName = errors.New("cloud: server name already exists")
	// ErrAlreadyRevoked is returned when revoking an already-revoked key.
	ErrAlreadyRevoked = errors.New("cloud: key already revoked")
	// ErrDuplicateGitHubUser is returned when github_id is already registered.
	ErrDuplicateGitHubUser = errors.New("cloud: github user already registered")
	// ErrAlreadyAcked is returned when acknowledging an already-acknowledged alert.
	ErrAlreadyAcked = errors.New("cloud: alert already acknowledged")
)

// errServerNameURLRequired is returned when a server is created without
// a name or URL.
var errServerNameURLRequired = errors.New("cloud: server name and url are required")

var (
	errAlertRequiredFields           = errors.New("cloud: alert scope, rule, subject, period_key, and state are required")
	errAlertChannelURLSecretRequired = errors.New("cloud: alert channel url and secret are required")
	errAlertDeliveryRequiredFields   = errors.New("cloud: alert delivery alert_id, channel, event, and status are required")
	errJobRunNameRequired            = errors.New("cloud: job name is required")
)

// User is one tenant. ID is the opaque `u_` + 8 chars value used as
// {user} in gateway URLs; GitHub logins can be renamed without
// breaking URLs.
type User struct {
	ID                   string
	GitHubID             int64
	GitHubLogin          string
	AvatarURL            string
	Plan                 string
	StripeCustomerID     string
	StripeSubscriptionID string
	CreatedAt            time.Time
}

// APIKey is one user API key. Only KeyHash is ever persisted; the
// plaintext is returned once by CreateAPIKey and never stored.
type APIKey struct {
	ID           string
	UserID       string
	Name         string
	KeyHash      string
	KeyPrefix    string
	Scopes       string
	RateRPS      float64
	RateBurst    int
	Policy       ToolPolicy
	Budget       KeyBudget
	SecretPolicy SecretPolicy
	CreatedAt    time.Time
	LastUsedAt   *time.Time
	RevokedAt    *time.Time
}

// Revoked reports whether the key has been revoked.
func (k *APIKey) Revoked() bool {
	return k != nil && k.RevokedAt != nil
}

// Server is one user-registered upstream MCP server. AuthToken,
// AuthUser, and AuthPass hold plaintext in memory only; the store
// encrypts them at rest (AES-256-GCM) and decrypts on read.
type Server struct {
	ID         string
	UserID     string
	Name       string
	Transport  string
	URL        string
	AuthType   string
	AuthToken  string
	AuthUser   string
	AuthPass   string
	Headers    map[string]string
	TimeoutMS  int
	ToolFilter []string
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// Session is one dashboard login session. ID is the random cookie
// token (HttpOnly; Secure; SameSite=Lax).
type Session struct {
	ID        string
	UserID    string
	ExpiresAt time.Time
}

// UsageDelta is one flush batch of per-server counters to add to
// usage_daily via RecordUsageDelta. Http5xx counts HTTP 5xx responses
// (502 backend transport errors and 503 breaker-open rejections); JSON-RPC
// error payloads sent with HTTP 200 do not increment Http5xx.
type UsageDelta struct {
	Calls     int
	ListCalls int
	Errors    int
	Http5xx   int
	TotalMS   int64
}

// UsageRow is one aggregated or per-day row from usage_daily.
// UsageByServer populates ServerID and the summed counts across the
// requested range (Day is empty). UsageRange populates ServerID, Day
// (UTC YYYY-MM-DD), and that day's counts.
type UsageRow struct {
	ServerID  string
	Day       string
	Calls     int
	ListCalls int
	Errors    int
	Http5xx   int
	TotalMS   int64
}

// KeyUsageDelta is one flush batch of per-key counters to add to
// key_usage_daily via RecordKeyUsage.
type KeyUsageDelta struct {
	Calls       int
	ListCalls   int
	Errors      int
	Http5xx     int
	RateLimited int
	WrongTenant int
}

// KeyUsageRow is one per-day row from key_usage_daily (Day is UTC YYYY-MM-DD).
type KeyUsageRow struct {
	KeyID       string
	UserID      string
	Day         string
	Calls       int
	ListCalls   int
	Errors      int
	Http5xx     int
	RateLimited int
	WrongTenant int
}

// Alert is one alert_state row keyed by (Rule, UserID, Subject, PeriodKey).
// Scope is "tenant" or "operator"; UserID is empty for operator-global subjects.
type Alert struct {
	ID              string
	Scope           string
	UserID          string
	Rule            string
	Subject         string
	PeriodKey       string
	State           string
	Value           float64
	Threshold       float64
	ConsecutiveHits int
	ConsecutiveOK   int
	FirstFiredAt    time.Time
	LastSeenAt      time.Time
	LastNotifiedAt  *time.Time
	ResolvedAt      *time.Time
	AckedAt         *time.Time
}

// AlertChannel is a tenant's webhook notification channel (one per tenant).
// URL and Secret hold plaintext in memory only; the store encrypts them at rest
// with AES-256-GCM (MGK_ENC_KEY) and decrypts on read.
type AlertChannel struct {
	ID                  string
	UserID              string
	Kind                string
	Format              string
	URL                 string
	URLHost             string
	Secret              string
	Enabled             bool
	ConsecutiveFailures int
	LastSuccessAt       *time.Time
	LastFailureAt       *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// AlertDelivery is one alert_deliveries outbox/audit row. HTTPStatus is 0 and
// ErrorClass is empty when unset (stored as NULL in SQLite).
type AlertDelivery struct {
	ID            string
	AlertID       string
	Channel       string
	Event         string
	Status        string
	Attempt       int
	NextAttemptAt time.Time
	HTTPStatus    int
	ErrorClass    string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// JobRun records the last execution of a periodic control-plane job
// (e.g. "prune_daily", "alert_eval"). Detail must never contain secrets.
type JobRun struct {
	Job        string
	LastRunAt  time.Time
	LastResult string
	Detail     string
}

// Store is the tenant store behind one interface, shared by the
// gateway (read path) and the control plane (writes). The gateway
// programs against this interface only and must never import SQLite
// in its request-path tests; NewMemStore is the in-memory fake for
// those tests.
//
// Times are passed explicitly (no hidden clock) so tests can use
// fixed times for last_used_at gaps, month rollover, and retention.
type Store interface {
	CreateUser(ctx context.Context, githubID int64, login, avatarURL string) (*User, error)
	// UpsertUser returns the existing user for githubID (updating
	// login and avatarURL while keeping the opaque ID), or creates
	// one if githubID has not signed in before.
	UpsertUser(ctx context.Context, githubID int64, login, avatarURL string) (*User, error)
	UserByID(ctx context.Context, id string) (*User, error)
	// UserByStripeCustomerID looks up a user by their Stripe customer ID,
	// returning ErrNotFound if empty or unknown.
	UserByStripeCustomerID(ctx context.Context, customerID string) (*User, error)
	// UpdateUserPlan updates the user's plan (must be ValidPlan).
	UpdateUserPlan(ctx context.Context, userID, plan string) error
	// SetUserStripeCustomerID persists the user's Stripe customer ID.
	SetUserStripeCustomerID(ctx context.Context, userID, customerID string) error
	// SetUserStripeSubscription atomically updates the user's plan and
	// stripe_subscription_id (and stripe_customer_id when non-empty).
	SetUserStripeSubscription(ctx context.Context, userID, customerID, subscriptionID, plan string) error
	// AllUsers returns all registered users ordered by created_at ASC, id ASC.
	AllUsers(ctx context.Context) ([]*User, error)

	CreateAPIKey(ctx context.Context, userID, name string) (plaintext string, key *APIKey, err error)
	// KeysForUser returns all API keys belonging to userID (hashes
	// and prefixes only, never plaintext).
	KeysForUser(ctx context.Context, userID string) ([]*APIKey, error)
	RevokeAPIKey(ctx context.Context, userID, keyID string) error
	// UserByKeyHash resolves a key by its SHA-256 hash. A revoked key
	// is still returned (with RevokedAt set) so the caller can tell
	// "revoked" apart from "unknown"; unknown hashes yield ErrNotFound.
	UserByKeyHash(ctx context.Context, keyHash string) (*User, *APIKey, error)
	// TouchKey records a use at time at, but only when the previous
	// last_used_at is absent or older than the touch gap (1h), so a
	// hot key does not pay a write per request.
	TouchKey(ctx context.Context, keyID string, at time.Time) error
	// UpdateAPIKeyPolicy validates and persists the per-key tool policy
	// for keyID owned by userID. Returns ErrNotFound if keyID does not
	// exist or belongs to another user, or ErrInvalidPolicy if any glob
	// pattern is malformed.
	UpdateAPIKeyPolicy(ctx context.Context, userID, keyID string, policy ToolPolicy) (*APIKey, error)
	// UpdateAPIKeyBudget validates and persists the per-key spend budget
	// for keyID owned by userID. Returns ErrNotFound if keyID does not
	// exist or belongs to another user, or ErrInvalidBudget if any cap or
	// tool cost entry is invalid.
	UpdateAPIKeyBudget(ctx context.Context, userID, keyID string, budget KeyBudget) (*APIKey, error)
	// UpdateAPIKeySecretPolicy validates and persists the per-key SecretGate
	// policy for keyID owned by userID. Returns ErrNotFound if keyID does not
	// exist or belongs to another user, or ErrInvalidSecretPolicy if the mode
	// is unsupported.
	UpdateAPIKeySecretPolicy(ctx context.Context, userID, keyID string, policy SecretPolicy) (*APIKey, error)
	// RecordKeyBudgetSpend atomically increments the UTC-day request and
	// estimated-cost (microdollar) counters for keyID in key_budget_usage_daily.
	RecordKeyBudgetSpend(ctx context.Context, keyID, userID string, at time.Time, requests, costMicros int64) error
	// KeyBudgetSpend returns keyID's accumulated UTC-day and UTC-month spend
	// at time at. Missing rows read as zero KeySpend.
	KeyBudgetSpend(ctx context.Context, keyID string, at time.Time) (KeySpend, error)
	// BudgetSpendForUser returns per-key UTC-day and UTC-month spend at time at
	// for all keys belonging to userID that have recorded budget spend in that month.
	BudgetSpendForUser(ctx context.Context, userID string, at time.Time) (map[string]KeySpend, error)

	// AppendReceipt appends a hash-chained evidence receipt to userID's
	// append-only log, computing Seq, PrevHash, ID, and Hash atomically.
	AppendReceipt(ctx context.Context, r *Receipt) (*Receipt, error)
	// ReceiptsForUser returns recent receipts for userID ordered newest
	// first (seq DESC). When keyID is non-empty, only receipts for that
	// key are returned. limit > 0 bounds the number of rows returned.
	ReceiptsForUser(ctx context.Context, userID, keyID string, limit int) ([]*Receipt, error)

	CreateServer(ctx context.Context, userID string, srv *Server) (*Server, error)
	// UpdateServer updates an existing server owned by userID,
	// preserving ID and CreatedAt and encrypting credentials at rest.
	UpdateServer(ctx context.Context, userID string, srv *Server) (*Server, error)
	ServersForUser(ctx context.Context, userID string) ([]*Server, error)
	// AllServers returns every registered server across all users,
	// with credentials decrypted. The gateway's tenant refresh uses
	// it to rebuild the per-tenant registry; the control plane does
	// not need it.
	AllServers(ctx context.Context) ([]*Server, error)
	DeleteServer(ctx context.Context, userID, serverID string) error

	// RecordUsage adds one flush batch to usage_daily (upsert keyed
	// by user/server/day). calls counts tools/call only; listCalls
	// counts tools/list, which never counts toward quota. Kept for
	// backwards compatibility; new callers with Http5xx use RecordUsageDelta.
	RecordUsage(ctx context.Context, userID, serverID string, day time.Time, calls, listCalls, errors int, totalMS int64) error
	// RecordUsageDelta adds one flush batch of per-server counters
	// (including Http5xx) to usage_daily (upsert keyed by user/server/day).
	RecordUsageDelta(ctx context.Context, userID, serverID string, day time.Time, d UsageDelta) error
	// QuotaForUser returns the user's tools/call total for the
	// calendar month containing month.
	QuotaForUser(ctx context.Context, userID string, month time.Time) (int64, error)
	// MonthUsageAllUsers returns each user's tools/call total for the
	// UTC calendar month containing month (one grouped query using
	// idx_usage_user_day). Users with no rows in that month are omitted.
	MonthUsageAllUsers(ctx context.Context, month time.Time) (map[string]int64, error)
	// UsageDay reads one usage_daily row back (calls, listCalls,
	// errors, totalMS). A day with no rows reads as zeros, not an
	// error. The gateway's usage tests and the Slice 4 dashboard
	// read through this; quota itself goes through QuotaForUser.
	UsageDay(ctx context.Context, userID, serverID string, day time.Time) (calls, listCalls, errors int, totalMS int64, err error)
	// UsageByServer returns per-server summed usage rows for userID
	// across the inclusive UTC day range [from, to].
	UsageByServer(ctx context.Context, userID string, from, to time.Time) ([]UsageRow, error)
	// UsageRange returns per-day usage rows for userID across the
	// inclusive UTC day range [from, to]. When serverID is non-empty,
	// only rows for that server are returned.
	UsageRange(ctx context.Context, userID, serverID string, from, to time.Time) ([]UsageRow, error)
	// PruneUsage deletes usage_daily rows older than olderThan and
	// returns how many rows were removed (90-day retention).
	PruneUsage(ctx context.Context, olderThan time.Time) (int64, error)

	// RecordKeyUsage adds one flush batch of per-key counters to
	// key_usage_daily (upsert keyed by key_id/day).
	RecordKeyUsage(ctx context.Context, keyID, userID string, day time.Time, d KeyUsageDelta) error
	// KeyUsageForUser returns per-day key usage rows for userID across
	// the inclusive UTC day range [from, to].
	KeyUsageForUser(ctx context.Context, userID string, from, to time.Time) ([]KeyUsageRow, error)
	// KeyAbuseCandidates returns key_usage_daily rows on day (UTC) where
	// rate_limited >= minRateLimited or wrong_tenant >= minWrongTenant.
	KeyAbuseCandidates(ctx context.Context, day time.Time, minRateLimited, minWrongTenant int) ([]KeyUsageRow, error)
	// PruneKeyUsage deletes key_usage_daily rows strictly older than
	// olderThan (UTC day) and returns how many rows were removed.
	PruneKeyUsage(ctx context.Context, olderThan time.Time) (int64, error)

	CreateSession(ctx context.Context, userID string, expiresAt time.Time) (*Session, error)
	SessionByID(ctx context.Context, id string) (*Session, error)
	DeleteSession(ctx context.Context, id string) error

	// UpsertAlert inserts or updates an alert_state row keyed by
	// (rule, user_id, subject, period_key). On conflict it preserves ID
	// and FirstFiredAt (and non-null AckedAt/LastNotifiedAt/ResolvedAt
	// when nil in the incoming Alert).
	UpsertAlert(ctx context.Context, a *Alert) (*Alert, error)
	// AlertByID returns one alert_state row by ID or ErrNotFound.
	AlertByID(ctx context.Context, alertID string) (*Alert, error)
	// AlertsForUser returns tenant-scope alerts belonging to userID,
	// ordered newest first. It never returns another user's or
	// operator-scope alerts. If since is non-zero, only rows with
	// LastSeenAt >= since are returned. stateFilter "" or "all" returns
	// all states; otherwise only rows matching stateFilter.
	AlertsForUser(ctx context.Context, userID string, since time.Time, stateFilter string) ([]*Alert, error)
	// AlertsAll returns alerts across all users, filtered by optional
	// scope, state ("" or "all" for no filter), and since (LastSeenAt >= since),
	// ordered newest first and bounded by limit when limit > 0.
	AlertsAll(ctx context.Context, scope, state string, since time.Time, limit int) ([]*Alert, error)
	// AckAlert marks a tenant-scope alert owned by userID as acknowledged
	// at time at. Returns ErrNotFound if missing, operator-scope, or
	// owned by another user; ErrAlreadyAcked if already acknowledged.
	AckAlert(ctx context.Context, userID, alertID string, at time.Time) error
	// PruneAlerts deletes non-firing alert_state rows whose resolved_at
	// (or last_seen_at when resolved_at is NULL) is strictly older than
	// olderThan, returning how many rows were removed.
	PruneAlerts(ctx context.Context, olderThan time.Time) (int64, error)

	// AlertChannelForUser returns the user's webhook channel with URL and
	// Secret decrypted, or ErrNotFound if none is configured.
	AlertChannelForUser(ctx context.Context, userID string) (*AlertChannel, error)
	// AlertChannelByID returns a webhook channel by ID with URL and
	// Secret decrypted, or ErrNotFound.
	AlertChannelByID(ctx context.Context, channelID string) (*AlertChannel, error)
	// UpsertAlertChannel creates or updates the user's single webhook
	// channel, encrypting URL and Secret at rest and preserving ID and
	// CreatedAt on update.
	UpsertAlertChannel(ctx context.Context, ch *AlertChannel) (*AlertChannel, error)
	// DeleteAlertChannel deletes the user's webhook channel, or returns
	// ErrNotFound if none existed.
	DeleteAlertChannel(ctx context.Context, userID string) error

	// CreateAlertDelivery inserts a new alert_deliveries outbox row.
	CreateAlertDelivery(ctx context.Context, d *AlertDelivery) (*AlertDelivery, error)
	// UpdateAlertDelivery updates status, attempt, next_attempt_at,
	// http_status, error_class, and updated_at on an existing delivery row,
	// returning ErrNotFound if id does not exist.
	UpdateAlertDelivery(ctx context.Context, d *AlertDelivery) error
	// DueAlertDeliveries returns pending deliveries with
	// next_attempt_at <= now, ordered by next_attempt_at ASC, id ASC,
	// bounded by limit when limit > 0.
	DueAlertDeliveries(ctx context.Context, now time.Time, limit int) ([]*AlertDelivery, error)
	// AlertDeliveriesForAlert returns all deliveries for alertID,
	// ordered by created_at ASC, id ASC.
	AlertDeliveriesForAlert(ctx context.Context, alertID string) ([]*AlertDelivery, error)
	// CountTenantDeliveriesDay returns the number of delivered or attempted
	// tenant-channel alert deliveries for userID on day's UTC calendar date.
	// Operator channel ("operator_env") rows and unattempted pending/suppressed
	// rows are excluded.
	CountTenantDeliveriesDay(ctx context.Context, userID string, day time.Time) (int, error)
	// PruneAlertDeliveries deletes alert_deliveries rows with created_at
	// strictly older than olderThan (30-day retention) and returns how
	// many rows were removed.
	PruneAlertDeliveries(ctx context.Context, olderThan time.Time) (int64, error)

	// GetJobRun returns the job_runs record for job, or ErrNotFound.
	GetJobRun(ctx context.Context, job string) (*JobRun, error)
	// UpsertJobRun records or updates the latest execution of job.
	UpsertJobRun(ctx context.Context, r *JobRun) error

	Close() error
}

// keyTouchGap is how long last_used_at must be stale before TouchKey
// writes again.
const keyTouchGap = time.Hour

var idAlphabet = []byte("abcdefghijklmnopqrstuvwxyz0123456789")

// newOpaqueID returns prefix + 8 random lowercase-alphanumeric chars.
func newOpaqueID(prefix string) (string, error) {
	buf := make([]byte, 8)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(idAlphabet))))
		if err != nil {
			return "", err
		}
		buf[i] = idAlphabet[n.Int64()]
	}
	return prefix + string(buf), nil
}

// newSessionToken returns 32 random bytes as hex (the dashboard
// session cookie value).
func newSessionToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// formatTime renders t as UTC RFC3339Nano for TEXT columns. The fixed
// format keeps lexicographic order chronological, so string range
// comparisons on day/month work.
func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(s string) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, s)
}

// formatDay renders t as a UTC calendar date (YYYY-MM-DD) for
// usage_daily.day.
func formatDay(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

func cloneAlert(a *Alert) *Alert {
	if a == nil {
		return nil
	}
	cp := *a
	cp.FirstFiredAt = a.FirstFiredAt.UTC()
	cp.LastSeenAt = a.LastSeenAt.UTC()
	cp.LastNotifiedAt = cloneTimePtr(a.LastNotifiedAt)
	cp.ResolvedAt = cloneTimePtr(a.ResolvedAt)
	cp.AckedAt = cloneTimePtr(a.AckedAt)
	return &cp
}

func cloneAlertChannel(ch *AlertChannel) *AlertChannel {
	if ch == nil {
		return nil
	}
	cp := *ch
	cp.CreatedAt = ch.CreatedAt.UTC()
	cp.UpdatedAt = ch.UpdatedAt.UTC()
	cp.LastSuccessAt = cloneTimePtr(ch.LastSuccessAt)
	cp.LastFailureAt = cloneTimePtr(ch.LastFailureAt)
	return &cp
}

func cloneAlertDelivery(d *AlertDelivery) *AlertDelivery {
	if d == nil {
		return nil
	}
	cp := *d
	cp.NextAttemptAt = d.NextAttemptAt.UTC()
	cp.CreatedAt = d.CreatedAt.UTC()
	cp.UpdatedAt = d.UpdatedAt.UTC()
	return &cp
}

func cloneJobRun(r *JobRun) *JobRun {
	if r == nil {
		return nil
	}
	cp := *r
	cp.LastRunAt = r.LastRunAt.UTC()
	return &cp
}

func extractURLHost(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Host
}
