package cloud

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"time"
)

// FreeTierMonthlyQuota is the free tier's tools/call allowance per
// user per calendar month (spec §3 decision, confirmed 2026-12-03).
// tools/list never counts toward it.
const FreeTierMonthlyQuota = 10000

// Sentinel errors returned by Store methods.
var (
	// ErrNotFound is returned when the requested row does not exist.
	ErrNotFound = errors.New("cloud: not found")
	// ErrTooManyKeys is returned when a user already has MaxKeysPerUser keys.
	ErrTooManyKeys = errors.New("cloud: too many API keys")
	// ErrTooManyServers is returned when a user already has MaxServersPerUser servers.
	ErrTooManyServers = errors.New("cloud: too many servers")
	// ErrDuplicateServerName is returned when a server name already exists for the user.
	ErrDuplicateServerName = errors.New("cloud: server name already exists")
	// ErrAlreadyRevoked is returned when revoking an already-revoked key.
	ErrAlreadyRevoked = errors.New("cloud: key already revoked")
	// ErrDuplicateGitHubUser is returned when github_id is already registered.
	ErrDuplicateGitHubUser = errors.New("cloud: github user already registered")
)

// errServerNameURLRequired is returned when a server is created without
// a name or URL.
var errServerNameURLRequired = errors.New("cloud: server name and url are required")

// User is one tenant. ID is the opaque `u_` + 8 chars value used as
// {user} in gateway URLs; GitHub logins can be renamed without
// breaking URLs.
type User struct {
	ID          string
	GitHubID    int64
	GitHubLogin string
	AvatarURL   string
	Plan        string
	CreatedAt   time.Time
}

// APIKey is one user API key. Only KeyHash is ever persisted; the
// plaintext is returned once by CreateAPIKey and never stored.
type APIKey struct {
	ID         string
	UserID     string
	Name       string
	KeyHash    string
	KeyPrefix  string
	Scopes     string
	RateRPS    float64
	RateBurst  int
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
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
	// counts tools/list, which never counts toward quota.
	RecordUsage(ctx context.Context, userID, serverID string, day time.Time, calls, listCalls, errors int, totalMS int64) error
	// QuotaForUser returns the user's tools/call total for the
	// calendar month containing month.
	QuotaForUser(ctx context.Context, userID string, month time.Time) (int64, error)
	// UsageDay reads one usage_daily row back (calls, listCalls,
	// errors, totalMS). A day with no rows reads as zeros, not an
	// error. The gateway's usage tests and the Slice 4 dashboard
	// read through this; quota itself goes through QuotaForUser.
	UsageDay(ctx context.Context, userID, serverID string, day time.Time) (calls, listCalls, errors int, totalMS int64, err error)
	// PruneUsage deletes usage_daily rows older than olderThan and
	// returns how many rows were removed (90-day retention).
	PruneUsage(ctx context.Context, olderThan time.Time) (int64, error)

	CreateSession(ctx context.Context, userID string, expiresAt time.Time) (*Session, error)
	SessionByID(ctx context.Context, id string) (*Session, error)
	DeleteSession(ctx context.Context, id string) error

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
