package cloud

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// SQLite driver choice (Slice 1): modernc.org/sqlite, a pure-Go port.
// No CGO means `go test ./...` runs anywhere and the alpine Docker
// build needs no C toolchain. Cost is a larger binary and slower
// builds, acceptable for M1. The CGO driver (mattn/go-sqlite3) was
// rejected for exactly that build/test friction.
const sqliteDriverName = "sqlite"

// schema is applied verbatim at Open. M1 has no migration framework;
// tables are created IF NOT EXISTS.
var schema = []string{
	`CREATE TABLE IF NOT EXISTS users(
		id TEXT PRIMARY KEY,
		github_id INTEGER UNIQUE NOT NULL,
		github_login TEXT NOT NULL,
		avatar_url TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		plan TEXT NOT NULL DEFAULT 'free',
		stripe_customer_id TEXT NOT NULL DEFAULT '',
		stripe_subscription_id TEXT NOT NULL DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS api_keys(
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id),
		name TEXT NOT NULL,
		key_hash TEXT NOT NULL UNIQUE,
		key_prefix TEXT NOT NULL,
		scopes TEXT NOT NULL DEFAULT '',
		rate_rps REAL NOT NULL DEFAULT 10,
		rate_burst INTEGER NOT NULL DEFAULT 20,
		allowed_tools TEXT NOT NULL DEFAULT '[]',
		denied_tools TEXT NOT NULL DEFAULT '[]',
		confirm_required_tools TEXT NOT NULL DEFAULT '[]',
		budget_json TEXT NOT NULL DEFAULT '{}',
		secret_policy_json TEXT NOT NULL DEFAULT '{}',
		created_at TEXT NOT NULL,
		last_used_at TEXT,
		revoked_at TEXT
	)`,
	`CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id)`,
	`CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash)`,
	`CREATE TABLE IF NOT EXISTS servers(
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id),
		name TEXT NOT NULL,
		transport TEXT NOT NULL DEFAULT 'http',
		url TEXT NOT NULL,
		auth_type TEXT NOT NULL DEFAULT '',
		auth_token_enc BLOB,
		auth_user_enc BLOB,
		auth_pass_enc BLOB,
		headers TEXT NOT NULL DEFAULT '{}',
		timeout_ms INTEGER NOT NULL DEFAULT 10000,
		tool_filter TEXT NOT NULL DEFAULT '[]',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		UNIQUE(user_id, name)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_servers_user ON servers(user_id)`,
	`CREATE TABLE IF NOT EXISTS usage_daily(
		user_id TEXT NOT NULL,
		server_id TEXT NOT NULL,
		day TEXT NOT NULL,
		calls INTEGER NOT NULL DEFAULT 0,
		list_calls INTEGER NOT NULL DEFAULT 0,
		errors INTEGER NOT NULL DEFAULT 0,
		http_5xx INTEGER NOT NULL DEFAULT 0,
		total_ms INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY(user_id, server_id, day)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_usage_user_day ON usage_daily(user_id, day)`,
	`CREATE TABLE IF NOT EXISTS sessions(
		id TEXT PRIMARY KEY,
		user_id TEXT NOT NULL REFERENCES users(id),
		expires_at TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
	`CREATE TABLE IF NOT EXISTS key_usage_daily(
  key_id       TEXT NOT NULL,
  user_id      TEXT NOT NULL,
  day          TEXT NOT NULL,
  calls        INTEGER NOT NULL DEFAULT 0,
  list_calls   INTEGER NOT NULL DEFAULT 0,
  errors       INTEGER NOT NULL DEFAULT 0,
  http_5xx     INTEGER NOT NULL DEFAULT 0,
  rate_limited INTEGER NOT NULL DEFAULT 0,
  wrong_tenant INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(key_id, day)
)`,
	`CREATE INDEX IF NOT EXISTS idx_key_usage_user_day ON key_usage_daily(user_id, day)`,
	`CREATE INDEX IF NOT EXISTS idx_key_usage_day ON key_usage_daily(day)`,
	`CREATE TABLE IF NOT EXISTS alert_state(
  id               TEXT PRIMARY KEY,          -- "al_" + 8 chars (newOpaqueID)
  scope            TEXT NOT NULL,             -- 'tenant' | 'operator'
  user_id          TEXT NOT NULL DEFAULT '',  -- '' for operator-global subjects
  rule             TEXT NOT NULL,             -- rule id from §4.1
  subject          TEXT NOT NULL,             -- user_id | server_id | key_id | 'global' | 'gateway' | channel_id
  period_key       TEXT NOT NULL,             -- 'YYYY-MM' | 'YYYY-MM-DD' | 'ep<n>'
  state            TEXT NOT NULL,             -- 'firing' | 'resolved' | 'suppressed'
  value            REAL NOT NULL DEFAULT 0,
  threshold        REAL NOT NULL DEFAULT 0,
  consecutive_hits INTEGER NOT NULL DEFAULT 0,
  consecutive_ok   INTEGER NOT NULL DEFAULT 0,
  first_fired_at   TEXT NOT NULL,
  last_seen_at     TEXT NOT NULL,
  last_notified_at TEXT,
  resolved_at      TEXT,
  acked_at         TEXT,
  UNIQUE(rule, user_id, subject, period_key)
)`,
	`CREATE INDEX IF NOT EXISTS idx_alert_state_user ON alert_state(user_id, state)`,
	`CREATE INDEX IF NOT EXISTS idx_alert_state_state ON alert_state(state, rule)`,
	`CREATE TABLE IF NOT EXISTS alert_channels(
  id                   TEXT PRIMARY KEY,    -- "ch_" + 8 chars
  user_id              TEXT NOT NULL UNIQUE REFERENCES users(id), -- one per tenant [FREE]
  kind                 TEXT NOT NULL DEFAULT 'webhook',
  format               TEXT NOT NULL DEFAULT 'json', -- 'json'|'slack'|'discord'
  url_enc              BLOB NOT NULL,       -- AES-256-GCM (MGK_ENC_KEY), like servers.*_enc
  url_host             TEXT NOT NULL,       -- display only
  secret_enc           BLOB NOT NULL,       -- HMAC signing secret, AES-256-GCM
  enabled              INTEGER NOT NULL DEFAULT 1,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  last_success_at      TEXT,
  last_failure_at      TEXT,
  created_at           TEXT NOT NULL,
  updated_at           TEXT NOT NULL
)`,
	`CREATE TABLE IF NOT EXISTS alert_deliveries(
  id              TEXT PRIMARY KEY,          -- "dl_" + 8 chars
  alert_id        TEXT NOT NULL,             -- alert_state.id
  channel         TEXT NOT NULL,             -- channel id | 'operator_env'
  event           TEXT NOT NULL,             -- 'firing'|'resolved'|'test'
  status          TEXT NOT NULL,             -- 'pending'|'sent'|'failed'|'suppressed'
  attempt         INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  http_status     INTEGER,
  error_class     TEXT,                      -- 'timeout'|'dns'|'ssrf_blocked'|'tls'|'http_4xx'|'http_5xx'|'conn'
  created_at      TEXT NOT NULL,
  updated_at      TEXT NOT NULL
)`,
	`CREATE INDEX IF NOT EXISTS idx_alert_deliveries_due ON alert_deliveries(status, next_attempt_at)`,
	`CREATE INDEX IF NOT EXISTS idx_alert_deliveries_alert ON alert_deliveries(alert_id)`,
	`CREATE TABLE IF NOT EXISTS job_runs(
  job         TEXT PRIMARY KEY,   -- 'prune_daily' | 'alert_eval'
  last_run_at TEXT NOT NULL,
  last_result TEXT NOT NULL,      -- 'ok' | 'error'
  detail      TEXT NOT NULL DEFAULT ''  -- e.g. 'usage_daily=120 key_usage_daily=40'; never secrets
)`,
	`CREATE TABLE IF NOT EXISTS policy_receipts(
  id         TEXT PRIMARY KEY,
  seq        INTEGER NOT NULL,
  user_id    TEXT NOT NULL REFERENCES users(id),
  key_id     TEXT NOT NULL,
  server     TEXT NOT NULL DEFAULT '',
  tool       TEXT NOT NULL,
  decision   TEXT NOT NULL,
  rule       TEXT NOT NULL,
  timestamp  TEXT NOT NULL,
  prev_hash  TEXT NOT NULL,
  hash       TEXT NOT NULL,
  UNIQUE(user_id, seq)
)`,
	`CREATE INDEX IF NOT EXISTS idx_policy_receipts_user_seq ON policy_receipts(user_id, seq DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_policy_receipts_user_key_seq ON policy_receipts(user_id, key_id, seq DESC)`,
	`CREATE TABLE IF NOT EXISTS key_budget_usage_daily(
  key_id      TEXT NOT NULL,
  user_id     TEXT NOT NULL,
  day         TEXT NOT NULL,
  requests    INTEGER NOT NULL DEFAULT 0,
  cost_micros INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(key_id, day)
)`,
	`CREATE INDEX IF NOT EXISTS idx_key_budget_usage_user_day ON key_budget_usage_daily(user_id, day)`,
}

// SQLiteStore is the Store implementation backed by a SQLite file.
// The gateway and the control plane are two processes sharing one
// file on a volume in M1, so Open enables WAL + busy_timeout and a
// single connection per process (M1 queries are tiny; serialization
// is cheaper than lock errors).
type SQLiteStore struct {
	db     *sql.DB
	encKey []byte
}

var _ Store = (*SQLiteStore)(nil)

// Open opens (creating if needed) the SQLite store at path and applies
// the schema. encKey must be 32 bytes; it encrypts backend credentials
// at rest and is never written to disk.
func Open(path string, encKey []byte) (*SQLiteStore, error) {
	if len(encKey) != EncKeyLength {
		return nil, fmt.Errorf("cloud: encryption key must be %d bytes, got %d", EncKeyLength, len(encKey))
	}
	db, err := sql.Open(sqliteDriverName, path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &SQLiteStore{db: db, encKey: encKey}
	// WAL lets the gateway and control-plane processes share the file;
	// busy_timeout absorbs transient writer contention.
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA foreign_keys = ON",
		"PRAGMA synchronous = NORMAL",
	} {
		if _, err := db.Exec(pragma); err != nil {
			db.Close()
			return nil, fmt.Errorf("cloud: %s: %w", pragma, err)
		}
	}
	for _, stmt := range schema {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return nil, fmt.Errorf("cloud: schema: %w", err)
		}
	}
	// Additive column migrations for existing DB files created before
	// new columns were added to CREATE TABLE IF NOT EXISTS definitions.
	for _, col := range []struct {
		table, name, def string
	}{
		{"usage_daily", "http_5xx", "INTEGER NOT NULL DEFAULT 0"},
		{"key_usage_daily", "http_5xx", "INTEGER NOT NULL DEFAULT 0"},
		{"users", "plan", "TEXT NOT NULL DEFAULT 'free'"},
		{"users", "stripe_customer_id", "TEXT NOT NULL DEFAULT ''"},
		{"users", "stripe_subscription_id", "TEXT NOT NULL DEFAULT ''"},
		{"api_keys", "allowed_tools", "TEXT NOT NULL DEFAULT '[]'"},
		{"api_keys", "denied_tools", "TEXT NOT NULL DEFAULT '[]'"},
		{"api_keys", "confirm_required_tools", "TEXT NOT NULL DEFAULT '[]'"},
		{"api_keys", "budget_json", "TEXT NOT NULL DEFAULT '{}'"},
		{"api_keys", "secret_policy_json", "TEXT NOT NULL DEFAULT '{}'"},
	} {
		if err := ensureColumn(db, col.table, col.name, col.def); err != nil {
			db.Close()
			return nil, fmt.Errorf("cloud: migrate %s.%s: %w", col.table, col.name, err)
		}
	}
	// Post-migration indexes referencing columns added via ensureColumn.
	for _, stmt := range []string{
		`CREATE INDEX IF NOT EXISTS idx_users_stripe_customer ON users(stripe_customer_id)`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return nil, fmt.Errorf("cloud: post-migrate index: %w", err)
		}
	}
	return s, nil
}

// hasColumn reports whether table already contains column via PRAGMA table_info.
func hasColumn(db *sql.DB, table, column string) (bool, error) {
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid     int
			name    string
			colType string
			notNull int
			dfltVal sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltVal, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// ensureColumn idempotently adds column to table if it does not already exist.
// Checking table_info first avoids unnecessary DDL; tolerating a duplicate-column
// error handles two processes migrating the same file concurrently at startup.
func ensureColumn(db *sql.DB, table, column, def string) error {
	ok, err := hasColumn(db, table, column)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	_, err = db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, def))
	if err != nil && strings.Contains(err.Error(), "duplicate column name") {
		return nil
	}
	return err
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func (s *SQLiteStore) CreateUser(ctx context.Context, githubID int64, login, avatarURL string) (*User, error) {
	id, err := newOpaqueID("u_")
	if err != nil {
		return nil, err
	}
	now := time.Now()
	u := &User{ID: id, GitHubID: githubID, GitHubLogin: login, AvatarURL: avatarURL, Plan: "free", CreatedAt: now}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO users(id, github_id, github_login, avatar_url, created_at, plan) VALUES(?, ?, ?, ?, ?, ?)`,
		u.ID, u.GitHubID, u.GitHubLogin, u.AvatarURL, formatTime(now), u.Plan)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicateGitHubUser
		}
		return nil, err
	}
	return u, nil
}

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	var u User
	var created string
	if err := row.Scan(&u.ID, &u.GitHubID, &u.GitHubLogin, &u.AvatarURL, &created, &u.Plan, &u.StripeCustomerID, &u.StripeSubscriptionID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t, err := parseTime(created)
	if err != nil {
		return nil, err
	}
	if u.Plan == "" {
		u.Plan = PlanFree
	}
	u.CreatedAt = t
	return &u, nil
}

func (s *SQLiteStore) UpsertUser(ctx context.Context, githubID int64, login, avatarURL string) (*User, error) {
	id, err := newOpaqueID("u_")
	if err != nil {
		return nil, err
	}
	now := time.Now()
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO users(id, github_id, github_login, avatar_url, created_at, plan)
		 VALUES(?, ?, ?, ?, ?, ?)
		 ON CONFLICT(github_id) DO UPDATE SET
		   github_login = excluded.github_login,
		   avatar_url = excluded.avatar_url`,
		id, githubID, login, avatarURL, formatTime(now), PlanFree)
	if err != nil {
		return nil, err
	}
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, github_id, github_login, avatar_url, created_at, plan, stripe_customer_id, stripe_subscription_id FROM users WHERE github_id = ?`, githubID))
}

func (s *SQLiteStore) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, github_id, github_login, avatar_url, created_at, plan, stripe_customer_id, stripe_subscription_id FROM users WHERE id = ?`, id))
}

func (s *SQLiteStore) UserByStripeCustomerID(ctx context.Context, customerID string) (*User, error) {
	if customerID == "" {
		return nil, ErrNotFound
	}
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, github_id, github_login, avatar_url, created_at, plan, stripe_customer_id, stripe_subscription_id FROM users WHERE stripe_customer_id = ?`, customerID))
}

func requireRowsAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) UpdateUserPlan(ctx context.Context, userID, plan string) error {
	if !ValidPlan(plan) {
		return ErrInvalidPlan
	}
	res, err := s.db.ExecContext(ctx, `UPDATE users SET plan = ? WHERE id = ?`, plan, userID)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

func (s *SQLiteStore) SetUserStripeCustomerID(ctx context.Context, userID, customerID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE users SET stripe_customer_id = ? WHERE id = ?`, customerID, userID)
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

func (s *SQLiteStore) SetUserStripeSubscription(ctx context.Context, userID, customerID, subscriptionID, plan string) error {
	if !ValidPlan(plan) {
		return ErrInvalidPlan
	}
	var (
		res sql.Result
		err error
	)
	if customerID != "" {
		res, err = s.db.ExecContext(ctx,
			`UPDATE users SET plan = ?, stripe_customer_id = ?, stripe_subscription_id = ? WHERE id = ?`,
			plan, customerID, subscriptionID, userID)
	} else {
		res, err = s.db.ExecContext(ctx,
			`UPDATE users SET plan = ?, stripe_subscription_id = ? WHERE id = ?`,
			plan, subscriptionID, userID)
	}
	if err != nil {
		return err
	}
	return requireRowsAffected(res)
}

func (s *SQLiteStore) AllUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, github_id, github_login, avatar_url, created_at, plan, stripe_customer_id, stripe_subscription_id
		 FROM users ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateAPIKey(ctx context.Context, userID, name string) (string, *APIKey, error) {
	var plan string
	if err := s.db.QueryRowContext(ctx, `SELECT plan FROM users WHERE id = ?`, userID).Scan(&plan); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil, ErrNotFound
		}
		return "", nil, err
	}
	spec := PlanFor(plan)
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_keys WHERE user_id = ?`, userID).Scan(&count); err != nil {
		return "", nil, err
	}
	if count >= spec.MaxKeys {
		return "", nil, ErrTooManyKeys
	}
	plain, err := GenerateAPIKey()
	if err != nil {
		return "", nil, err
	}
	id, err := newOpaqueID("k_")
	if err != nil {
		return "", nil, err
	}
	now := time.Now()
	k := &APIKey{
		ID: id, UserID: userID, Name: name,
		KeyHash: HashAPIKey(plain), KeyPrefix: KeyPrefix(plain),
		Scopes: "", RateRPS: spec.RateRPS, RateBurst: spec.RateBurst, CreatedAt: now,
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO api_keys(id, user_id, name, key_hash, key_prefix, scopes, rate_rps, rate_burst, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.UserID, k.Name, k.KeyHash, k.KeyPrefix, k.Scopes, k.RateRPS, k.RateBurst, formatTime(now))
	if err != nil {
		return "", nil, err
	}
	return plain, k, nil
}

func scanAPIKey(row interface{ Scan(...any) error }) (*APIKey, error) {
	var k APIKey
	var allowedJSON, deniedJSON, confirmJSON, budgetJSON, secretPolicyJSON string
	var created, lastUsed, revoked sql.NullString
	if err := row.Scan(&k.ID, &k.UserID, &k.Name, &k.KeyHash, &k.KeyPrefix, &k.Scopes,
		&k.RateRPS, &k.RateBurst, &allowedJSON, &deniedJSON, &confirmJSON, &budgetJSON, &secretPolicyJSON, &created, &lastUsed, &revoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := unmarshalStringSlice(allowedJSON, &k.Policy.AllowedTools); err != nil {
		return nil, err
	}
	if err := unmarshalStringSlice(deniedJSON, &k.Policy.DeniedTools); err != nil {
		return nil, err
	}
	if err := unmarshalStringSlice(confirmJSON, &k.Policy.ConfirmRequiredTools); err != nil {
		return nil, err
	}
	if err := unmarshalKeyBudget(budgetJSON, &k.Budget); err != nil {
		return nil, err
	}
	if err := unmarshalSecretPolicy(secretPolicyJSON, &k.SecretPolicy); err != nil {
		return nil, err
	}
	t, err := parseTime(created.String)
	if err != nil {
		return nil, err
	}
	k.CreatedAt = t
	if lastUsed.Valid {
		t, err := parseTime(lastUsed.String)
		if err != nil {
			return nil, err
		}
		k.LastUsedAt = &t
	}
	if revoked.Valid {
		t, err := parseTime(revoked.String)
		if err != nil {
			return nil, err
		}
		k.RevokedAt = &t
	}
	return &k, nil
}

func unmarshalStringSlice(raw string, dst *[]string) error {
	if raw == "" || raw == "[]" {
		*dst = nil
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return err
	}
	if len(out) == 0 {
		*dst = nil
		return nil
	}
	*dst = out
	return nil
}

func marshalStringSlice(in []string) (string, error) {
	if len(in) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

const apiKeySelectCols = `id, user_id, name, key_hash, key_prefix, scopes, rate_rps, rate_burst, allowed_tools, denied_tools, confirm_required_tools, budget_json, secret_policy_json, created_at, last_used_at, revoked_at`

func (s *SQLiteStore) KeysForUser(ctx context.Context, userID string) ([]*APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+apiKeySelectCols+`
		 FROM api_keys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UserByKeyHash(ctx context.Context, keyHash string) (*User, *APIKey, error) {
	k, err := scanAPIKey(s.db.QueryRowContext(ctx,
		`SELECT `+apiKeySelectCols+`
		 FROM api_keys WHERE key_hash = ?`, keyHash))
	if err != nil {
		return nil, nil, err
	}
	u, err := s.UserByID(ctx, k.UserID)
	if err != nil {
		return nil, nil, err
	}
	return u, k, nil
}

func (s *SQLiteStore) RevokeAPIKey(ctx context.Context, userID, keyID string) error {
	k, err := scanAPIKey(s.db.QueryRowContext(ctx,
		`SELECT `+apiKeySelectCols+`
		 FROM api_keys WHERE id = ? AND user_id = ?`, keyID, userID))
	if err != nil {
		return err
	}
	if k.Revoked() {
		return ErrAlreadyRevoked
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE api_keys SET revoked_at = ? WHERE id = ?`, formatTime(time.Now()), keyID)
	return err
}

func (s *SQLiteStore) TouchKey(ctx context.Context, keyID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET last_used_at = ?
		 WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)`,
		formatTime(at), keyID, formatTime(at.Add(-keyTouchGap)))
	return err
}

func (s *SQLiteStore) CreateServer(ctx context.Context, userID string, srv *Server) (*Server, error) {
	if srv.Name == "" || srv.URL == "" {
		return nil, errServerNameURLRequired
	}
	var plan string
	if err := s.db.QueryRowContext(ctx, `SELECT plan FROM users WHERE id = ?`, userID).Scan(&plan); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	spec := PlanFor(plan)
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE user_id = ?`, userID).Scan(&count); err != nil {
		return nil, err
	}
	if count >= spec.MaxServers {
		return nil, ErrTooManyServers
	}
	tokenEnc, err := Encrypt(s.encKey, []byte(srv.AuthToken))
	if err != nil {
		return nil, err
	}
	userEnc, err := Encrypt(s.encKey, []byte(srv.AuthUser))
	if err != nil {
		return nil, err
	}
	passEnc, err := Encrypt(s.encKey, []byte(srv.AuthPass))
	if err != nil {
		return nil, err
	}
	headers := srv.Headers
	if headers == nil {
		headers = map[string]string{}
	}
	headersJSON, err := json.Marshal(headers)
	if err != nil {
		return nil, err
	}
	filter := srv.ToolFilter
	if filter == nil {
		filter = []string{}
	}
	filterJSON, err := json.Marshal(filter)
	if err != nil {
		return nil, err
	}
	id, err := newOpaqueID("srv_")
	if err != nil {
		return nil, err
	}
	now := time.Now()
	transport := srv.Transport
	if transport == "" {
		transport = "http"
	}
	timeout := srv.TimeoutMS
	if timeout == 0 {
		timeout = 10000
	}
	out := *srv
	out.ID, out.UserID, out.Transport, out.TimeoutMS = id, userID, transport, timeout
	out.CreatedAt, out.UpdatedAt = now, now
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO servers(id, user_id, name, transport, url, auth_type, auth_token_enc, auth_user_enc, auth_pass_enc,
		 headers, timeout_ms, tool_filter, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		out.ID, out.UserID, out.Name, out.Transport, out.URL, out.AuthType,
		tokenEnc, userEnc, passEnc, string(headersJSON), out.TimeoutMS, string(filterJSON),
		formatTime(now), formatTime(now))
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicateServerName
		}
		return nil, err
	}
	return &out, nil
}

func (s *SQLiteStore) UpdateServer(ctx context.Context, userID string, srv *Server) (*Server, error) {
	if srv.Name == "" || srv.URL == "" {
		return nil, errServerNameURLRequired
	}
	var createdStr string
	err := s.db.QueryRowContext(ctx,
		`SELECT created_at FROM servers WHERE id = ? AND user_id = ?`, srv.ID, userID).Scan(&createdStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	createdAt, err := parseTime(createdStr)
	if err != nil {
		return nil, err
	}
	tokenEnc, err := Encrypt(s.encKey, []byte(srv.AuthToken))
	if err != nil {
		return nil, err
	}
	userEnc, err := Encrypt(s.encKey, []byte(srv.AuthUser))
	if err != nil {
		return nil, err
	}
	passEnc, err := Encrypt(s.encKey, []byte(srv.AuthPass))
	if err != nil {
		return nil, err
	}
	headers := srv.Headers
	if headers == nil {
		headers = map[string]string{}
	}
	headersJSON, err := json.Marshal(headers)
	if err != nil {
		return nil, err
	}
	filter := srv.ToolFilter
	if filter == nil {
		filter = []string{}
	}
	filterJSON, err := json.Marshal(filter)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	transport := srv.Transport
	if transport == "" {
		transport = "http"
	}
	timeout := srv.TimeoutMS
	if timeout == 0 {
		timeout = 10000
	}
	out := *srv
	out.UserID, out.Transport, out.TimeoutMS = userID, transport, timeout
	out.CreatedAt, out.UpdatedAt = createdAt, now
	_, err = s.db.ExecContext(ctx,
		`UPDATE servers
		 SET name = ?, transport = ?, url = ?, auth_type = ?,
		     auth_token_enc = ?, auth_user_enc = ?, auth_pass_enc = ?,
		     headers = ?, timeout_ms = ?, tool_filter = ?, updated_at = ?
		 WHERE id = ? AND user_id = ?`,
		out.Name, out.Transport, out.URL, out.AuthType,
		tokenEnc, userEnc, passEnc, string(headersJSON), out.TimeoutMS, string(filterJSON),
		formatTime(now), out.ID, userID)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, ErrDuplicateServerName
		}
		return nil, err
	}
	return &out, nil
}

func (s *SQLiteStore) scanServer(row *sql.Rows) (*Server, error) {
	var srv Server
	var tokenEnc, userEnc, passEnc []byte
	var headersJSON, filterJSON, created, updated string
	if err := row.Scan(&srv.ID, &srv.UserID, &srv.Name, &srv.Transport, &srv.URL, &srv.AuthType,
		&tokenEnc, &userEnc, &passEnc, &headersJSON, &srv.TimeoutMS, &filterJSON, &created, &updated); err != nil {
		return nil, err
	}
	token, err := Decrypt(s.encKey, tokenEnc)
	if err != nil {
		return nil, fmt.Errorf("cloud: decrypt server %s token: %w", srv.ID, err)
	}
	srv.AuthToken = string(token)
	user, err := Decrypt(s.encKey, userEnc)
	if err != nil {
		return nil, fmt.Errorf("cloud: decrypt server %s user: %w", srv.ID, err)
	}
	srv.AuthUser = string(user)
	pass, err := Decrypt(s.encKey, passEnc)
	if err != nil {
		return nil, fmt.Errorf("cloud: decrypt server %s pass: %w", srv.ID, err)
	}
	srv.AuthPass = string(pass)
	if err := json.Unmarshal([]byte(headersJSON), &srv.Headers); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(filterJSON), &srv.ToolFilter); err != nil {
		return nil, err
	}
	ct, err := parseTime(created)
	if err != nil {
		return nil, err
	}
	ut, err := parseTime(updated)
	if err != nil {
		return nil, err
	}
	srv.CreatedAt, srv.UpdatedAt = ct, ut
	return &srv, nil
}

func (s *SQLiteStore) ServersForUser(ctx context.Context, userID string) ([]*Server, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, name, transport, url, auth_type, auth_token_enc, auth_user_enc, auth_pass_enc,
		 headers, timeout_ms, tool_filter, created_at, updated_at
		 FROM servers WHERE user_id = ? ORDER BY name`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Server
	for rows.Next() {
		srv, err := s.scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

// AllServers returns every registered server across all users, with
// credentials decrypted.
func (s *SQLiteStore) AllServers(ctx context.Context) ([]*Server, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, name, transport, url, auth_type, auth_token_enc, auth_user_enc, auth_pass_enc,
		 headers, timeout_ms, tool_filter, created_at, updated_at
		 FROM servers ORDER BY user_id, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Server
	for rows.Next() {
		srv, err := s.scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, srv)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteServer(ctx context.Context, userID, serverID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM servers WHERE id = ? AND user_id = ?`, serverID, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) RecordUsage(ctx context.Context, userID, serverID string, day time.Time, calls, listCalls, errors int, totalMS int64) error {
	return s.RecordUsageDelta(ctx, userID, serverID, day, UsageDelta{
		Calls:     calls,
		ListCalls: listCalls,
		Errors:    errors,
		TotalMS:   totalMS,
	})
}

func (s *SQLiteStore) RecordUsageDelta(ctx context.Context, userID, serverID string, day time.Time, d UsageDelta) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO usage_daily(user_id, server_id, day, calls, list_calls, errors, http_5xx, total_ms)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(user_id, server_id, day) DO UPDATE SET
		   calls = calls + excluded.calls,
		   list_calls = list_calls + excluded.list_calls,
		   errors = errors + excluded.errors,
		   http_5xx = http_5xx + excluded.http_5xx,
		   total_ms = total_ms + excluded.total_ms`,
		userID, serverID, formatDay(day), d.Calls, d.ListCalls, d.Errors, d.Http5xx, d.TotalMS)
	return err
}

func (s *SQLiteStore) QuotaForUser(ctx context.Context, userID string, month time.Time) (int64, error) {
	start := time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	var total int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(calls), 0) FROM usage_daily WHERE user_id = ? AND day >= ? AND day < ?`,
		userID, formatDay(start), formatDay(end)).Scan(&total)
	return total, err
}

func (s *SQLiteStore) MonthUsageAllUsers(ctx context.Context, month time.Time) (map[string]int64, error) {
	m := month.UTC()
	start := time.Date(m.Year(), m.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, COALESCE(SUM(calls), 0)
		   FROM usage_daily
		  WHERE day >= ? AND day < ?
		  GROUP BY user_id`,
		formatDay(start), formatDay(end))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64)
	for rows.Next() {
		var userID string
		var total int64
		if err := rows.Scan(&userID, &total); err != nil {
			return nil, err
		}
		out[userID] = total
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UsageDay(ctx context.Context, userID, serverID string, day time.Time) (calls, listCalls, errors int, totalMS int64, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(calls), 0), COALESCE(SUM(list_calls), 0),
		        COALESCE(SUM(errors), 0), COALESCE(SUM(total_ms), 0)
		   FROM usage_daily WHERE user_id = ? AND server_id = ? AND day = ?`,
		userID, serverID, formatDay(day)).Scan(&calls, &listCalls, &errors, &totalMS)
	return calls, listCalls, errors, totalMS, err
}

func (s *SQLiteStore) UsageByServer(ctx context.Context, userID string, from, to time.Time) ([]UsageRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT server_id, COALESCE(SUM(calls), 0), COALESCE(SUM(list_calls), 0),
		        COALESCE(SUM(errors), 0), COALESCE(SUM(http_5xx), 0), COALESCE(SUM(total_ms), 0)
		   FROM usage_daily
		  WHERE user_id = ? AND day BETWEEN ? AND ?
		  GROUP BY server_id
		  ORDER BY server_id`,
		userID, formatDay(from), formatDay(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UsageRow
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.ServerID, &r.Calls, &r.ListCalls, &r.Errors, &r.Http5xx, &r.TotalMS); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UsageRange(ctx context.Context, userID, serverID string, from, to time.Time) ([]UsageRow, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if serverID != "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT server_id, day, calls, list_calls, errors, http_5xx, total_ms
			   FROM usage_daily
			  WHERE user_id = ? AND server_id = ? AND day BETWEEN ? AND ?
			  ORDER BY day, server_id`,
			userID, serverID, formatDay(from), formatDay(to))
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT server_id, day, calls, list_calls, errors, http_5xx, total_ms
			   FROM usage_daily
			  WHERE user_id = ? AND day BETWEEN ? AND ?
			  ORDER BY day, server_id`,
			userID, formatDay(from), formatDay(to))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UsageRow
	for rows.Next() {
		var r UsageRow
		if err := rows.Scan(&r.ServerID, &r.Day, &r.Calls, &r.ListCalls, &r.Errors, &r.Http5xx, &r.TotalMS); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) PruneUsage(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM usage_daily WHERE day < ?`, formatDay(olderThan))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) RecordKeyUsage(ctx context.Context, keyID, userID string, day time.Time, d KeyUsageDelta) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO key_usage_daily(key_id, user_id, day, calls, list_calls, errors, http_5xx, rate_limited, wrong_tenant)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(key_id, day) DO UPDATE SET
		   calls = calls + excluded.calls,
		   list_calls = list_calls + excluded.list_calls,
		   errors = errors + excluded.errors,
		   http_5xx = http_5xx + excluded.http_5xx,
		   rate_limited = rate_limited + excluded.rate_limited,
		   wrong_tenant = wrong_tenant + excluded.wrong_tenant`,
		keyID, userID, formatDay(day), d.Calls, d.ListCalls, d.Errors, d.Http5xx, d.RateLimited, d.WrongTenant)
	return err
}

func (s *SQLiteStore) KeyUsageForUser(ctx context.Context, userID string, from, to time.Time) ([]KeyUsageRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT key_id, user_id, day, calls, list_calls, errors, http_5xx, rate_limited, wrong_tenant
		   FROM key_usage_daily
		  WHERE user_id = ? AND day BETWEEN ? AND ?
		  ORDER BY day, key_id`,
		userID, formatDay(from), formatDay(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeyUsageRow
	for rows.Next() {
		var r KeyUsageRow
		if err := rows.Scan(&r.KeyID, &r.UserID, &r.Day, &r.Calls, &r.ListCalls, &r.Errors, &r.Http5xx, &r.RateLimited, &r.WrongTenant); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) KeyAbuseCandidates(ctx context.Context, day time.Time, minRateLimited, minWrongTenant int) ([]KeyUsageRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT key_id, user_id, day, calls, list_calls, errors, http_5xx, rate_limited, wrong_tenant
		   FROM key_usage_daily
		  WHERE day = ? AND (rate_limited >= ? OR wrong_tenant >= ?)
		  ORDER BY key_id`,
		formatDay(day), minRateLimited, minWrongTenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KeyUsageRow
	for rows.Next() {
		var r KeyUsageRow
		if err := rows.Scan(&r.KeyID, &r.UserID, &r.Day, &r.Calls, &r.ListCalls, &r.Errors, &r.Http5xx, &r.RateLimited, &r.WrongTenant); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) PruneKeyUsage(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM key_usage_daily WHERE day < ?`, formatDay(olderThan))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) CreateSession(ctx context.Context, userID string, expiresAt time.Time) (*Session, error) {
	id, err := newSessionToken()
	if err != nil {
		return nil, err
	}
	sess := &Session{ID: id, UserID: userID, ExpiresAt: expiresAt}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO sessions(id, user_id, expires_at) VALUES(?, ?, ?)`,
		sess.ID, sess.UserID, formatTime(expiresAt))
	if err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *SQLiteStore) SessionByID(ctx context.Context, id string) (*Session, error) {
	var sess Session
	var expires string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, expires_at FROM sessions WHERE id = ?`, id).
		Scan(&sess.ID, &sess.UserID, &expires)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t, err := parseTime(expires)
	if err != nil {
		return nil, err
	}
	sess.ExpiresAt = t
	return &sess, nil
}

func (s *SQLiteStore) DeleteSession(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func formatNullTime(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

func parseNullTime(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid {
		return nil, nil
	}
	t, err := parseTime(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func scanAlert(row interface{ Scan(...any) error }) (*Alert, error) {
	var a Alert
	var firstFired, lastSeen string
	var lastNotified, resolved, acked sql.NullString
	if err := row.Scan(
		&a.ID, &a.Scope, &a.UserID, &a.Rule, &a.Subject, &a.PeriodKey, &a.State,
		&a.Value, &a.Threshold, &a.ConsecutiveHits, &a.ConsecutiveOK,
		&firstFired, &lastSeen, &lastNotified, &resolved, &acked,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var err error
	if a.FirstFiredAt, err = parseTime(firstFired); err != nil {
		return nil, err
	}
	if a.LastSeenAt, err = parseTime(lastSeen); err != nil {
		return nil, err
	}
	if a.LastNotifiedAt, err = parseNullTime(lastNotified); err != nil {
		return nil, err
	}
	if a.ResolvedAt, err = parseNullTime(resolved); err != nil {
		return nil, err
	}
	if a.AckedAt, err = parseNullTime(acked); err != nil {
		return nil, err
	}
	return &a, nil
}

const alertSelectCols = `id, scope, user_id, rule, subject, period_key, state, value, threshold, consecutive_hits, consecutive_ok, first_fired_at, last_seen_at, last_notified_at, resolved_at, acked_at`

func (s *SQLiteStore) UpsertAlert(ctx context.Context, a *Alert) (*Alert, error) {
	if a == nil || a.Scope == "" || a.Rule == "" || a.Subject == "" || a.PeriodKey == "" || a.State == "" {
		return nil, errAlertRequiredFields
	}
	id := a.ID
	if id == "" {
		var err error
		id, err = newOpaqueID("al_")
		if err != nil {
			return nil, err
		}
	}
	firstFired, lastSeen := a.FirstFiredAt, a.LastSeenAt
	if firstFired.IsZero() && lastSeen.IsZero() {
		now := time.Now().UTC()
		firstFired, lastSeen = now, now
	} else if firstFired.IsZero() {
		firstFired = lastSeen
	} else if lastSeen.IsZero() {
		lastSeen = firstFired
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_state(
		   id, scope, user_id, rule, subject, period_key, state,
		   value, threshold, consecutive_hits, consecutive_ok,
		   first_fired_at, last_seen_at, last_notified_at, resolved_at, acked_at
		 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(rule, user_id, subject, period_key) DO UPDATE SET
		   scope = excluded.scope,
		   state = excluded.state,
		   value = excluded.value,
		   threshold = excluded.threshold,
		   consecutive_hits = excluded.consecutive_hits,
		   consecutive_ok = excluded.consecutive_ok,
		   last_seen_at = excluded.last_seen_at,
		   last_notified_at = COALESCE(excluded.last_notified_at, alert_state.last_notified_at),
		   resolved_at = COALESCE(excluded.resolved_at, alert_state.resolved_at),
		   acked_at = COALESCE(excluded.acked_at, alert_state.acked_at)`,
		id, a.Scope, a.UserID, a.Rule, a.Subject, a.PeriodKey, a.State,
		a.Value, a.Threshold, a.ConsecutiveHits, a.ConsecutiveOK,
		formatTime(firstFired), formatTime(lastSeen),
		formatNullTime(a.LastNotifiedAt), formatNullTime(a.ResolvedAt), formatNullTime(a.AckedAt))
	if err != nil {
		return nil, err
	}
	return scanAlert(s.db.QueryRowContext(ctx,
		`SELECT `+alertSelectCols+` FROM alert_state WHERE rule = ? AND user_id = ? AND subject = ? AND period_key = ?`,
		a.Rule, a.UserID, a.Subject, a.PeriodKey))
}

func (s *SQLiteStore) AlertByID(ctx context.Context, alertID string) (*Alert, error) {
	return scanAlert(s.db.QueryRowContext(ctx,
		`SELECT `+alertSelectCols+` FROM alert_state WHERE id = ?`, alertID))
}

func (s *SQLiteStore) AlertsForUser(ctx context.Context, userID string, since time.Time, stateFilter string) ([]*Alert, error) {
	q := `SELECT ` + alertSelectCols + ` FROM alert_state WHERE scope = 'tenant' AND user_id = ?`
	args := []any{userID}
	if !since.IsZero() {
		q += ` AND last_seen_at >= ?`
		args = append(args, formatTime(since))
	}
	if stateFilter != "" && stateFilter != "all" {
		q += ` AND state = ?`
		args = append(args, stateFilter)
	}
	q += ` ORDER BY first_fired_at DESC, id DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) AlertsAll(ctx context.Context, scope, state string, since time.Time, limit int) ([]*Alert, error) {
	q := `SELECT ` + alertSelectCols + ` FROM alert_state WHERE 1=1`
	var args []any
	if scope != "" && scope != "all" {
		q += ` AND scope = ?`
		args = append(args, scope)
	}
	if state != "" && state != "all" {
		q += ` AND state = ?`
		args = append(args, state)
	}
	if !since.IsZero() {
		q += ` AND last_seen_at >= ?`
		args = append(args, formatTime(since))
	}
	q += ` ORDER BY first_fired_at DESC, id DESC`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Alert
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) AckAlert(ctx context.Context, userID, alertID string, at time.Time) error {
	var acked sql.NullString
	err := s.db.QueryRowContext(ctx,
		`SELECT acked_at FROM alert_state WHERE id = ? AND user_id = ? AND scope = 'tenant'`,
		alertID, userID).Scan(&acked)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if acked.Valid {
		return ErrAlreadyAcked
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE alert_state SET acked_at = ? WHERE id = ? AND user_id = ? AND scope = 'tenant'`,
		formatTime(at), alertID, userID)
	return err
}

func (s *SQLiteStore) PruneAlerts(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM alert_state WHERE state != 'firing' AND COALESCE(resolved_at, last_seen_at) < ?`,
		formatTime(olderThan))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

const alertChannelSelectCols = `id, user_id, kind, format, url_enc, url_host, secret_enc, enabled, consecutive_failures, last_success_at, last_failure_at, created_at, updated_at`

func (s *SQLiteStore) scanAlertChannel(row interface{ Scan(...any) error }) (*AlertChannel, error) {
	var ch AlertChannel
	var urlEnc, secretEnc []byte
	var enabledInt int
	var lastSuccess, lastFailure sql.NullString
	var created, updated string
	if err := row.Scan(
		&ch.ID, &ch.UserID, &ch.Kind, &ch.Format, &urlEnc, &ch.URLHost, &secretEnc,
		&enabledInt, &ch.ConsecutiveFailures, &lastSuccess, &lastFailure, &created, &updated,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	urlPlain, err := Decrypt(s.encKey, urlEnc)
	if err != nil {
		return nil, fmt.Errorf("cloud: decrypt alert channel %s url: %w", ch.ID, err)
	}
	ch.URL = string(urlPlain)
	secretPlain, err := Decrypt(s.encKey, secretEnc)
	if err != nil {
		return nil, fmt.Errorf("cloud: decrypt alert channel %s secret: %w", ch.ID, err)
	}
	ch.Secret = string(secretPlain)
	ch.Enabled = enabledInt != 0
	if ch.LastSuccessAt, err = parseNullTime(lastSuccess); err != nil {
		return nil, err
	}
	if ch.LastFailureAt, err = parseNullTime(lastFailure); err != nil {
		return nil, err
	}
	if ch.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if ch.UpdatedAt, err = parseTime(updated); err != nil {
		return nil, err
	}
	return &ch, nil
}

func (s *SQLiteStore) AlertChannelForUser(ctx context.Context, userID string) (*AlertChannel, error) {
	return s.scanAlertChannel(s.db.QueryRowContext(ctx,
		`SELECT `+alertChannelSelectCols+` FROM alert_channels WHERE user_id = ?`, userID))
}

func (s *SQLiteStore) AlertChannelByID(ctx context.Context, channelID string) (*AlertChannel, error) {
	return s.scanAlertChannel(s.db.QueryRowContext(ctx,
		`SELECT `+alertChannelSelectCols+` FROM alert_channels WHERE id = ?`, channelID))
}

func (s *SQLiteStore) UpsertAlertChannel(ctx context.Context, ch *AlertChannel) (*AlertChannel, error) {
	if ch == nil || ch.UserID == "" || ch.URL == "" || ch.Secret == "" {
		return nil, errAlertChannelURLSecretRequired
	}
	urlEnc, err := Encrypt(s.encKey, []byte(ch.URL))
	if err != nil {
		return nil, err
	}
	secretEnc, err := Encrypt(s.encKey, []byte(ch.Secret))
	if err != nil {
		return nil, err
	}
	id := ch.ID
	if id == "" {
		id, err = newOpaqueID("ch_")
		if err != nil {
			return nil, err
		}
	}
	kind := ch.Kind
	if kind == "" {
		kind = "webhook"
	}
	format := ch.Format
	if format == "" {
		format = "json"
	}
	urlHost := ch.URLHost
	if urlHost == "" {
		urlHost = extractURLHost(ch.URL)
	}
	updatedAt := ch.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	createdAt := ch.CreatedAt
	if createdAt.IsZero() {
		createdAt = updatedAt
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO alert_channels(
		   id, user_id, kind, format, url_enc, url_host, secret_enc,
		   enabled, consecutive_failures, last_success_at, last_failure_at, created_at, updated_at
		 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET
		   kind = excluded.kind,
		   format = excluded.format,
		   url_enc = excluded.url_enc,
		   url_host = excluded.url_host,
		   secret_enc = excluded.secret_enc,
		   enabled = excluded.enabled,
		   consecutive_failures = excluded.consecutive_failures,
		   last_success_at = excluded.last_success_at,
		   last_failure_at = excluded.last_failure_at,
		   updated_at = excluded.updated_at`,
		id, ch.UserID, kind, format, urlEnc, urlHost, secretEnc,
		boolToInt(ch.Enabled), ch.ConsecutiveFailures,
		formatNullTime(ch.LastSuccessAt), formatNullTime(ch.LastFailureAt),
		formatTime(createdAt), formatTime(updatedAt))
	if err != nil {
		return nil, err
	}
	return s.AlertChannelForUser(ctx, ch.UserID)
}

func (s *SQLiteStore) DeleteAlertChannel(ctx context.Context, userID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alert_channels WHERE user_id = ?`, userID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

const alertDeliverySelectCols = `id, alert_id, channel, event, status, attempt, next_attempt_at, http_status, error_class, created_at, updated_at`

func scanAlertDelivery(row interface{ Scan(...any) error }) (*AlertDelivery, error) {
	var d AlertDelivery
	var nextAttempt, created, updated string
	var httpStatus sql.NullInt64
	var errorClass sql.NullString
	if err := row.Scan(
		&d.ID, &d.AlertID, &d.Channel, &d.Event, &d.Status, &d.Attempt,
		&nextAttempt, &httpStatus, &errorClass, &created, &updated,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var err error
	if d.NextAttemptAt, err = parseTime(nextAttempt); err != nil {
		return nil, err
	}
	if d.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if d.UpdatedAt, err = parseTime(updated); err != nil {
		return nil, err
	}
	if httpStatus.Valid {
		d.HTTPStatus = int(httpStatus.Int64)
	}
	if errorClass.Valid {
		d.ErrorClass = errorClass.String
	}
	return &d, nil
}

func (s *SQLiteStore) CreateAlertDelivery(ctx context.Context, d *AlertDelivery) (*AlertDelivery, error) {
	if d == nil || d.AlertID == "" || d.Channel == "" || d.Event == "" || d.Status == "" {
		return nil, errAlertDeliveryRequiredFields
	}
	id := d.ID
	if id == "" {
		var err error
		id, err = newOpaqueID("dl_")
		if err != nil {
			return nil, err
		}
	}
	nextAttempt := d.NextAttemptAt
	createdAt := d.CreatedAt
	updatedAt := d.UpdatedAt
	if nextAttempt.IsZero() && createdAt.IsZero() {
		now := time.Now().UTC()
		nextAttempt, createdAt = now, now
	} else if nextAttempt.IsZero() {
		nextAttempt = createdAt
	} else if createdAt.IsZero() {
		createdAt = nextAttempt
	}
	if updatedAt.IsZero() {
		updatedAt = createdAt
	}
	out := cloneAlertDelivery(d)
	out.ID = id
	out.NextAttemptAt = nextAttempt.UTC()
	out.CreatedAt = createdAt.UTC()
	out.UpdatedAt = updatedAt.UTC()

	httpStatus := sql.NullInt64{Int64: int64(out.HTTPStatus), Valid: out.HTTPStatus != 0}
	errorClass := sql.NullString{String: out.ErrorClass, Valid: out.ErrorClass != ""}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO alert_deliveries(
		   id, alert_id, channel, event, status, attempt,
		   next_attempt_at, http_status, error_class, created_at, updated_at
		 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		out.ID, out.AlertID, out.Channel, out.Event, out.Status, out.Attempt,
		formatTime(out.NextAttemptAt), httpStatus, errorClass,
		formatTime(out.CreatedAt), formatTime(out.UpdatedAt))
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *SQLiteStore) UpdateAlertDelivery(ctx context.Context, d *AlertDelivery) error {
	if d == nil || d.ID == "" {
		return ErrNotFound
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	httpStatus := sql.NullInt64{Int64: int64(d.HTTPStatus), Valid: d.HTTPStatus != 0}
	errorClass := sql.NullString{String: d.ErrorClass, Valid: d.ErrorClass != ""}
	res, err := s.db.ExecContext(ctx,
		`UPDATE alert_deliveries
		 SET status = ?, attempt = ?, next_attempt_at = ?,
		     http_status = ?, error_class = ?, updated_at = ?
		 WHERE id = ?`,
		d.Status, d.Attempt, formatTime(d.NextAttemptAt),
		httpStatus, errorClass, formatTime(updatedAt), d.ID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) DueAlertDeliveries(ctx context.Context, now time.Time, limit int) ([]*AlertDelivery, error) {
	q := `SELECT ` + alertDeliverySelectCols + ` FROM alert_deliveries WHERE status = 'pending' AND next_attempt_at <= ? ORDER BY next_attempt_at ASC, id ASC`
	args := []any{formatTime(now)}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AlertDelivery
	for rows.Next() {
		d, err := scanAlertDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) AlertDeliveriesForAlert(ctx context.Context, alertID string) ([]*AlertDelivery, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+alertDeliverySelectCols+` FROM alert_deliveries WHERE alert_id = ? ORDER BY created_at ASC, id ASC`,
		alertID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AlertDelivery
	for rows.Next() {
		d, err := scanAlertDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CountTenantDeliveriesDay(ctx context.Context, userID string, day time.Time) (int, error) {
	dayStart := formatDay(day)
	nextDay := formatDay(day.UTC().AddDate(0, 0, 1))
	var count int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*)
		 FROM alert_deliveries d
		 JOIN alert_state a ON a.id = d.alert_id
		 WHERE a.user_id = ?
		   AND d.channel != 'operator_env'
		   AND (d.attempt > 0 OR d.status IN ('delivered', 'sent', 'failed'))
		   AND d.updated_at >= ?
		   AND d.updated_at < ?`,
		userID, dayStart, nextDay).Scan(&count)
	return count, err
}

func (s *SQLiteStore) PruneAlertDeliveries(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM alert_deliveries WHERE created_at < ?`, formatTime(olderThan))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLiteStore) GetJobRun(ctx context.Context, job string) (*JobRun, error) {
	var r JobRun
	var lastRun string
	err := s.db.QueryRowContext(ctx,
		`SELECT job, last_run_at, last_result, detail FROM job_runs WHERE job = ?`, job).
		Scan(&r.Job, &lastRun, &r.LastResult, &r.Detail)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t, err := parseTime(lastRun)
	if err != nil {
		return nil, err
	}
	r.LastRunAt = t
	return &r, nil
}

func (s *SQLiteStore) UpsertJobRun(ctx context.Context, r *JobRun) error {
	if r == nil || r.Job == "" {
		return errJobRunNameRequired
	}
	lastRun := r.LastRunAt
	if lastRun.IsZero() {
		lastRun = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO job_runs(job, last_run_at, last_result, detail)
		 VALUES(?, ?, ?, ?)
		 ON CONFLICT(job) DO UPDATE SET
		   last_run_at = excluded.last_run_at,
		   last_result = excluded.last_result,
		   detail = excluded.detail`,
		r.Job, formatTime(lastRun), r.LastResult, r.Detail)
	return err
}

func (s *SQLiteStore) UpdateAPIKeyPolicy(ctx context.Context, userID, keyID string, policy ToolPolicy) (*APIKey, error) {
	norm := policy.Normalize()
	if err := norm.Validate(); err != nil {
		return nil, err
	}
	allowedJSON, err := marshalStringSlice(norm.AllowedTools)
	if err != nil {
		return nil, err
	}
	deniedJSON, err := marshalStringSlice(norm.DeniedTools)
	if err != nil {
		return nil, err
	}
	confirmJSON, err := marshalStringSlice(norm.ConfirmRequiredTools)
	if err != nil {
		return nil, err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET allowed_tools = ?, denied_tools = ?, confirm_required_tools = ?
		 WHERE id = ? AND user_id = ?`,
		allowedJSON, deniedJSON, confirmJSON, keyID, userID)
	if err != nil {
		return nil, err
	}
	if err := requireRowsAffected(res); err != nil {
		return nil, err
	}
	return scanAPIKey(s.db.QueryRowContext(ctx,
		`SELECT `+apiKeySelectCols+` FROM api_keys WHERE id = ? AND user_id = ?`, keyID, userID))
}

func (s *SQLiteStore) AppendReceipt(ctx context.Context, r *Receipt) (*Receipt, error) {
	if r == nil || r.UserID == "" || r.KeyID == "" || r.Tool == "" || r.Decision == "" {
		return nil, errReceiptRequiredFields
	}
	id, err := newOpaqueID("rcp_")
	if err != nil {
		return nil, err
	}
	ts := r.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
	}

	// Acquire the WAL write lock upfront with BEGIN IMMEDIATE so concurrent
	// cross-process writers wait via busy_timeout instead of hitting a
	// DEFERRED read->write upgrade SQLITE_BUSY error.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
		}
	}()

	var exists int
	if err := conn.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id = ?`, r.UserID).Scan(&exists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}

	var (
		seq      int64 = 1
		prevHash       = GenesisPrevHash
	)
	var lastSeq int64
	var lastHash string
	err = conn.QueryRowContext(ctx,
		`SELECT seq, hash FROM policy_receipts WHERE user_id = ? ORDER BY seq DESC LIMIT 1`,
		r.UserID).Scan(&lastSeq, &lastHash)
	if err == nil {
		seq = lastSeq + 1
		prevHash = lastHash
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	rec := &Receipt{
		ID:        id,
		Seq:       seq,
		UserID:    r.UserID,
		KeyID:     r.KeyID,
		Server:    r.Server,
		Tool:      r.Tool,
		Decision:  r.Decision,
		Rule:      r.Rule,
		Timestamp: ts,
		PrevHash:  prevHash,
	}
	rec.Hash = ComputeReceiptHash(*rec)

	if _, err := conn.ExecContext(ctx,
		`INSERT INTO policy_receipts(id, seq, user_id, key_id, server, tool, decision, rule, timestamp, prev_hash, hash)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Seq, rec.UserID, rec.KeyID, rec.Server, rec.Tool, string(rec.Decision), rec.Rule,
		formatTime(rec.Timestamp), rec.PrevHash, rec.Hash); err != nil {
		return nil, err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		return nil, err
	}
	committed = true
	return rec, nil
}

func (s *SQLiteStore) ReceiptsForUser(ctx context.Context, userID, keyID string, limit int) ([]*Receipt, error) {
	query := `SELECT id, seq, user_id, key_id, server, tool, decision, rule, timestamp, prev_hash, hash
		FROM policy_receipts WHERE user_id = ?`
	args := []any{userID}
	if keyID != "" {
		query += ` AND key_id = ?`
		args = append(args, keyID)
	}
	query += ` ORDER BY seq DESC`
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Receipt
	for rows.Next() {
		var rec Receipt
		var dec, ts string
		if err := rows.Scan(&rec.ID, &rec.Seq, &rec.UserID, &rec.KeyID, &rec.Server, &rec.Tool,
			&dec, &rec.Rule, &ts, &rec.PrevHash, &rec.Hash); err != nil {
			return nil, err
		}
		t, err := parseTime(ts)
		if err != nil {
			return nil, err
		}
		rec.Decision = PolicyDecision(dec)
		rec.Timestamp = t
		out = append(out, &rec)
	}
	return out, rows.Err()
}

func marshalKeyBudget(b KeyBudget) (string, error) {
	if b.IsEmpty() && b.DefaultToolCost == 0 && len(b.ToolCosts) == 0 {
		return "{}", nil
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func unmarshalKeyBudget(raw string, dst *KeyBudget) error {
	if raw == "" || raw == "{}" {
		*dst = KeyBudget{}
		return nil
	}
	var b KeyBudget
	if err := json.Unmarshal([]byte(raw), &b); err != nil {
		return err
	}
	if len(b.ToolCosts) == 0 {
		b.ToolCosts = nil
	}
	*dst = b
	return nil
}

func (s *SQLiteStore) UpdateAPIKeyBudget(ctx context.Context, userID, keyID string, budget KeyBudget) (*APIKey, error) {
	norm := budget.Normalize()
	if err := norm.Validate(); err != nil {
		return nil, err
	}
	budgetJSON, err := marshalKeyBudget(norm)
	if err != nil {
		return nil, err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET budget_json = ? WHERE id = ? AND user_id = ?`,
		budgetJSON, keyID, userID)
	if err != nil {
		return nil, err
	}
	if err := requireRowsAffected(res); err != nil {
		return nil, err
	}
	return scanAPIKey(s.db.QueryRowContext(ctx,
		`SELECT `+apiKeySelectCols+` FROM api_keys WHERE id = ? AND user_id = ?`, keyID, userID))
}

func marshalSecretPolicy(p SecretPolicy) (string, error) {
	if !p.IsEnabled() {
		return "{}", nil
	}
	raw, err := json.Marshal(p.Normalize())
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func unmarshalSecretPolicy(raw string, dst *SecretPolicy) error {
	if raw == "" || raw == "{}" {
		*dst = SecretPolicy{}
		return nil
	}
	var p SecretPolicy
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return err
	}
	*dst = p.Normalize()
	return nil
}

func (s *SQLiteStore) UpdateAPIKeySecretPolicy(ctx context.Context, userID, keyID string, policy SecretPolicy) (*APIKey, error) {
	norm := policy.Normalize()
	if err := norm.Validate(); err != nil {
		return nil, err
	}
	policyJSON, err := marshalSecretPolicy(norm)
	if err != nil {
		return nil, err
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE api_keys SET secret_policy_json = ? WHERE id = ? AND user_id = ?`,
		policyJSON, keyID, userID)
	if err != nil {
		return nil, err
	}
	if err := requireRowsAffected(res); err != nil {
		return nil, err
	}
	return scanAPIKey(s.db.QueryRowContext(ctx,
		`SELECT `+apiKeySelectCols+` FROM api_keys WHERE id = ? AND user_id = ?`, keyID, userID))
}

func (s *SQLiteStore) RecordKeyBudgetSpend(ctx context.Context, keyID, userID string, at time.Time, requests, costMicros int64) error {
	if keyID == "" || userID == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO key_budget_usage_daily(key_id, user_id, day, requests, cost_micros)
		 VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(key_id, day) DO UPDATE SET
		   requests = requests + excluded.requests,
		   cost_micros = cost_micros + excluded.cost_micros`,
		keyID, userID, formatDay(at), requests, costMicros)
	return err
}

func budgetMonthBounds(at time.Time) (dayStr, monthStart, nextMonthStart string) {
	u := at.UTC()
	dayStr = u.Format("2006-01-02")
	ms := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	monthStart = ms.Format("2006-01-02")
	nextMonthStart = ms.AddDate(0, 1, 0).Format("2006-01-02")
	return dayStr, monthStart, nextMonthStart
}

func (s *SQLiteStore) KeyBudgetSpend(ctx context.Context, keyID string, at time.Time) (KeySpend, error) {
	dayStr, monthStart, nextMonthStart := budgetMonthBounds(at)
	var out KeySpend
	err := s.db.QueryRowContext(ctx,
		`SELECT
			COALESCE(SUM(CASE WHEN day = ? THEN requests ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN day = ? THEN cost_micros ELSE 0 END), 0),
			COALESCE(SUM(requests), 0),
			COALESCE(SUM(cost_micros), 0)
		 FROM key_budget_usage_daily
		 WHERE key_id = ? AND day >= ? AND day < ?`,
		dayStr, dayStr, keyID, monthStart, nextMonthStart).
		Scan(&out.DayRequests, &out.DayCostMicros, &out.MonthRequests, &out.MonthCostMicros)
	if err != nil {
		return KeySpend{}, err
	}
	return out, nil
}

func (s *SQLiteStore) BudgetSpendForUser(ctx context.Context, userID string, at time.Time) (map[string]KeySpend, error) {
	dayStr, monthStart, nextMonthStart := budgetMonthBounds(at)
	rows, err := s.db.QueryContext(ctx,
		`SELECT key_id,
			COALESCE(SUM(CASE WHEN day = ? THEN requests ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN day = ? THEN cost_micros ELSE 0 END), 0),
			COALESCE(SUM(requests), 0),
			COALESCE(SUM(cost_micros), 0)
		 FROM key_budget_usage_daily
		 WHERE user_id = ? AND day >= ? AND day < ?
		 GROUP BY key_id`,
		dayStr, dayStr, userID, monthStart, nextMonthStart)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]KeySpend{}
	for rows.Next() {
		var keyID string
		var sp KeySpend
		if err := rows.Scan(&keyID, &sp.DayRequests, &sp.DayCostMicros, &sp.MonthRequests, &sp.MonthCostMicros); err != nil {
			return nil, err
		}
		out[keyID] = sp
	}
	return out, rows.Err()
}
