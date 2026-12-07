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
		plan TEXT NOT NULL DEFAULT 'free'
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
	return s, nil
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
	if err := row.Scan(&u.ID, &u.GitHubID, &u.GitHubLogin, &u.AvatarURL, &created, &u.Plan); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t, err := parseTime(created)
	if err != nil {
		return nil, err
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
		id, githubID, login, avatarURL, formatTime(now), "free")
	if err != nil {
		return nil, err
	}
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, github_id, github_login, avatar_url, created_at, plan FROM users WHERE github_id = ?`, githubID))
}

func (s *SQLiteStore) UserByID(ctx context.Context, id string) (*User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT id, github_id, github_login, avatar_url, created_at, plan FROM users WHERE id = ?`, id))
}

func (s *SQLiteStore) CreateAPIKey(ctx context.Context, userID, name string) (string, *APIKey, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_keys WHERE user_id = ?`, userID).Scan(&count); err != nil {
		return "", nil, err
	}
	if count >= MaxKeysPerUser {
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
		Scopes: "", RateRPS: 10, RateBurst: 20, CreatedAt: now,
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
	var created, lastUsed, revoked sql.NullString
	if err := row.Scan(&k.ID, &k.UserID, &k.Name, &k.KeyHash, &k.KeyPrefix, &k.Scopes,
		&k.RateRPS, &k.RateBurst, &created, &lastUsed, &revoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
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

func (s *SQLiteStore) KeysForUser(ctx context.Context, userID string) ([]*APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, name, key_hash, key_prefix, scopes, rate_rps, rate_burst, created_at, last_used_at, revoked_at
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
		`SELECT id, user_id, name, key_hash, key_prefix, scopes, rate_rps, rate_burst, created_at, last_used_at, revoked_at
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
		`SELECT id, user_id, name, key_hash, key_prefix, scopes, rate_rps, rate_burst, created_at, last_used_at, revoked_at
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
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE user_id = ?`, userID).Scan(&count); err != nil {
		return nil, err
	}
	if count >= MaxServersPerUser {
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
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO usage_daily(user_id, server_id, day, calls, list_calls, errors, total_ms)
		 VALUES(?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(user_id, server_id, day) DO UPDATE SET
		   calls = calls + excluded.calls,
		   list_calls = list_calls + excluded.list_calls,
		   errors = errors + excluded.errors,
		   total_ms = total_ms + excluded.total_ms`,
		userID, serverID, formatDay(day), calls, listCalls, errors, totalMS)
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

func (s *SQLiteStore) UsageDay(ctx context.Context, userID, serverID string, day time.Time) (calls, listCalls, errors int, totalMS int64, err error) {
	err = s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(calls), 0), COALESCE(SUM(list_calls), 0),
		        COALESCE(SUM(errors), 0), COALESCE(SUM(total_ms), 0)
		   FROM usage_daily WHERE user_id = ? AND server_id = ? AND day = ?`,
		userID, serverID, formatDay(day)).Scan(&calls, &listCalls, &errors, &totalMS)
	return calls, listCalls, errors, totalMS, err
}

func (s *SQLiteStore) PruneUsage(ctx context.Context, olderThan time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM usage_daily WHERE day < ?`, formatDay(olderThan))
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
