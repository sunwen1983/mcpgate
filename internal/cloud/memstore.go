package cloud

import (
	"context"
	"sort"
	"sync"
	"time"
)

// MemStore is the in-memory fake Store for gateway tests. It mirrors
// SQLiteStore semantics exactly (limits, uniqueness, revoke and
// touch-gap rules, usage aggregation, month quota, retention) so a
// test passing against the fake predicts the SQLite behavior. The
// gateway must never import SQLite in its request-path tests; it
// programs against Store and uses this fake.
type MemStore struct {
	mu       sync.Mutex
	encKey   []byte
	users    map[string]*User
	byGitHub map[int64]string
	keys     map[string]*APIKey
	byHash   map[string]string
	servers  map[string]*Server
	usage    map[usageKey]*usageRow
	sessions map[string]*Session
}

type usageKey struct {
	userID, serverID, day string
}

type usageRow struct {
	calls, listCalls, errors int
	totalMS                  int64
}

var _ Store = (*MemStore)(nil)

// NewMemStore returns an in-memory Store. encKey must be 32 bytes; it
// encrypts backend credentials the same way SQLiteStore does, so a
// token passed through the fake never sits plaintext in memory either
// (the test can still read it back decrypted via ServersForUser).
func NewMemStore(encKey []byte) *MemStore {
	if len(encKey) != EncKeyLength {
		panic("cloud: mem store encryption key must be 32 bytes")
	}
	return &MemStore{
		encKey:   encKey,
		users:    map[string]*User{},
		byGitHub: map[int64]string{},
		keys:     map[string]*APIKey{},
		byHash:   map[string]string{},
		servers:  map[string]*Server{},
		usage:    map[usageKey]*usageRow{},
		sessions: map[string]*Session{},
	}
}

func (m *MemStore) Close() error { return nil }

func (m *MemStore) CreateUser(ctx context.Context, githubID int64, login, avatarURL string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.byGitHub[githubID]; ok {
		return nil, ErrDuplicateGitHubUser
	}
	id, err := newOpaqueID("u_")
	if err != nil {
		return nil, err
	}
	u := &User{ID: id, GitHubID: githubID, GitHubLogin: login, AvatarURL: avatarURL, Plan: "free", CreatedAt: time.Now()}
	m.users[id] = u
	m.byGitHub[githubID] = id
	return u, nil
}

func (m *MemStore) UpsertUser(ctx context.Context, githubID int64, login, avatarURL string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id, ok := m.byGitHub[githubID]; ok {
		u := m.users[id]
		u.GitHubLogin = login
		u.AvatarURL = avatarURL
		cp := *u
		return &cp, nil
	}
	id, err := newOpaqueID("u_")
	if err != nil {
		return nil, err
	}
	u := &User{ID: id, GitHubID: githubID, GitHubLogin: login, AvatarURL: avatarURL, Plan: "free", CreatedAt: time.Now()}
	m.users[id] = u
	m.byGitHub[githubID] = id
	cp := *u
	return &cp, nil
}

func (m *MemStore) UserByID(ctx context.Context, id string) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	return u, nil
}

func (m *MemStore) CreateAPIKey(ctx context.Context, userID, name string) (string, *APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for _, k := range m.keys {
		if k.UserID == userID {
			count++
		}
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
	k := &APIKey{
		ID: id, UserID: userID, Name: name,
		KeyHash: HashAPIKey(plain), KeyPrefix: KeyPrefix(plain),
		Scopes: "", RateRPS: 10, RateBurst: 20, CreatedAt: time.Now(),
	}
	m.keys[id] = k
	m.byHash[k.KeyHash] = id
	return plain, k, nil
}

func (m *MemStore) KeysForUser(ctx context.Context, userID string) ([]*APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*APIKey
	for _, k := range m.keys {
		if k.UserID != userID {
			continue
		}
		cp := *k
		if k.LastUsedAt != nil {
			t := *k.LastUsedAt
			cp.LastUsedAt = &t
		}
		if k.RevokedAt != nil {
			t := *k.RevokedAt
			cp.RevokedAt = &t
		}
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemStore) UserByKeyHash(ctx context.Context, keyHash string) (*User, *APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.byHash[keyHash]
	if !ok {
		return nil, nil, ErrNotFound
	}
	u, ok := m.users[m.keys[id].UserID]
	if !ok {
		return nil, nil, ErrNotFound
	}
	return u, m.keys[id], nil
}

func (m *MemStore) RevokeAPIKey(ctx context.Context, userID, keyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok || k.UserID != userID {
		return ErrNotFound
	}
	if k.Revoked() {
		return ErrAlreadyRevoked
	}
	now := time.Now()
	k.RevokedAt = &now
	return nil
}

func (m *MemStore) TouchKey(ctx context.Context, keyID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok {
		return ErrNotFound
	}
	if k.LastUsedAt == nil || !k.LastUsedAt.After(at.Add(-keyTouchGap)) {
		t := at
		k.LastUsedAt = &t
	}
	return nil
}

func cloneServer(srv *Server) *Server {
	out := *srv
	if srv.Headers != nil {
		out.Headers = make(map[string]string, len(srv.Headers))
		for k, v := range srv.Headers {
			out.Headers[k] = v
		}
	}
	if srv.ToolFilter != nil {
		out.ToolFilter = append([]string(nil), srv.ToolFilter...)
	}
	return &out
}

func (m *MemStore) CreateServer(ctx context.Context, userID string, srv *Server) (*Server, error) {
	if srv.Name == "" || srv.URL == "" {
		return nil, errServerNameURLRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	count := 0
	for _, s := range m.servers {
		if s.UserID == userID {
			count++
			if s.Name == srv.Name {
				return nil, ErrDuplicateServerName
			}
		}
	}
	if count >= MaxServersPerUser {
		return nil, ErrTooManyServers
	}
	// Encrypt at rest exactly like SQLiteStore: the map holds the
	// ciphertext; ServersForUser decrypts on read.
	tokenEnc, err := Encrypt(m.encKey, []byte(srv.AuthToken))
	if err != nil {
		return nil, err
	}
	userEnc, err := Encrypt(m.encKey, []byte(srv.AuthUser))
	if err != nil {
		return nil, err
	}
	passEnc, err := Encrypt(m.encKey, []byte(srv.AuthPass))
	if err != nil {
		return nil, err
	}
	id, err := newOpaqueID("srv_")
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := cloneServer(srv)
	out.ID, out.UserID = id, userID
	if out.Transport == "" {
		out.Transport = "http"
	}
	if out.TimeoutMS == 0 {
		out.TimeoutMS = 10000
	}
	out.CreatedAt, out.UpdatedAt = now, now
	stored := cloneServer(out)
	stored.AuthToken = string(tokenEnc)
	stored.AuthUser = string(userEnc)
	stored.AuthPass = string(passEnc)
	m.servers[id] = stored
	return out, nil
}

func (m *MemStore) UpdateServer(ctx context.Context, userID string, srv *Server) (*Server, error) {
	if srv.Name == "" || srv.URL == "" {
		return nil, errServerNameURLRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.servers[srv.ID]
	if !ok || existing.UserID != userID {
		return nil, ErrNotFound
	}
	for id, s := range m.servers {
		if id != srv.ID && s.UserID == userID && s.Name == srv.Name {
			return nil, ErrDuplicateServerName
		}
	}
	tokenEnc, err := Encrypt(m.encKey, []byte(srv.AuthToken))
	if err != nil {
		return nil, err
	}
	userEnc, err := Encrypt(m.encKey, []byte(srv.AuthUser))
	if err != nil {
		return nil, err
	}
	passEnc, err := Encrypt(m.encKey, []byte(srv.AuthPass))
	if err != nil {
		return nil, err
	}
	out := cloneServer(srv)
	out.ID, out.UserID = existing.ID, userID
	if out.Transport == "" {
		out.Transport = "http"
	}
	if out.TimeoutMS == 0 {
		out.TimeoutMS = 10000
	}
	out.CreatedAt = existing.CreatedAt
	out.UpdatedAt = time.Now()
	stored := cloneServer(out)
	stored.AuthToken = string(tokenEnc)
	stored.AuthUser = string(userEnc)
	stored.AuthPass = string(passEnc)
	m.servers[existing.ID] = stored
	return out, nil
}

func (m *MemStore) ServersForUser(ctx context.Context, userID string) ([]*Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Server
	for _, s := range m.servers {
		if s.UserID != userID {
			continue
		}
		d := cloneServer(s)
		token, err := Decrypt(m.encKey, []byte(s.AuthToken))
		if err != nil {
			return nil, err
		}
		d.AuthToken = string(token)
		user, err := Decrypt(m.encKey, []byte(s.AuthUser))
		if err != nil {
			return nil, err
		}
		d.AuthUser = string(user)
		pass, err := Decrypt(m.encKey, []byte(s.AuthPass))
		if err != nil {
			return nil, err
		}
		d.AuthPass = string(pass)
		out = append(out, d)
	}
	return out, nil
}

// AllServers returns every registered server across all users, with
// credentials decrypted.
func (m *MemStore) AllServers(ctx context.Context) ([]*Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Server
	for _, s := range m.servers {
		d := cloneServer(s)
		token, err := Decrypt(m.encKey, []byte(s.AuthToken))
		if err != nil {
			return nil, err
		}
		d.AuthToken = string(token)
		user, err := Decrypt(m.encKey, []byte(s.AuthUser))
		if err != nil {
			return nil, err
		}
		d.AuthUser = string(user)
		pass, err := Decrypt(m.encKey, []byte(s.AuthPass))
		if err != nil {
			return nil, err
		}
		d.AuthPass = string(pass)
		out = append(out, d)
	}
	return out, nil
}

func (m *MemStore) DeleteServer(ctx context.Context, userID, serverID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.servers[serverID]
	if !ok || s.UserID != userID {
		return ErrNotFound
	}
	delete(m.servers, serverID)
	return nil
}

func (m *MemStore) RecordUsage(ctx context.Context, userID, serverID string, day time.Time, calls, listCalls, errors int, totalMS int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := usageKey{userID, serverID, formatDay(day)}
	row, ok := m.usage[k]
	if !ok {
		row = &usageRow{}
		m.usage[k] = row
	}
	row.calls += calls
	row.listCalls += listCalls
	row.errors += errors
	row.totalMS += totalMS
	return nil
}

func (m *MemStore) QuotaForUser(ctx context.Context, userID string, month time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	start := time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	var total int64
	for k, row := range m.usage {
		if k.userID != userID {
			continue
		}
		d, err := time.Parse("2006-01-02", k.day)
		if err != nil {
			return 0, err
		}
		if !d.Before(start) && d.Before(end) {
			total += int64(row.calls)
		}
	}
	return total, nil
}

func (m *MemStore) UsageDay(ctx context.Context, userID, serverID string, day time.Time) (calls, listCalls, errors int, totalMS int64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.usage[usageKey{userID, serverID, formatDay(day)}]
	if !ok {
		return 0, 0, 0, 0, nil
	}
	return row.calls, row.listCalls, row.errors, row.totalMS, nil
}

func (m *MemStore) PruneUsage(ctx context.Context, olderThan time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := formatDay(olderThan)
	var n int64
	for k := range m.usage {
		if k.day < cutoff {
			delete(m.usage, k)
			n++
		}
	}
	return n, nil
}

func (m *MemStore) CreateSession(ctx context.Context, userID string, expiresAt time.Time) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := newSessionToken()
	if err != nil {
		return nil, err
	}
	sess := &Session{ID: id, UserID: userID, ExpiresAt: expiresAt}
	m.sessions[id] = sess
	return sess, nil
}

func (m *MemStore) SessionByID(ctx context.Context, id string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}
	return sess, nil
}

func (m *MemStore) DeleteSession(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sessions[id]; !ok {
		return ErrNotFound
	}
	delete(m.sessions, id)
	return nil
}
