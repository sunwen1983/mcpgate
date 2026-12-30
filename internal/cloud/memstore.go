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
	mu              sync.Mutex
	encKey          []byte
	users           map[string]*User
	byGitHub        map[int64]string
	keys            map[string]*APIKey
	byHash          map[string]string
	servers         map[string]*Server
	usage           map[usageKey]*usageRow
	keyUsage        map[keyUsageKey]*keyUsageRow
	sessions        map[string]*Session
	alerts          map[string]*Alert
	alertByKey      map[alertNaturalKey]string
	alertChannels   map[string]*AlertChannel // keyed by channel ID (URL and Secret stored as ciphertext)
	channelByUser   map[string]string        // userID -> channel ID
	alertDeliveries map[string]*AlertDelivery
	jobRuns         map[string]*JobRun
	receipts        map[string][]*Receipt // userID -> append-only receipts in seq ASC order
	budgetSpend     map[keyUsageKey]*budgetSpendRow
}

type alertNaturalKey struct {
	rule, userID, subject, periodKey string
}

type usageKey struct {
	userID, serverID, day string
}

type usageRow struct {
	calls, listCalls, errors, http5xx int
	totalMS                           int64
}

type keyUsageKey struct {
	keyID, day string
}

type keyUsageRow struct {
	userID                                                      string
	calls, listCalls, errors, http5xx, rateLimited, wrongTenant int
}

type budgetSpendRow struct {
	userID     string
	requests   int64
	costMicros int64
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
		encKey:          encKey,
		users:           map[string]*User{},
		byGitHub:        map[int64]string{},
		keys:            map[string]*APIKey{},
		byHash:          map[string]string{},
		servers:         map[string]*Server{},
		usage:           map[usageKey]*usageRow{},
		keyUsage:        map[keyUsageKey]*keyUsageRow{},
		sessions:        map[string]*Session{},
		alerts:          map[string]*Alert{},
		alertByKey:      map[alertNaturalKey]string{},
		alertChannels:   map[string]*AlertChannel{},
		channelByUser:   map[string]string{},
		alertDeliveries: map[string]*AlertDelivery{},
		jobRuns:         map[string]*JobRun{},
		receipts:        map[string][]*Receipt{},
		budgetSpend:     map[keyUsageKey]*budgetSpendRow{},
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
	cp := *u
	return &cp, nil
}

func (m *MemStore) UserByStripeCustomerID(ctx context.Context, customerID string) (*User, error) {
	if customerID == "" {
		return nil, ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.StripeCustomerID == customerID {
			cp := *u
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemStore) UpdateUserPlan(ctx context.Context, userID, plan string) error {
	if !ValidPlan(plan) {
		return ErrInvalidPlan
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.Plan = plan
	return nil
}

func (m *MemStore) SetUserStripeCustomerID(ctx context.Context, userID, customerID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.StripeCustomerID = customerID
	return nil
}

func (m *MemStore) SetUserStripeSubscription(ctx context.Context, userID, customerID, subscriptionID, plan string) error {
	if !ValidPlan(plan) {
		return ErrInvalidPlan
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return ErrNotFound
	}
	u.Plan = plan
	if customerID != "" {
		u.StripeCustomerID = customerID
	}
	u.StripeSubscriptionID = subscriptionID
	return nil
}

func (m *MemStore) AllUsers(ctx context.Context) ([]*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*User, 0, len(m.users))
	for _, u := range m.users {
		cp := *u
		cp.CreatedAt = u.CreatedAt.UTC()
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

func (m *MemStore) CreateAPIKey(ctx context.Context, userID, name string) (string, *APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return "", nil, ErrNotFound
	}
	spec := PlanFor(u.Plan)
	count := 0
	for _, k := range m.keys {
		if k.UserID == userID {
			count++
		}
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
	k := &APIKey{
		ID: id, UserID: userID, Name: name,
		KeyHash: HashAPIKey(plain), KeyPrefix: KeyPrefix(plain),
		Scopes: "", RateRPS: spec.RateRPS, RateBurst: spec.RateBurst, CreatedAt: time.Now(),
	}
	m.keys[id] = k
	m.byHash[k.KeyHash] = id
	return plain, k, nil
}

func cloneAPIKey(k *APIKey) *APIKey {
	if k == nil {
		return nil
	}
	cp := *k
	cp.Policy = cloneToolPolicy(k.Policy)
	cp.Budget = cloneKeyBudget(k.Budget)
	cp.LastUsedAt = cloneTimePtr(k.LastUsedAt)
	cp.RevokedAt = cloneTimePtr(k.RevokedAt)
	return &cp
}

func (m *MemStore) KeysForUser(ctx context.Context, userID string) ([]*APIKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*APIKey
	for _, k := range m.keys {
		if k.UserID != userID {
			continue
		}
		out = append(out, cloneAPIKey(k))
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
	ucp := *u
	return &ucp, cloneAPIKey(m.keys[id]), nil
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
	u, ok := m.users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	spec := PlanFor(u.Plan)
	count := 0
	for _, s := range m.servers {
		if s.UserID == userID {
			count++
			if s.Name == srv.Name {
				return nil, ErrDuplicateServerName
			}
		}
	}
	if count >= spec.MaxServers {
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
	return m.RecordUsageDelta(ctx, userID, serverID, day, UsageDelta{
		Calls:     calls,
		ListCalls: listCalls,
		Errors:    errors,
		TotalMS:   totalMS,
	})
}

func (m *MemStore) RecordUsageDelta(ctx context.Context, userID, serverID string, day time.Time, d UsageDelta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := usageKey{userID, serverID, formatDay(day)}
	row, ok := m.usage[k]
	if !ok {
		row = &usageRow{}
		m.usage[k] = row
	}
	row.calls += d.Calls
	row.listCalls += d.ListCalls
	row.errors += d.Errors
	row.http5xx += d.Http5xx
	row.totalMS += d.TotalMS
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

func (m *MemStore) MonthUsageAllUsers(ctx context.Context, month time.Time) (map[string]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	mu := month.UTC()
	start := formatDay(time.Date(mu.Year(), mu.Month(), 1, 0, 0, 0, 0, time.UTC))
	end := formatDay(time.Date(mu.Year(), mu.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1, 0))
	out := make(map[string]int64)
	for k, row := range m.usage {
		if k.day >= start && k.day < end {
			out[k.userID] += int64(row.calls)
		}
	}
	return out, nil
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

func (m *MemStore) UsageByServer(ctx context.Context, userID string, from, to time.Time) ([]UsageRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fromDay := formatDay(from)
	toDay := formatDay(to)
	byServer := map[string]*UsageRow{}
	for k, row := range m.usage {
		if k.userID != userID || k.day < fromDay || k.day > toDay {
			continue
		}
		agg, ok := byServer[k.serverID]
		if !ok {
			agg = &UsageRow{ServerID: k.serverID}
			byServer[k.serverID] = agg
		}
		agg.Calls += row.calls
		agg.ListCalls += row.listCalls
		agg.Errors += row.errors
		agg.Http5xx += row.http5xx
		agg.TotalMS += row.totalMS
	}
	out := make([]UsageRow, 0, len(byServer))
	for _, r := range byServer {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ServerID < out[j].ServerID
	})
	return out, nil
}

func (m *MemStore) UsageRange(ctx context.Context, userID, serverID string, from, to time.Time) ([]UsageRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fromDay := formatDay(from)
	toDay := formatDay(to)
	var out []UsageRow
	for k, row := range m.usage {
		if k.userID != userID || k.day < fromDay || k.day > toDay {
			continue
		}
		if serverID != "" && k.serverID != serverID {
			continue
		}
		out = append(out, UsageRow{
			ServerID:  k.serverID,
			Day:       k.day,
			Calls:     row.calls,
			ListCalls: row.listCalls,
			Errors:    row.errors,
			Http5xx:   row.http5xx,
			TotalMS:   row.totalMS,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		return out[i].ServerID < out[j].ServerID
	})
	return out, nil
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

func (m *MemStore) RecordKeyUsage(ctx context.Context, keyID, userID string, day time.Time, d KeyUsageDelta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := keyUsageKey{keyID: keyID, day: formatDay(day)}
	row, ok := m.keyUsage[k]
	if !ok {
		row = &keyUsageRow{userID: userID}
		m.keyUsage[k] = row
	}
	row.calls += d.Calls
	row.listCalls += d.ListCalls
	row.errors += d.Errors
	row.http5xx += d.Http5xx
	row.rateLimited += d.RateLimited
	row.wrongTenant += d.WrongTenant
	return nil
}

func (m *MemStore) KeyUsageForUser(ctx context.Context, userID string, from, to time.Time) ([]KeyUsageRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fromDay := formatDay(from)
	toDay := formatDay(to)
	var out []KeyUsageRow
	for k, row := range m.keyUsage {
		if row.userID != userID || k.day < fromDay || k.day > toDay {
			continue
		}
		out = append(out, KeyUsageRow{
			KeyID:       k.keyID,
			UserID:      row.userID,
			Day:         k.day,
			Calls:       row.calls,
			ListCalls:   row.listCalls,
			Errors:      row.errors,
			Http5xx:     row.http5xx,
			RateLimited: row.rateLimited,
			WrongTenant: row.wrongTenant,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Day != out[j].Day {
			return out[i].Day < out[j].Day
		}
		return out[i].KeyID < out[j].KeyID
	})
	return out, nil
}

func (m *MemStore) KeyAbuseCandidates(ctx context.Context, day time.Time, minRateLimited, minWrongTenant int) ([]KeyUsageRow, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	targetDay := formatDay(day)
	var out []KeyUsageRow
	for k, row := range m.keyUsage {
		if k.day != targetDay {
			continue
		}
		if row.rateLimited >= minRateLimited || row.wrongTenant >= minWrongTenant {
			out = append(out, KeyUsageRow{
				KeyID:       k.keyID,
				UserID:      row.userID,
				Day:         k.day,
				Calls:       row.calls,
				ListCalls:   row.listCalls,
				Errors:      row.errors,
				Http5xx:     row.http5xx,
				RateLimited: row.rateLimited,
				WrongTenant: row.wrongTenant,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].KeyID < out[j].KeyID
	})
	return out, nil
}

func (m *MemStore) PruneKeyUsage(ctx context.Context, olderThan time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := formatDay(olderThan)
	var n int64
	for k := range m.keyUsage {
		if k.day < cutoff {
			delete(m.keyUsage, k)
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

func (m *MemStore) UpsertAlert(ctx context.Context, a *Alert) (*Alert, error) {
	if a == nil || a.Scope == "" || a.Rule == "" || a.Subject == "" || a.PeriodKey == "" || a.State == "" {
		return nil, errAlertRequiredFields
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	firstFired, lastSeen := a.FirstFiredAt, a.LastSeenAt
	if firstFired.IsZero() && lastSeen.IsZero() {
		now := time.Now().UTC()
		firstFired, lastSeen = now, now
	} else if firstFired.IsZero() {
		firstFired = lastSeen
	} else if lastSeen.IsZero() {
		lastSeen = firstFired
	}

	nk := alertNaturalKey{rule: a.Rule, userID: a.UserID, subject: a.Subject, periodKey: a.PeriodKey}
	if existingID, ok := m.alertByKey[nk]; ok {
		ex := m.alerts[existingID]
		ex.Scope = a.Scope
		ex.State = a.State
		ex.Value = a.Value
		ex.Threshold = a.Threshold
		ex.ConsecutiveHits = a.ConsecutiveHits
		ex.ConsecutiveOK = a.ConsecutiveOK
		ex.LastSeenAt = lastSeen.UTC()
		if a.LastNotifiedAt != nil {
			ex.LastNotifiedAt = cloneTimePtr(a.LastNotifiedAt)
		}
		if a.ResolvedAt != nil {
			ex.ResolvedAt = cloneTimePtr(a.ResolvedAt)
		}
		if a.AckedAt != nil {
			ex.AckedAt = cloneTimePtr(a.AckedAt)
		}
		return cloneAlert(ex), nil
	}

	id := a.ID
	if id == "" {
		var err error
		id, err = newOpaqueID("al_")
		if err != nil {
			return nil, err
		}
	}
	stored := cloneAlert(a)
	stored.ID = id
	stored.FirstFiredAt = firstFired.UTC()
	stored.LastSeenAt = lastSeen.UTC()
	m.alerts[id] = stored
	m.alertByKey[nk] = id
	return cloneAlert(stored), nil
}

func (m *MemStore) AlertByID(ctx context.Context, alertID string) (*Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.alerts[alertID]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneAlert(a), nil
}

func sortAlertsNewestFirst(list []*Alert) {
	sort.Slice(list, func(i, j int) bool {
		if !list[i].FirstFiredAt.Equal(list[j].FirstFiredAt) {
			return list[i].FirstFiredAt.After(list[j].FirstFiredAt)
		}
		return list[i].ID > list[j].ID
	})
}

func (m *MemStore) AlertsForUser(ctx context.Context, userID string, since time.Time, stateFilter string) ([]*Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Alert
	for _, a := range m.alerts {
		if a.Scope != "tenant" || a.UserID != userID {
			continue
		}
		if !since.IsZero() && a.LastSeenAt.Before(since.UTC()) {
			continue
		}
		if stateFilter != "" && stateFilter != "all" && a.State != stateFilter {
			continue
		}
		out = append(out, cloneAlert(a))
	}
	sortAlertsNewestFirst(out)
	return out, nil
}

func (m *MemStore) AlertsAll(ctx context.Context, scope, state string, since time.Time, limit int) ([]*Alert, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Alert
	for _, a := range m.alerts {
		if scope != "" && scope != "all" && a.Scope != scope {
			continue
		}
		if state != "" && state != "all" && a.State != state {
			continue
		}
		if !since.IsZero() && a.LastSeenAt.Before(since.UTC()) {
			continue
		}
		out = append(out, cloneAlert(a))
	}
	sortAlertsNewestFirst(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) AckAlert(ctx context.Context, userID, alertID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.alerts[alertID]
	if !ok || a.Scope != "tenant" || a.UserID != userID {
		return ErrNotFound
	}
	if a.AckedAt != nil {
		return ErrAlreadyAcked
	}
	t := at.UTC()
	a.AckedAt = &t
	return nil
}

func (m *MemStore) PruneAlerts(ctx context.Context, olderThan time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := olderThan.UTC()
	var n int64
	for id, a := range m.alerts {
		if a.State == "firing" {
			continue
		}
		ref := a.LastSeenAt
		if a.ResolvedAt != nil {
			ref = *a.ResolvedAt
		}
		if ref.Before(cutoff) {
			delete(m.alerts, id)
			delete(m.alertByKey, alertNaturalKey{
				rule: a.Rule, userID: a.UserID, subject: a.Subject, periodKey: a.PeriodKey,
			})
			n++
		}
	}
	return n, nil
}

func (m *MemStore) decryptAlertChannel(stored *AlertChannel) (*AlertChannel, error) {
	out := cloneAlertChannel(stored)
	urlPlain, err := Decrypt(m.encKey, []byte(stored.URL))
	if err != nil {
		return nil, err
	}
	out.URL = string(urlPlain)
	secretPlain, err := Decrypt(m.encKey, []byte(stored.Secret))
	if err != nil {
		return nil, err
	}
	out.Secret = string(secretPlain)
	return out, nil
}

func (m *MemStore) AlertChannelForUser(ctx context.Context, userID string) (*AlertChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.channelByUser[userID]
	if !ok {
		return nil, ErrNotFound
	}
	stored, ok := m.alertChannels[id]
	if !ok {
		return nil, ErrNotFound
	}
	return m.decryptAlertChannel(stored)
}

func (m *MemStore) AlertChannelByID(ctx context.Context, channelID string) (*AlertChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	stored, ok := m.alertChannels[channelID]
	if !ok {
		return nil, ErrNotFound
	}
	return m.decryptAlertChannel(stored)
}

func (m *MemStore) UpsertAlertChannel(ctx context.Context, ch *AlertChannel) (*AlertChannel, error) {
	if ch == nil || ch.UserID == "" || ch.URL == "" || ch.Secret == "" {
		return nil, errAlertChannelURLSecretRequired
	}
	urlEnc, err := Encrypt(m.encKey, []byte(ch.URL))
	if err != nil {
		return nil, err
	}
	secretEnc, err := Encrypt(m.encKey, []byte(ch.Secret))
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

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
	} else {
		updatedAt = updatedAt.UTC()
	}

	var id string
	var createdAt time.Time
	if existingID, ok := m.channelByUser[ch.UserID]; ok {
		existing := m.alertChannels[existingID]
		id = existing.ID
		createdAt = existing.CreatedAt
	} else {
		id = ch.ID
		if id == "" {
			id, err = newOpaqueID("ch_")
			if err != nil {
				return nil, err
			}
		}
		createdAt = ch.CreatedAt
		if createdAt.IsZero() {
			createdAt = updatedAt
		} else {
			createdAt = createdAt.UTC()
		}
	}

	out := &AlertChannel{
		ID:                  id,
		UserID:              ch.UserID,
		Kind:                kind,
		Format:              format,
		URL:                 ch.URL,
		URLHost:             urlHost,
		Secret:              ch.Secret,
		Enabled:             ch.Enabled,
		ConsecutiveFailures: ch.ConsecutiveFailures,
		LastSuccessAt:       cloneTimePtr(ch.LastSuccessAt),
		LastFailureAt:       cloneTimePtr(ch.LastFailureAt),
		CreatedAt:           createdAt,
		UpdatedAt:           updatedAt,
	}
	stored := cloneAlertChannel(out)
	stored.URL = string(urlEnc)
	stored.Secret = string(secretEnc)
	m.alertChannels[id] = stored
	m.channelByUser[ch.UserID] = id
	return out, nil
}

func (m *MemStore) DeleteAlertChannel(ctx context.Context, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, ok := m.channelByUser[userID]
	if !ok {
		return ErrNotFound
	}
	delete(m.channelByUser, userID)
	delete(m.alertChannels, id)
	return nil
}

func (m *MemStore) CreateAlertDelivery(ctx context.Context, d *AlertDelivery) (*AlertDelivery, error) {
	if d == nil || d.AlertID == "" || d.Channel == "" || d.Event == "" || d.Status == "" {
		return nil, errAlertDeliveryRequiredFields
	}
	m.mu.Lock()
	defer m.mu.Unlock()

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

	stored := cloneAlertDelivery(d)
	stored.ID = id
	stored.NextAttemptAt = nextAttempt.UTC()
	stored.CreatedAt = createdAt.UTC()
	stored.UpdatedAt = updatedAt.UTC()
	m.alertDeliveries[id] = stored
	return cloneAlertDelivery(stored), nil
}

func (m *MemStore) UpdateAlertDelivery(ctx context.Context, d *AlertDelivery) error {
	if d == nil || d.ID == "" {
		return ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.alertDeliveries[d.ID]
	if !ok {
		return ErrNotFound
	}
	updatedAt := d.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	ex.Status = d.Status
	ex.Attempt = d.Attempt
	ex.NextAttemptAt = d.NextAttemptAt.UTC()
	ex.HTTPStatus = d.HTTPStatus
	ex.ErrorClass = d.ErrorClass
	ex.UpdatedAt = updatedAt.UTC()
	return nil
}

func (m *MemStore) DueAlertDeliveries(ctx context.Context, now time.Time, limit int) ([]*AlertDelivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := now.UTC()
	var out []*AlertDelivery
	for _, d := range m.alertDeliveries {
		if d.Status != "pending" || d.NextAttemptAt.After(cutoff) {
			continue
		}
		out = append(out, cloneAlertDelivery(d))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].NextAttemptAt.Equal(out[j].NextAttemptAt) {
			return out[i].NextAttemptAt.Before(out[j].NextAttemptAt)
		}
		return out[i].ID < out[j].ID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *MemStore) AlertDeliveriesForAlert(ctx context.Context, alertID string) ([]*AlertDelivery, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*AlertDelivery
	for _, d := range m.alertDeliveries {
		if d.AlertID != alertID {
			continue
		}
		out = append(out, cloneAlertDelivery(d))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemStore) CountTenantDeliveriesDay(ctx context.Context, userID string, day time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	targetDay := formatDay(day)
	count := 0
	for _, d := range m.alertDeliveries {
		if d.Channel == "operator_env" {
			continue
		}
		if d.Attempt <= 0 && d.Status != "delivered" && d.Status != "sent" && d.Status != "failed" {
			continue
		}
		if formatDay(d.UpdatedAt) != targetDay {
			continue
		}
		a, ok := m.alerts[d.AlertID]
		if !ok || a.UserID != userID {
			continue
		}
		count++
	}
	return count, nil
}

func (m *MemStore) PruneAlertDeliveries(ctx context.Context, olderThan time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := olderThan.UTC()
	var n int64
	for id, d := range m.alertDeliveries {
		if d.CreatedAt.Before(cutoff) {
			delete(m.alertDeliveries, id)
			n++
		}
	}
	return n, nil
}

func (m *MemStore) GetJobRun(ctx context.Context, job string) (*JobRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.jobRuns[job]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneJobRun(r), nil
}

func (m *MemStore) UpsertJobRun(ctx context.Context, r *JobRun) error {
	if r == nil || r.Job == "" {
		return errJobRunNameRequired
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := cloneJobRun(r)
	if cp.LastRunAt.IsZero() {
		cp.LastRunAt = time.Now().UTC()
	}
	m.jobRuns[r.Job] = cp
	return nil
}

func (m *MemStore) UpdateAPIKeyPolicy(ctx context.Context, userID, keyID string, policy ToolPolicy) (*APIKey, error) {
	norm := policy.Normalize()
	if err := norm.Validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok || k.UserID != userID {
		return nil, ErrNotFound
	}
	k.Policy = cloneToolPolicy(norm)
	return cloneAPIKey(k), nil
}

func (m *MemStore) AppendReceipt(ctx context.Context, r *Receipt) (*Receipt, error) {
	if r == nil || r.UserID == "" || r.KeyID == "" || r.Tool == "" || r.Decision == "" {
		return nil, errReceiptRequiredFields
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[r.UserID]; !ok {
		return nil, ErrNotFound
	}
	id, err := newOpaqueID("rcp_")
	if err != nil {
		return nil, err
	}
	chain := m.receipts[r.UserID]
	seq := int64(1)
	prevHash := GenesisPrevHash
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		seq = last.Seq + 1
		prevHash = last.Hash
	}
	ts := r.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	} else {
		ts = ts.UTC()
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
	m.receipts[r.UserID] = append(chain, rec)
	return cloneReceipt(rec), nil
}

func (m *MemStore) ReceiptsForUser(ctx context.Context, userID, keyID string, limit int) ([]*Receipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	chain := m.receipts[userID]
	var out []*Receipt
	for i := len(chain) - 1; i >= 0; i-- {
		r := chain[i]
		if keyID != "" && r.KeyID != keyID {
			continue
		}
		out = append(out, cloneReceipt(r))
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (m *MemStore) UpdateAPIKeyBudget(ctx context.Context, userID, keyID string, budget KeyBudget) (*APIKey, error) {
	norm := budget.Normalize()
	if err := norm.Validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok || k.UserID != userID {
		return nil, ErrNotFound
	}
	k.Budget = cloneKeyBudget(norm)
	return cloneAPIKey(k), nil
}

func (m *MemStore) UpdateAPIKeySecretPolicy(ctx context.Context, userID, keyID string, policy SecretPolicy) (*APIKey, error) {
	norm := policy.Normalize()
	if err := norm.Validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok || k.UserID != userID {
		return nil, ErrNotFound
	}
	k.SecretPolicy = norm
	return cloneAPIKey(k), nil
}

func (m *MemStore) RecordKeyBudgetSpend(ctx context.Context, keyID, userID string, at time.Time, requests, costMicros int64) error {
	if keyID == "" || userID == "" {
		return nil
	}
	day := formatDay(at)
	m.mu.Lock()
	defer m.mu.Unlock()
	kk := keyUsageKey{keyID: keyID, day: day}
	row, ok := m.budgetSpend[kk]
	if !ok {
		row = &budgetSpendRow{userID: userID}
		m.budgetSpend[kk] = row
	}
	row.requests += requests
	row.costMicros += costMicros
	return nil
}

func (m *MemStore) KeyBudgetSpend(ctx context.Context, keyID string, at time.Time) (KeySpend, error) {
	dayStr := formatDay(at)
	monthPrefix := dayStr[:7] + "-"
	m.mu.Lock()
	defer m.mu.Unlock()
	var out KeySpend
	for kk, row := range m.budgetSpend {
		if kk.keyID != keyID {
			continue
		}
		if len(kk.day) >= 8 && kk.day[:8] == monthPrefix {
			out.MonthRequests += row.requests
			out.MonthCostMicros += row.costMicros
		}
		if kk.day == dayStr {
			out.DayRequests += row.requests
			out.DayCostMicros += row.costMicros
		}
	}
	return out, nil
}

func (m *MemStore) BudgetSpendForUser(ctx context.Context, userID string, at time.Time) (map[string]KeySpend, error) {
	dayStr := formatDay(at)
	monthPrefix := dayStr[:7] + "-"
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]KeySpend{}
	for kk, row := range m.budgetSpend {
		if row.userID != userID {
			continue
		}
		if len(kk.day) >= 8 && kk.day[:8] == monthPrefix {
			sp := out[kk.keyID]
			sp.MonthRequests += row.requests
			sp.MonthCostMicros += row.costMicros
			if kk.day == dayStr {
				sp.DayRequests += row.requests
				sp.DayCostMicros += row.costMicros
			}
			out[kk.keyID] = sp
		}
	}
	return out, nil
}
