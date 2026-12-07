package cloud

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// runStoreSuite exercises the full Store contract against any backend.
// Every subtest gets a fresh store from open, so tests are independent.
func runStoreSuite(t *testing.T, open func(t *testing.T) Store) {
	t.Helper()
	ctx := context.Background()

	t.Run("users", func(t *testing.T) {
		s := open(t)
		u, err := s.CreateUser(ctx, 12345, "octocat", "https://example.com/a.png")
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		if !strings.HasPrefix(u.ID, "u_") || len(u.ID) != 10 {
			t.Fatalf("user ID = %q, want u_ + 8 chars", u.ID)
		}
		if u.GitHubID != 12345 || u.GitHubLogin != "octocat" || u.Plan != "free" {
			t.Fatalf("user = %+v", u)
		}
		got, err := s.UserByID(ctx, u.ID)
		if err != nil {
			t.Fatalf("UserByID: %v", err)
		}
		if got.GitHubLogin != "octocat" {
			t.Fatalf("UserByID login = %q", got.GitHubLogin)
		}
		if _, err := s.CreateUser(ctx, 12345, "other", ""); err == nil {
			t.Fatal("second user with the same github_id succeeded")
		}
		if _, err := s.UserByID(ctx, "u_doesnotexist"); err == nil {
			t.Fatal("UserByID of an unknown id succeeded")
		}
		// UpsertUser creates on first sight and updates login/avatar while
		// keeping the same opaque ID on subsequent logins.
		u2, err := s.UpsertUser(ctx, 12345, "octocat-renamed", "https://example.com/b.png")
		if err != nil {
			t.Fatalf("UpsertUser (existing): %v", err)
		}
		if u2.ID != u.ID || u2.GitHubLogin != "octocat-renamed" || u2.AvatarURL != "https://example.com/b.png" {
			t.Fatalf("UpsertUser (existing) = %+v, want ID %q with updated profile", u2, u.ID)
		}
		u3, err := s.UpsertUser(ctx, 67890, "newuser", "https://example.com/c.png")
		if err != nil {
			t.Fatalf("UpsertUser (new): %v", err)
		}
		if !strings.HasPrefix(u3.ID, "u_") || u3.ID == u.ID || u3.GitHubLogin != "newuser" {
			t.Fatalf("UpsertUser (new) = %+v", u3)
		}
	})

	t.Run("api keys", func(t *testing.T) {
		s := open(t)
		u, err := s.CreateUser(ctx, 777, "keyuser", "")
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		plain, key, err := s.CreateAPIKey(ctx, u.ID, "claude-desktop")
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		if !strings.HasPrefix(plain, "mgk_") || len(plain) != 36 {
			t.Fatalf("plaintext key = %q, want mgk_ + 32 chars", plain)
		}
		if key.KeyHash != HashAPIKey(plain) {
			t.Fatal("stored key_hash is not the SHA-256 of the plaintext key")
		}
		if key.KeyPrefix != plain[:8] {
			t.Fatalf("key_prefix = %q, want %q", key.KeyPrefix, plain[:8])
		}
		if key.LastUsedAt != nil || key.RevokedAt != nil {
			t.Fatalf("new key has last_used_at/revoked_at set: %+v", key)
		}
		owner, found, err := s.UserByKeyHash(ctx, HashAPIKey(plain))
		if err != nil {
			t.Fatalf("UserByKeyHash: %v", err)
		}
		if owner.ID != u.ID || found.ID != key.ID {
			t.Fatalf("UserByKeyHash returned user %q key %q", owner.ID, found.ID)
		}
		if _, _, err := s.UserByKeyHash(ctx, HashAPIKey("mgk_00000000000000000000000000000000")); err == nil {
			t.Fatal("UserByKeyHash of an unknown hash succeeded")
		}

		// Rotation: a new key works, the old one is revoked immediately.
		plain2, _, err := s.CreateAPIKey(ctx, u.ID, "cursor")
		if err != nil {
			t.Fatalf("CreateAPIKey (2nd): %v", err)
		}
		if err := s.RevokeAPIKey(ctx, u.ID, key.ID); err != nil {
			t.Fatalf("RevokeAPIKey: %v", err)
		}
		_, revoked, err := s.UserByKeyHash(ctx, HashAPIKey(plain))
		if err != nil {
			t.Fatalf("UserByKeyHash after revoke: %v", err)
		}
		if !revoked.Revoked() {
			t.Fatal("revoked key does not report Revoked()")
		}
		if _, _, err := s.UserByKeyHash(ctx, HashAPIKey(plain2)); err != nil {
			t.Fatalf("UserByKeyHash of the rotated key: %v", err)
		}
		if err := s.RevokeAPIKey(ctx, u.ID, key.ID); err == nil {
			t.Fatal("revoking an already-revoked key succeeded")
		}
		if err := s.RevokeAPIKey(ctx, u.ID, "k_doesnotexist"); err == nil {
			t.Fatal("revoking an unknown key succeeded")
		}

		// last_used_at updates on first use after a gap, not on every touch.
		now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
		_, k2, err := s.UserByKeyHash(ctx, HashAPIKey(plain2))
		if err != nil {
			t.Fatalf("UserByKeyHash: %v", err)
		}
		if err := s.TouchKey(ctx, k2.ID, now); err != nil {
			t.Fatalf("TouchKey: %v", err)
		}
		_, k2, _ = s.UserByKeyHash(ctx, HashAPIKey(plain2))
		if k2.LastUsedAt == nil || !k2.LastUsedAt.Equal(now) {
			t.Fatalf("last_used_at = %v, want %v", k2.LastUsedAt, now)
		}
		if err := s.TouchKey(ctx, k2.ID, now.Add(30*time.Minute)); err != nil {
			t.Fatalf("TouchKey: %v", err)
		}
		_, k2, _ = s.UserByKeyHash(ctx, HashAPIKey(plain2))
		if !k2.LastUsedAt.Equal(now) {
			t.Fatalf("last_used_at moved within the gap: %v", k2.LastUsedAt)
		}
		if err := s.TouchKey(ctx, k2.ID, now.Add(2*time.Hour)); err != nil {
			t.Fatalf("TouchKey: %v", err)
		}
		_, k2, _ = s.UserByKeyHash(ctx, HashAPIKey(plain2))
		if !k2.LastUsedAt.Equal(now.Add(2 * time.Hour)) {
			t.Fatalf("last_used_at = %v, want %v", k2.LastUsedAt, now.Add(2*time.Hour))
		}

		// Free tier: 3 keys per user.
		if _, _, err := s.CreateAPIKey(ctx, u.ID, "third"); err != nil {
			t.Fatalf("CreateAPIKey (3rd): %v", err)
		}
		if _, _, err := s.CreateAPIKey(ctx, u.ID, "fourth"); err == nil {
			t.Fatal("4th API key succeeded, want ErrTooManyKeys")
		}
		// KeysForUser lists only this user's keys, including revoked state and last_used_at.
		other, _ := s.CreateUser(ctx, 778, "otherkeyuser", "")
		if _, _, err := s.CreateAPIKey(ctx, other.ID, "other-key"); err != nil {
			t.Fatalf("CreateAPIKey (other): %v", err)
		}
		keys, err := s.KeysForUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("KeysForUser: %v", err)
		}
		if len(keys) != 3 {
			t.Fatalf("KeysForUser = %d keys, want 3", len(keys))
		}
		revokedCount := 0
		for _, k := range keys {
			if k.UserID != u.ID {
				t.Fatalf("KeysForUser leaked key for %q", k.UserID)
			}
			if k.Revoked() {
				revokedCount++
			}
		}
		if revokedCount != 1 {
			t.Fatalf("KeysForUser revokedCount = %d, want 1", revokedCount)
		}
	})

	t.Run("servers", func(t *testing.T) {
		s := open(t)
		u, _ := s.CreateUser(ctx, 888, "srvuser", "")
		v, _ := s.CreateUser(ctx, 889, "srvuser2", "")
		srv := &Server{
			Name:       "github",
			Transport:  "http",
			URL:        "https://api.example.com/mcp",
			AuthType:   "bearer",
			AuthToken:  "SECRET-TOKEN-XYZ",
			TimeoutMS:  5000,
			Headers:    map[string]string{"X-Test": "1"},
			ToolFilter: []string{"search", "read"},
		}
		created, err := s.CreateServer(ctx, u.ID, srv)
		if err != nil {
			t.Fatalf("CreateServer: %v", err)
		}
		if !strings.HasPrefix(created.ID, "srv_") {
			t.Fatalf("server ID = %q, want srv_ prefix", created.ID)
		}
		list, err := s.ServersForUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("ServersForUser: %v", err)
		}
		if len(list) != 1 {
			t.Fatalf("ServersForUser = %d servers, want 1", len(list))
		}
		got := list[0]
		if got.AuthToken != "SECRET-TOKEN-XYZ" || got.URL != "https://api.example.com/mcp" {
			t.Fatalf("server round trip = %+v", got)
		}
		if got.Headers["X-Test"] != "1" || len(got.ToolFilter) != 2 {
			t.Fatalf("headers/tool filter round trip = %+v", got)
		}
		// Same name for the same user collides; for another user it does not.
		if _, err := s.CreateServer(ctx, u.ID, &Server{Name: "github", URL: "https://other.example.com/"}); err == nil {
			t.Fatal("duplicate server name for the same user succeeded")
		}
		if _, err := s.CreateServer(ctx, v.ID, &Server{Name: "github", URL: "https://other.example.com/"}); err != nil {
			t.Fatalf("same server name for another user: %v", err)
		}
		// Free tier: 5 servers per user.
		for i := 0; i < 4; i++ {
			name := "extra" + string(rune('a'+i))
			if _, err := s.CreateServer(ctx, u.ID, &Server{Name: name, URL: "https://example.com/"}); err != nil {
				t.Fatalf("CreateServer %q: %v", name, err)
			}
		}
		if _, err := s.CreateServer(ctx, u.ID, &Server{Name: "sixth", URL: "https://example.com/"}); err == nil {
			t.Fatal("6th server succeeded, want ErrTooManyServers")
		}
		if err := s.DeleteServer(ctx, u.ID, created.ID); err != nil {
			t.Fatalf("DeleteServer: %v", err)
		}
		list, _ = s.ServersForUser(ctx, u.ID)
		if len(list) != 4 {
			t.Fatalf("ServersForUser after delete = %d, want 4", len(list))
		}
		if err := s.DeleteServer(ctx, u.ID, "srv_doesnotexist"); err == nil {
			t.Fatal("DeleteServer of an unknown id succeeded")
		}
		// UpdateServer preserves ID, encrypts new credentials, and enforces ownership/uniqueness.
		list, _ = s.ServersForUser(ctx, u.ID)
		target := list[0]
		updated, err := s.UpdateServer(ctx, u.ID, &Server{
			ID:         target.ID,
			Name:       "renamed",
			URL:        "https://updated.example.com/mcp",
			AuthType:   "bearer",
			AuthToken:  "UPDATED-TOKEN",
			TimeoutMS:  15000,
			Headers:    map[string]string{"X-New": "2"},
			ToolFilter: []string{"only_this"},
		})
		if err != nil {
			t.Fatalf("UpdateServer: %v", err)
		}
		if updated.ID != target.ID || updated.Name != "renamed" || updated.URL != "https://updated.example.com/mcp" {
			t.Fatalf("UpdateServer = %+v", updated)
		}
		// Wrong owner or unknown ID returns ErrNotFound.
		if _, err := s.UpdateServer(ctx, v.ID, &Server{ID: target.ID, Name: "hijack", URL: "https://example.com/"}); err != ErrNotFound {
			t.Fatalf("UpdateServer wrong owner = %v, want ErrNotFound", err)
		}
		// Colliding with another server's name returns ErrDuplicateServerName.
		otherName := list[1].Name
		if _, err := s.UpdateServer(ctx, u.ID, &Server{ID: target.ID, Name: otherName, URL: "https://example.com/"}); err != ErrDuplicateServerName {
			t.Fatalf("UpdateServer duplicate name = %v, want ErrDuplicateServerName", err)
		}
	})

	t.Run("all servers", func(t *testing.T) {
		s := open(t)
		all, err := s.AllServers(ctx)
		if err != nil {
			t.Fatalf("AllServers: %v", err)
		}
		if len(all) != 0 {
			t.Fatalf("AllServers on an empty store = %d servers, want 0", len(all))
		}
		u, _ := s.CreateUser(ctx, 1001, "alluser", "")
		v, _ := s.CreateUser(ctx, 1002, "alluser2", "")
		if _, err := s.CreateServer(ctx, u.ID, &Server{Name: "github", URL: "https://a.example.com/", AuthType: "bearer", AuthToken: "TOKEN-A"}); err != nil {
			t.Fatalf("CreateServer: %v", err)
		}
		if _, err := s.CreateServer(ctx, u.ID, &Server{Name: "docs", URL: "https://b.example.com/"}); err != nil {
			t.Fatalf("CreateServer: %v", err)
		}
		if _, err := s.CreateServer(ctx, v.ID, &Server{Name: "github", URL: "https://c.example.com/"}); err != nil {
			t.Fatalf("CreateServer: %v", err)
		}
		all, err = s.AllServers(ctx)
		if err != nil {
			t.Fatalf("AllServers: %v", err)
		}
		if len(all) != 3 {
			t.Fatalf("AllServers = %d servers, want 3", len(all))
		}
		seen := map[string]string{}
		for _, srv := range all {
			seen[srv.UserID+"/"+srv.Name] = srv.AuthToken
		}
		if seen[u.ID+"/github"] != "TOKEN-A" {
			t.Fatal("AllServers did not return the first user's server with its credential decrypted")
		}
		if _, ok := seen[u.ID+"/docs"]; !ok {
			t.Fatal("AllServers missed the first user's second server")
		}
		if _, ok := seen[v.ID+"/github"]; !ok {
			t.Fatal("AllServers missed the second user's server")
		}
	})

	t.Run("usage and quota", func(t *testing.T) {
		s := open(t)
		u, _ := s.CreateUser(ctx, 999, "usageuser", "")
		srv, _ := s.CreateServer(ctx, u.ID, &Server{Name: "demo", URL: "https://example.com/"})
		dec5 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
		dec6 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		nov15 := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
		// Flush produces exact usage_daily rows: two flushes aggregate.
		if err := s.RecordUsage(ctx, u.ID, srv.ID, dec5, 5, 2, 1, 120); err != nil {
			t.Fatalf("RecordUsage: %v", err)
		}
		if err := s.RecordUsage(ctx, u.ID, srv.ID, dec5, 3, 1, 2, 80); err != nil {
			t.Fatalf("RecordUsage: %v", err)
		}
		dec := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		calls, err := s.QuotaForUser(ctx, u.ID, dec)
		if err != nil {
			t.Fatalf("QuotaForUser: %v", err)
		}
		if calls != 8 {
			t.Fatalf("December quota = %d calls, want 8 (tools/list excluded)", calls)
		}
		// UsageDay reads the exact row back: calls, list calls,
		// errors, and total ms aggregate across flushes.
		gotCalls, gotLists, gotErrs, gotMS, err := s.UsageDay(ctx, u.ID, srv.ID, dec5)
		if err != nil {
			t.Fatalf("UsageDay: %v", err)
		}
		if gotCalls != 8 || gotLists != 3 || gotErrs != 3 || gotMS != 200 {
			t.Fatalf("UsageDay(dec5) = (%d, %d, %d, %d), want (8, 3, 3, 200)",
				gotCalls, gotLists, gotErrs, gotMS)
		}
		// A day with no rows reads back as zeros, not an error.
		gotCalls, gotLists, gotErrs, gotMS, err = s.UsageDay(ctx, u.ID, srv.ID, dec6)
		if err != nil {
			t.Fatalf("UsageDay(empty day): %v", err)
		}
		if gotCalls != 0 || gotLists != 0 || gotErrs != 0 || gotMS != 0 {
			t.Fatalf("UsageDay(dec6) = (%d, %d, %d, %d), want zeros",
				gotCalls, gotLists, gotErrs, gotMS)
		}
		// Month rollover resets the counter.
		if err := s.RecordUsage(ctx, u.ID, srv.ID, nov15, 100, 0, 0, 0); err != nil {
			t.Fatalf("RecordUsage: %v", err)
		}
		calls, _ = s.QuotaForUser(ctx, u.ID, dec)
		if calls != 8 {
			t.Fatalf("December quota after November usage = %d, want 8", calls)
		}
		nov := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
		calls, _ = s.QuotaForUser(ctx, u.ID, nov)
		if calls != 100 {
			t.Fatalf("November quota = %d, want 100", calls)
		}
		_ = dec6
		// 90-day retention: old rows are pruned, recent rows stay.
		old := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
		if err := s.RecordUsage(ctx, u.ID, srv.ID, old, 7, 0, 0, 0); err != nil {
			t.Fatalf("RecordUsage: %v", err)
		}
		cutoff := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
		n, err := s.PruneUsage(ctx, cutoff)
		if err != nil {
			t.Fatalf("PruneUsage: %v", err)
		}
		if n != 1 {
			t.Fatalf("PruneUsage deleted %d rows, want 1", n)
		}
		calls, _ = s.QuotaForUser(ctx, u.ID, dec)
		if calls != 8 {
			t.Fatalf("December quota after prune = %d, want 8", calls)
		}
	})

	t.Run("sessions", func(t *testing.T) {
		s := open(t)
		u, _ := s.CreateUser(ctx, 111, "sessuser", "")
		exp := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
		sess, err := s.CreateSession(ctx, u.ID, exp)
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		if sess.ID == "" {
			t.Fatal("session ID is empty")
		}
		got, err := s.SessionByID(ctx, sess.ID)
		if err != nil {
			t.Fatalf("SessionByID: %v", err)
		}
		if got.UserID != u.ID || !got.ExpiresAt.Equal(exp) {
			t.Fatalf("session = %+v", got)
		}
		if _, err := s.SessionByID(ctx, "doesnotexist"); err == nil {
			t.Fatal("SessionByID of an unknown id succeeded")
		}
		if err := s.DeleteSession(ctx, sess.ID); err != nil {
			t.Fatalf("DeleteSession: %v", err)
		}
		if _, err := s.SessionByID(ctx, sess.ID); err == nil {
			t.Fatal("SessionByID after delete succeeded")
		}
	})
}

func TestStoreConformance(t *testing.T) {
	encKey := testEncKey(t)
	t.Run("sqlite", func(t *testing.T) {
		runStoreSuite(t, func(t *testing.T) Store {
			path := filepath.Join(t.TempDir(), "cloud.db")
			s, err := Open(path, encKey)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		})
	})
	t.Run("mem", func(t *testing.T) {
		runStoreSuite(t, func(t *testing.T) Store {
			return NewMemStore(encKey)
		})
	})
}

// TestPlaintextNeverInDBFile is the spec §7 key-handling bullet: the
// plaintext key and backend tokens must appear nowhere in the database
// file (main file or WAL sidecar); only the SHA-256 hash is stored.
func TestPlaintextNeverInDBFile(t *testing.T) {
	ctx := context.Background()
	encKey := testEncKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "cloud.db")
	s, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	u, err := s.CreateUser(ctx, 4242, "filecheck", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	plain, _, err := s.CreateAPIKey(ctx, u.ID, "k")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	token := "SECRET-BACKEND-TOKEN-987654321"
	if _, err := s.CreateServer(ctx, u.ID, &Server{
		Name: "svc", URL: "https://example.com/", AuthType: "bearer", AuthToken: token,
	}); err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	var blob []byte
	for _, name := range []string{"cloud.db", "cloud.db-wal"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("ReadFile %s: %v", name, err)
		}
		blob = append(blob, b...)
	}
	if strings.Contains(string(blob), plain) {
		t.Fatal("plaintext API key appears in the database file")
	}
	if strings.Contains(string(blob), token) {
		t.Fatal("plaintext backend token appears in the database file")
	}
	if !strings.Contains(string(blob), HashAPIKey(plain)) {
		t.Fatal("SHA-256 key hash not found in the database file")
	}
}

func TestOpenRejectsBadEncryptionKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cloud.db")
	if _, err := Open(path, make([]byte, 16)); err == nil {
		t.Fatal("Open with a 16-byte encryption key succeeded")
	}
	if _, err := Open(path, nil); err == nil {
		t.Fatal("Open with a nil encryption key succeeded")
	}
}

func TestOpenPersistsAcrossReopen(t *testing.T) {
	ctx := context.Background()
	encKey := testEncKey(t)
	path := filepath.Join(t.TempDir(), "cloud.db")
	s, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	u, err := s.CreateUser(ctx, 31337, "persist", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer func() { _ = s2.Close() }()
	got, err := s2.UserByID(ctx, u.ID)
	if err != nil {
		t.Fatalf("UserByID after reopen: %v", err)
	}
	if got.GitHubLogin != "persist" {
		t.Fatalf("UserByID after reopen = %+v", got)
	}
}
