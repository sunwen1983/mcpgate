package cloud

import (
	"context"
	"database/sql"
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

	t.Run("all users", func(t *testing.T) {
		s := open(t)
		empty, err := s.AllUsers(ctx)
		if err != nil {
			t.Fatalf("AllUsers(empty): %v", err)
		}
		if len(empty) != 0 {
			t.Fatalf("AllUsers(empty) len = %d, want 0", len(empty))
		}

		u1, err := s.CreateUser(ctx, 1001, "alice", "https://example.com/a.png")
		if err != nil {
			t.Fatalf("CreateUser(u1): %v", err)
		}
		u2, err := s.CreateUser(ctx, 1002, "bob", "https://example.com/b.png")
		if err != nil {
			t.Fatalf("CreateUser(u2): %v", err)
		}
		u3, err := s.UpsertUser(ctx, 1003, "carol", "")
		if err != nil {
			t.Fatalf("UpsertUser(u3): %v", err)
		}

		got, err := s.AllUsers(ctx)
		if err != nil {
			t.Fatalf("AllUsers: %v", err)
		}
		if len(got) != 3 {
			t.Fatalf("AllUsers len = %d, want 3", len(got))
		}
		byID := make(map[string]*User, len(got))
		for _, u := range got {
			byID[u.ID] = u
		}
		for _, want := range []*User{u1, u2, u3} {
			g, ok := byID[want.ID]
			if !ok {
				t.Fatalf("AllUsers missing user %q", want.ID)
			}
			if g.GitHubID != want.GitHubID || g.GitHubLogin != want.GitHubLogin || g.AvatarURL != want.AvatarURL || g.Plan != "free" {
				t.Fatalf("AllUsers[%q] = %+v, want %+v", want.ID, g, want)
			}
			if g.CreatedAt.IsZero() {
				t.Fatalf("AllUsers[%q].CreatedAt is zero", want.ID)
			}
		}
		// Mutating returned structs must not affect stored state.
		got[0].GitHubLogin = "mutated"
		gotAgain, err := s.AllUsers(ctx)
		if err != nil {
			t.Fatalf("AllUsers(again): %v", err)
		}
		for _, u := range gotAgain {
			if u.GitHubLogin == "mutated" {
				t.Fatalf("mutating AllUsers slice leaked into store: %+v", u)
			}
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

	t.Run("month usage all users", func(t *testing.T) {
		s := open(t)
		dec := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

		// Empty store returns empty non-nil map.
		got, err := s.MonthUsageAllUsers(ctx, dec)
		if err != nil {
			t.Fatalf("MonthUsageAllUsers(empty): %v", err)
		}
		if got == nil || len(got) != 0 {
			t.Fatalf("MonthUsageAllUsers(empty) = %#v, want empty non-nil map", got)
		}

		u1, err := s.CreateUser(ctx, 2101, "month-a", "")
		if err != nil {
			t.Fatalf("CreateUser u1: %v", err)
		}
		u2, err := s.CreateUser(ctx, 2102, "month-b", "")
		if err != nil {
			t.Fatalf("CreateUser u2: %v", err)
		}
		u3, err := s.CreateUser(ctx, 2103, "month-c", "")
		if err != nil {
			t.Fatalf("CreateUser u3: %v", err)
		}

		srv1a, _ := s.CreateServer(ctx, u1.ID, &Server{Name: "s1", URL: "https://a.example.com/"})
		srv1b, _ := s.CreateServer(ctx, u1.ID, &Server{Name: "s2", URL: "https://b.example.com/"})
		srv2a, _ := s.CreateServer(ctx, u2.ID, &Server{Name: "s1", URL: "https://c.example.com/"})
		srv3a, _ := s.CreateServer(ctx, u3.ID, &Server{Name: "s1", URL: "https://d.example.com/"})

		nov30 := time.Date(2026, 11, 30, 23, 59, 0, 0, time.UTC)
		dec1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		dec31 := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
		jan1 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

		// u1: two servers across Dec 1 and Dec 31, plus excluded Nov 30 and Jan 1, plus list_calls (excluded from calls).
		_ = s.RecordUsage(ctx, u1.ID, srv1a.ID, nov30, 500, 10, 0, 0)
		_ = s.RecordUsage(ctx, u1.ID, srv1a.ID, dec1, 3000, 99, 1, 100)
		_ = s.RecordUsage(ctx, u1.ID, srv1b.ID, dec31, 5000, 42, 0, 200)
		_ = s.RecordUsage(ctx, u1.ID, srv1a.ID, jan1, 700, 5, 0, 0)

		// u2: one server in Dec.
		_ = s.RecordUsage(ctx, u2.ID, srv2a.ID, dec1, 1234, 50, 0, 50)

		// u3: only Nov usage, no Dec usage (must be absent from Dec map).
		_ = s.RecordUsage(ctx, u3.ID, srv3a.ID, nov30, 9000, 0, 0, 0)

		got, err = s.MonthUsageAllUsers(ctx, dec)
		if err != nil {
			t.Fatalf("MonthUsageAllUsers(dec): %v", err)
		}
		if len(got) != 2 {
			t.Fatalf("MonthUsageAllUsers(dec) len = %d (%v), want 2", len(got), got)
		}
		if got[u1.ID] != 8000 {
			t.Fatalf("MonthUsageAllUsers(dec)[u1] = %d, want 8000", got[u1.ID])
		}
		if got[u2.ID] != 1234 {
			t.Fatalf("MonthUsageAllUsers(dec)[u2] = %d, want 1234", got[u2.ID])
		}
		if _, ok := got[u3.ID]; ok {
			t.Fatalf("MonthUsageAllUsers(dec) unexpectedly included u3: %v", got)
		}

		// Non-UTC timezone input near month boundary still resolves using UTC month.
		nonUTC := time.Date(2026, 12, 31, 20, 0, 0, 0, time.FixedZone("UTC-5", -5*3600)) // 2027-01-01T01:00:00Z
		gotJan, err := s.MonthUsageAllUsers(ctx, nonUTC)
		if err != nil {
			t.Fatalf("MonthUsageAllUsers(jan): %v", err)
		}
		if len(gotJan) != 1 || gotJan[u1.ID] != 700 {
			t.Fatalf("MonthUsageAllUsers(jan via non-UTC) = %v, want {%s: 700}", gotJan, u1.ID)
		}
	})

	t.Run("usage by server and range", func(t *testing.T) {
		s := open(t)
		u1, err := s.CreateUser(ctx, 2001, "usage-a", "")
		if err != nil {
			t.Fatalf("CreateUser u1: %v", err)
		}
		u2, err := s.CreateUser(ctx, 2002, "usage-b", "")
		if err != nil {
			t.Fatalf("CreateUser u2: %v", err)
		}
		srvA, err := s.CreateServer(ctx, u1.ID, &Server{Name: "alpha", URL: "https://a.example.com/"})
		if err != nil {
			t.Fatalf("CreateServer srvA: %v", err)
		}
		srvB, err := s.CreateServer(ctx, u1.ID, &Server{Name: "beta", URL: "https://b.example.com/"})
		if err != nil {
			t.Fatalf("CreateServer srvB: %v", err)
		}
		srvOther, err := s.CreateServer(ctx, u2.ID, &Server{Name: "alpha", URL: "https://c.example.com/"})
		if err != nil {
			t.Fatalf("CreateServer srvOther: %v", err)
		}

		nov30 := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
		dec1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		dec5 := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
		dec10 := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
		dec15 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
		dec31 := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)

		// Server A: 3 days in Dec + 1 row on Nov 30 (must be excluded from Dec).
		if err := s.RecordUsage(ctx, u1.ID, srvA.ID, nov30, 99, 9, 4, 900); err != nil {
			t.Fatalf("RecordUsage srvA nov30: %v", err)
		}
		if err := s.RecordUsage(ctx, u1.ID, srvA.ID, dec1, 10, 2, 1, 100); err != nil {
			t.Fatalf("RecordUsage srvA dec1: %v", err)
		}
		if err := s.RecordUsage(ctx, u1.ID, srvA.ID, dec5, 20, 3, 0, 250); err != nil {
			t.Fatalf("RecordUsage srvA dec5: %v", err)
		}
		if err := s.RecordUsage(ctx, u1.ID, srvA.ID, dec10, 5, 1, 2, 50); err != nil {
			t.Fatalf("RecordUsage srvA dec10: %v", err)
		}

		// Server B: 3 days in Dec.
		if err := s.RecordUsage(ctx, u1.ID, srvB.ID, dec1, 7, 0, 0, 70); err != nil {
			t.Fatalf("RecordUsage srvB dec1: %v", err)
		}
		if err := s.RecordUsage(ctx, u1.ID, srvB.ID, dec5, 8, 4, 1, 80); err != nil {
			t.Fatalf("RecordUsage srvB dec5: %v", err)
		}
		if err := s.RecordUsage(ctx, u1.ID, srvB.ID, dec15, 15, 2, 0, 150); err != nil {
			t.Fatalf("RecordUsage srvB dec15: %v", err)
		}

		// User 2: Dec usage must never leak into u1's results.
		if err := s.RecordUsage(ctx, u2.ID, srvOther.ID, dec5, 500, 50, 5, 5000); err != nil {
			t.Fatalf("RecordUsage u2: %v", err)
		}

		byServer, err := s.UsageByServer(ctx, u1.ID, dec1, dec31)
		if err != nil {
			t.Fatalf("UsageByServer: %v", err)
		}
		if len(byServer) != 2 {
			t.Fatalf("UsageByServer len = %d, want 2 (%+v)", len(byServer), byServer)
		}
		got := map[string]UsageRow{}
		for _, r := range byServer {
			got[r.ServerID] = r
		}
		wantA := UsageRow{ServerID: srvA.ID, Calls: 35, ListCalls: 6, Errors: 3, TotalMS: 400}
		if got[srvA.ID] != wantA {
			t.Fatalf("UsageByServer[srvA] = %+v, want %+v", got[srvA.ID], wantA)
		}
		wantB := UsageRow{ServerID: srvB.ID, Calls: 30, ListCalls: 6, Errors: 1, TotalMS: 300}
		if got[srvB.ID] != wantB {
			t.Fatalf("UsageByServer[srvB] = %+v, want %+v", got[srvB.ID], wantB)
		}

		// UsageRange across all servers for u1 in Dec: 6 rows, Nov 30 and u2 excluded.
		allDec, err := s.UsageRange(ctx, u1.ID, "", dec1, dec31)
		if err != nil {
			t.Fatalf("UsageRange(all): %v", err)
		}
		if len(allDec) != 6 {
			t.Fatalf("UsageRange(all) len = %d, want 6 (%+v)", len(allDec), allDec)
		}
		var sumCalls int
		for _, r := range allDec {
			if r.ServerID == srvOther.ID {
				t.Fatalf("UsageRange leaked other user's server %q", r.ServerID)
			}
			if r.Day < "2026-12-01" || r.Day > "2026-12-31" {
				t.Fatalf("UsageRange returned out-of-range day %q", r.Day)
			}
			sumCalls += r.Calls
		}
		if sumCalls != 65 {
			t.Fatalf("UsageRange(all) sumCalls = %d, want 65", sumCalls)
		}

		// UsageRange filtered to srvA: 3 rows in chronological order.
		onlyA, err := s.UsageRange(ctx, u1.ID, srvA.ID, dec1, dec31)
		if err != nil {
			t.Fatalf("UsageRange(srvA): %v", err)
		}
		if len(onlyA) != 3 {
			t.Fatalf("UsageRange(srvA) len = %d, want 3 (%+v)", len(onlyA), onlyA)
		}
		if onlyA[0].Day != "2026-12-01" || onlyA[0].Calls != 10 ||
			onlyA[1].Day != "2026-12-05" || onlyA[1].Calls != 20 ||
			onlyA[2].Day != "2026-12-10" || onlyA[2].Calls != 5 {
			t.Fatalf("UsageRange(srvA) = %+v", onlyA)
		}

		// Empty range returns no rows and no error.
		jan1 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		jan31 := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)
		emptyBySrv, err := s.UsageByServer(ctx, u1.ID, jan1, jan31)
		if err != nil || len(emptyBySrv) != 0 {
			t.Fatalf("UsageByServer(empty) = (%+v, %v), want empty nil", emptyBySrv, err)
		}
		emptyRange, err := s.UsageRange(ctx, u1.ID, "", jan1, jan31)
		if err != nil || len(emptyRange) != 0 {
			t.Fatalf("UsageRange(empty) = (%+v, %v), want empty nil", emptyRange, err)
		}
	})

	t.Run("key usage", func(t *testing.T) {
		s := open(t)
		u1, err := s.CreateUser(ctx, 3001, "keyusage-a", "")
		if err != nil {
			t.Fatalf("CreateUser u1: %v", err)
		}
		u2, err := s.CreateUser(ctx, 3002, "keyusage-b", "")
		if err != nil {
			t.Fatalf("CreateUser u2: %v", err)
		}
		_, k1, err := s.CreateAPIKey(ctx, u1.ID, "primary")
		if err != nil {
			t.Fatalf("CreateAPIKey k1: %v", err)
		}
		_, k2, err := s.CreateAPIKey(ctx, u1.ID, "secondary")
		if err != nil {
			t.Fatalf("CreateAPIKey k2: %v", err)
		}
		_, k3, err := s.CreateAPIKey(ctx, u1.ID, "tertiary")
		if err != nil {
			t.Fatalf("CreateAPIKey k3: %v", err)
		}
		_, kOther, err := s.CreateAPIKey(ctx, u2.ID, "primary")
		if err != nil {
			t.Fatalf("CreateAPIKey kOther: %v", err)
		}

		nov30 := time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC)
		dec5Morning := time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC)
		dec5Evening := time.Date(2026, 12, 5, 22, 30, 0, 0, time.UTC)
		dec6 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		dec1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		dec31 := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)

		// Acceptance 1: two RecordKeyUsage calls on the same key/day sum (upsert).
		if err := s.RecordKeyUsage(ctx, k1.ID, u1.ID, dec5Morning, KeyUsageDelta{
			Calls: 5, ListCalls: 2, Errors: 1, RateLimited: 400, WrongTenant: 3,
		}); err != nil {
			t.Fatalf("RecordKeyUsage k1 dec5 (1): %v", err)
		}
		if err := s.RecordKeyUsage(ctx, k1.ID, u1.ID, dec5Evening, KeyUsageDelta{
			Calls: 3, ListCalls: 1, Errors: 2, RateLimited: 600, WrongTenant: 0,
		}); err != nil {
			t.Fatalf("RecordKeyUsage k1 dec5 (2): %v", err)
		}
		// Different days stay separate.
		if err := s.RecordKeyUsage(ctx, k1.ID, u1.ID, dec6, KeyUsageDelta{
			Calls: 7, ListCalls: 0, Errors: 0, RateLimited: 999, WrongTenant: 9,
		}); err != nil {
			t.Fatalf("RecordKeyUsage k1 dec6: %v", err)
		}
		// Earlier day outside December range (also used for prune test).
		if err := s.RecordKeyUsage(ctx, k1.ID, u1.ID, nov30, KeyUsageDelta{
			Calls: 11, ListCalls: 1, Errors: 0, RateLimited: 5000, WrongTenant: 50,
		}); err != nil {
			t.Fatalf("RecordKeyUsage k1 nov30: %v", err)
		}
		// k2 on dec5 meets wrong_tenant threshold (10), below rate_limited.
		if err := s.RecordKeyUsage(ctx, k2.ID, u1.ID, dec5Morning, KeyUsageDelta{
			Calls: 2, ListCalls: 0, Errors: 0, RateLimited: 0, WrongTenant: 10,
		}); err != nil {
			t.Fatalf("RecordKeyUsage k2 dec5: %v", err)
		}
		// k3 on dec5 is just below both thresholds (999, 9).
		if err := s.RecordKeyUsage(ctx, k3.ID, u1.ID, dec5Morning, KeyUsageDelta{
			Calls: 4, ListCalls: 1, Errors: 0, RateLimited: 999, WrongTenant: 9,
		}); err != nil {
			t.Fatalf("RecordKeyUsage k3 dec5: %v", err)
		}
		// Another user's key on dec5 meets both thresholds; must not leak into u1's KeyUsageForUser.
		if err := s.RecordKeyUsage(ctx, kOther.ID, u2.ID, dec5Morning, KeyUsageDelta{
			Calls: 20, ListCalls: 4, Errors: 2, RateLimited: 1500, WrongTenant: 25,
		}); err != nil {
			t.Fatalf("RecordKeyUsage kOther dec5: %v", err)
		}

		rows, err := s.KeyUsageForUser(ctx, u1.ID, dec1, dec31)
		if err != nil {
			t.Fatalf("KeyUsageForUser: %v", err)
		}
		if len(rows) != 4 {
			t.Fatalf("KeyUsageForUser len = %d, want 4 (%+v)", len(rows), rows)
		}
		byKeyDay := map[string]KeyUsageRow{}
		for _, r := range rows {
			if r.UserID != u1.ID {
				t.Fatalf("KeyUsageForUser leaked user %q", r.UserID)
			}
			byKeyDay[r.KeyID+"/"+r.Day] = r
		}
		wantK1Dec5 := KeyUsageRow{
			KeyID: k1.ID, UserID: u1.ID, Day: "2026-12-05",
			Calls: 8, ListCalls: 3, Errors: 3, RateLimited: 1000, WrongTenant: 3,
		}
		if got := byKeyDay[k1.ID+"/2026-12-05"]; got != wantK1Dec5 {
			t.Fatalf("k1 dec5 = %+v, want %+v", got, wantK1Dec5)
		}
		wantK1Dec6 := KeyUsageRow{
			KeyID: k1.ID, UserID: u1.ID, Day: "2026-12-06",
			Calls: 7, ListCalls: 0, Errors: 0, RateLimited: 999, WrongTenant: 9,
		}
		if got := byKeyDay[k1.ID+"/2026-12-06"]; got != wantK1Dec6 {
			t.Fatalf("k1 dec6 = %+v, want %+v", got, wantK1Dec6)
		}

		// Empty range returns no rows and no error.
		jan1 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		jan31 := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)
		empty, err := s.KeyUsageForUser(ctx, u1.ID, jan1, jan31)
		if err != nil || len(empty) != 0 {
			t.Fatalf("KeyUsageForUser(empty) = (%+v, %v), want empty nil", empty, err)
		}

		// Acceptance 2: KeyAbuseCandidates(day, 1000, 10) returns only keys
		// meeting either threshold on that day.
		candidates, err := s.KeyAbuseCandidates(ctx, dec5Morning, 1000, 10)
		if err != nil {
			t.Fatalf("KeyAbuseCandidates(dec5): %v", err)
		}
		if len(candidates) != 3 {
			t.Fatalf("KeyAbuseCandidates(dec5) len = %d, want 3 (%+v)", len(candidates), candidates)
		}
		candByKey := map[string]KeyUsageRow{}
		for _, c := range candidates {
			candByKey[c.KeyID] = c
		}
		if _, ok := candByKey[k1.ID]; !ok {
			t.Fatalf("KeyAbuseCandidates missed k1 (rate_limited=1000): %+v", candidates)
		}
		if _, ok := candByKey[k2.ID]; !ok {
			t.Fatalf("KeyAbuseCandidates missed k2 (wrong_tenant=10): %+v", candidates)
		}
		if _, ok := candByKey[kOther.ID]; !ok {
			t.Fatalf("KeyAbuseCandidates missed kOther (both): %+v", candidates)
		}
		if _, ok := candByKey[k3.ID]; ok {
			t.Fatalf("KeyAbuseCandidates included k3 (below both thresholds): %+v", candidates)
		}
		// On dec6, k1 has (999, 9) -> no candidates.
		noneDec6, err := s.KeyAbuseCandidates(ctx, dec6, 1000, 10)
		if err != nil || len(noneDec6) != 0 {
			t.Fatalf("KeyAbuseCandidates(dec6) = (%+v, %v), want empty nil", noneDec6, err)
		}

		// Acceptance 3: PruneKeyUsage(cutoff) removes rows strictly older
		// than the cutoff and returns the count.
		// Rows currently present: nov30 (1), dec5 (4), dec6 (1).
		// Cutoff dec6 -> removes nov30 (1) + dec5 (4) = 5; dec6 (1) stays.
		pruned, err := s.PruneKeyUsage(ctx, dec6)
		if err != nil {
			t.Fatalf("PruneKeyUsage: %v", err)
		}
		if pruned != 5 {
			t.Fatalf("PruneKeyUsage(dec6) = %d, want 5", pruned)
		}
		remaining, err := s.KeyUsageForUser(ctx, u1.ID, nov30, dec31)
		if err != nil {
			t.Fatalf("KeyUsageForUser after prune: %v", err)
		}
		if len(remaining) != 1 || remaining[0].KeyID != k1.ID || remaining[0].Day != "2026-12-06" {
			t.Fatalf("remaining rows after prune = %+v, want only k1 on 2026-12-06", remaining)
		}
		prunedAgain, err := s.PruneKeyUsage(ctx, dec6)
		if err != nil {
			t.Fatalf("PruneKeyUsage (2nd): %v", err)
		}
		if prunedAgain != 0 {
			t.Fatalf("PruneKeyUsage (2nd) = %d, want 0", prunedAgain)
		}
	})

	t.Run("http 5xx usage", func(t *testing.T) {
		s := open(t)
		u, err := s.CreateUser(ctx, 4001, "five-xx", "")
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
		_, k1, err := s.CreateAPIKey(ctx, u.ID, "k1")
		if err != nil {
			t.Fatalf("CreateAPIKey: %v", err)
		}
		srv, err := s.CreateServer(ctx, u.ID, &Server{Name: "svc", URL: "https://svc.example.com/"})
		if err != nil {
			t.Fatalf("CreateServer: %v", err)
		}

		dec1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		dec2 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
		dec31 := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)

		// 502 batch: increments calls, errors, and http_5xx.
		if err := s.RecordUsageDelta(ctx, u.ID, srv.ID, dec1, UsageDelta{
			Calls: 2, Errors: 1, Http5xx: 1, TotalMS: 50,
		}); err != nil {
			t.Fatalf("RecordUsageDelta dec1 (1): %v", err)
		}
		// 503 batch: increments http_5xx ONLY (no calls, no errors, no quota).
		if err := s.RecordUsageDelta(ctx, u.ID, srv.ID, dec1, UsageDelta{
			Http5xx: 3,
		}); err != nil {
			t.Fatalf("RecordUsageDelta dec1 (2): %v", err)
		}
		// Separate day with only 503s (http_5xx > calls).
		if err := s.RecordUsageDelta(ctx, u.ID, srv.ID, dec2, UsageDelta{
			Http5xx: 2,
		}); err != nil {
			t.Fatalf("RecordUsageDelta dec2: %v", err)
		}

		// QuotaForUser counts Calls only (2), never Http5xx.
		quota, err := s.QuotaForUser(ctx, u.ID, dec1)
		if err != nil {
			t.Fatalf("QuotaForUser: %v", err)
		}
		if quota != 2 {
			t.Fatalf("QuotaForUser = %d, want 2", quota)
		}

		// UsageByServer sums Http5xx across days.
		bySrv, err := s.UsageByServer(ctx, u.ID, dec1, dec31)
		if err != nil {
			t.Fatalf("UsageByServer: %v", err)
		}
		if len(bySrv) != 1 {
			t.Fatalf("UsageByServer len = %d, want 1 (%+v)", len(bySrv), bySrv)
		}
		wantAgg := UsageRow{ServerID: srv.ID, Calls: 2, ListCalls: 0, Errors: 1, Http5xx: 6, TotalMS: 50}
		if bySrv[0] != wantAgg {
			t.Fatalf("UsageByServer[0] = %+v, want %+v", bySrv[0], wantAgg)
		}

		// UsageRange returns per-day Http5xx.
		byDay, err := s.UsageRange(ctx, u.ID, srv.ID, dec1, dec31)
		if err != nil {
			t.Fatalf("UsageRange: %v", err)
		}
		if len(byDay) != 2 {
			t.Fatalf("UsageRange len = %d, want 2 (%+v)", len(byDay), byDay)
		}
		wantDec1 := UsageRow{ServerID: srv.ID, Day: "2026-12-01", Calls: 2, Errors: 1, Http5xx: 4, TotalMS: 50}
		wantDec2 := UsageRow{ServerID: srv.ID, Day: "2026-12-02", Calls: 0, Errors: 0, Http5xx: 2, TotalMS: 0}
		if byDay[0] != wantDec1 || byDay[1] != wantDec2 {
			t.Fatalf("UsageRange = %+v, want [%+v, %+v]", byDay, wantDec1, wantDec2)
		}

		// KeyUsageDelta Http5xx sums on upsert and is returned by KeyUsageForUser & KeyAbuseCandidates.
		if err := s.RecordKeyUsage(ctx, k1.ID, u.ID, dec1, KeyUsageDelta{
			Calls: 1, Errors: 1, Http5xx: 1, RateLimited: 1000,
		}); err != nil {
			t.Fatalf("RecordKeyUsage (1): %v", err)
		}
		if err := s.RecordKeyUsage(ctx, k1.ID, u.ID, dec1, KeyUsageDelta{
			Http5xx: 2,
		}); err != nil {
			t.Fatalf("RecordKeyUsage (2): %v", err)
		}
		krows, err := s.KeyUsageForUser(ctx, u.ID, dec1, dec31)
		if err != nil {
			t.Fatalf("KeyUsageForUser: %v", err)
		}
		wantKey := KeyUsageRow{
			KeyID: k1.ID, UserID: u.ID, Day: "2026-12-01",
			Calls: 1, Errors: 1, Http5xx: 3, RateLimited: 1000,
		}
		if len(krows) != 1 || krows[0] != wantKey {
			t.Fatalf("KeyUsageForUser = %+v, want [%+v]", krows, wantKey)
		}
		cands, err := s.KeyAbuseCandidates(ctx, dec1, 1000, 10)
		if err != nil {
			t.Fatalf("KeyAbuseCandidates: %v", err)
		}
		if len(cands) != 1 || cands[0] != wantKey {
			t.Fatalf("KeyAbuseCandidates = %+v, want [%+v]", cands, wantKey)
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

	t.Run("alerts", func(t *testing.T) {
		s := open(t)
		uA, err := s.CreateUser(ctx, 5001, "alert-a", "")
		if err != nil {
			t.Fatalf("CreateUser uA: %v", err)
		}
		uB, err := s.CreateUser(ctx, 5002, "alert-b", "")
		if err != nil {
			t.Fatalf("CreateUser uB: %v", err)
		}

		t1 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
		t2 := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
		t3 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		tNotified := time.Date(2026, 12, 10, 10, 1, 0, 0, time.UTC)

		// Acceptance 1: upserting the same (rule, user_id, subject, period_key) twice yields one row.
		al1, err := s.UpsertAlert(ctx, &Alert{
			Scope:           "tenant",
			UserID:          uA.ID,
			Rule:            "quota_80",
			Subject:         uA.ID,
			PeriodKey:       "2026-12",
			State:           "firing",
			Value:           8000,
			Threshold:       8000,
			ConsecutiveHits: 1,
			FirstFiredAt:    t1,
			LastSeenAt:      t1,
			LastNotifiedAt:  &tNotified,
		})
		if err != nil {
			t.Fatalf("UpsertAlert (1): %v", err)
		}
		if !strings.HasPrefix(al1.ID, "al_") || len(al1.ID) != 11 {
			t.Fatalf("alert ID = %q, want al_ + 8 chars", al1.ID)
		}
		if !al1.FirstFiredAt.Equal(t1) || al1.LastNotifiedAt == nil || !al1.LastNotifiedAt.Equal(tNotified) {
			t.Fatalf("UpsertAlert (1) timestamps = %+v", al1)
		}

		// Second upsert with same natural key: same ID, preserved FirstFiredAt and LastNotifiedAt, updated value/LastSeenAt.
		al1Again, err := s.UpsertAlert(ctx, &Alert{
			Scope:           "tenant",
			UserID:          uA.ID,
			Rule:            "quota_80",
			Subject:         uA.ID,
			PeriodKey:       "2026-12",
			State:           "firing",
			Value:           8500,
			Threshold:       8000,
			ConsecutiveHits: 2,
			FirstFiredAt:    t2,
			LastSeenAt:      t2,
		})
		if err != nil {
			t.Fatalf("UpsertAlert (2): %v", err)
		}
		if al1Again.ID != al1.ID {
			t.Fatalf("UpsertAlert (2) created new ID %q, want %q", al1Again.ID, al1.ID)
		}
		if !al1Again.FirstFiredAt.Equal(t1) {
			t.Fatalf("UpsertAlert (2) changed FirstFiredAt to %v, want %v", al1Again.FirstFiredAt, t1)
		}
		if !al1Again.LastSeenAt.Equal(t2) || al1Again.Value != 8500 || al1Again.ConsecutiveHits != 2 {
			t.Fatalf("UpsertAlert (2) did not update fields: %+v", al1Again)
		}
		if al1Again.LastNotifiedAt == nil || !al1Again.LastNotifiedAt.Equal(tNotified) {
			t.Fatalf("UpsertAlert (2) clobbered LastNotifiedAt: %v", al1Again.LastNotifiedAt)
		}

		// AlertByID returns the alert; unknown returns ErrNotFound.
		byID, err := s.AlertByID(ctx, al1.ID)
		if err != nil {
			t.Fatalf("AlertByID: %v", err)
		}
		if byID.ID != al1.ID || byID.Value != 8500 {
			t.Fatalf("AlertByID = %+v", byID)
		}
		if _, err := s.AlertByID(ctx, "al_unknown0"); err != ErrNotFound {
			t.Fatalf("AlertByID(unknown) = %v, want ErrNotFound", err)
		}

		// Seed a resolved alert for user A in an earlier period, a tenant alert for user B,
		// an operator-global alert (user_id=""), and an operator-scope alert referencing user A (key_wrong_tenant).
		oldTime := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
		oldResolvedAt := time.Date(2026, 8, 1, 11, 0, 0, 0, time.UTC)
		alAResolved, err := s.UpsertAlert(ctx, &Alert{
			Scope:        "tenant",
			UserID:       uA.ID,
			Rule:         "backend_down",
			Subject:      "srv_a1",
			PeriodKey:    "ep1",
			State:        "resolved",
			Value:        0,
			Threshold:    1,
			FirstFiredAt: oldTime,
			LastSeenAt:   oldResolvedAt,
			ResolvedAt:   &oldResolvedAt,
		})
		if err != nil {
			t.Fatalf("UpsertAlert (A resolved): %v", err)
		}
		alASuppressed, err := s.UpsertAlert(ctx, &Alert{
			Scope:        "tenant",
			UserID:       uA.ID,
			Rule:         "quota_80",
			Subject:      uA.ID,
			PeriodKey:    "2026-08",
			State:        "suppressed",
			Value:        10000,
			Threshold:    8000,
			FirstFiredAt: oldTime,
			LastSeenAt:   oldTime,
		})
		if err != nil {
			t.Fatalf("UpsertAlert (A suppressed): %v", err)
		}
		alB, err := s.UpsertAlert(ctx, &Alert{
			Scope:        "tenant",
			UserID:       uB.ID,
			Rule:         "quota_80",
			Subject:      uB.ID,
			PeriodKey:    "2026-12",
			State:        "firing",
			Value:        8100,
			Threshold:    8000,
			FirstFiredAt: t1,
			LastSeenAt:   t2,
		})
		if err != nil {
			t.Fatalf("UpsertAlert (B): %v", err)
		}
		opGlobal, err := s.UpsertAlert(ctx, &Alert{
			Scope:        "operator",
			UserID:       "",
			Rule:         "gateway_5xx_rate",
			Subject:      "global",
			PeriodKey:    "ep1",
			State:        "firing",
			Value:        0.15,
			Threshold:    0.10,
			FirstFiredAt: t2,
			LastSeenAt:   t3,
		})
		if err != nil {
			t.Fatalf("UpsertAlert (operator global): %v", err)
		}
		opUserA, err := s.UpsertAlert(ctx, &Alert{
			Scope:        "operator",
			UserID:       uA.ID,
			Rule:         "key_wrong_tenant",
			Subject:      "k_prober",
			PeriodKey:    "2026-12-10",
			State:        "firing",
			Value:        15,
			Threshold:    10,
			FirstFiredAt: t3,
			LastSeenAt:   t3,
		})
		if err != nil {
			t.Fatalf("UpsertAlert (operator user A): %v", err)
		}
		_ = alASuppressed
		_ = alB
		_ = opGlobal

		// Acceptance 2: AlertsForUser(A) never returns B's or operator-scope rows (even if user_id == A).
		aAll, err := s.AlertsForUser(ctx, uA.ID, time.Time{}, "all")
		if err != nil {
			t.Fatalf("AlertsForUser(A, all): %v", err)
		}
		if len(aAll) != 3 {
			t.Fatalf("AlertsForUser(A, all) len = %d, want 3 (%+v)", len(aAll), aAll)
		}
		for _, a := range aAll {
			if a.UserID != uA.ID || a.Scope != "tenant" {
				t.Fatalf("AlertsForUser(A) leaked row: %+v", a)
			}
		}
		// Newest first ordering: al1 (Dec) before old (Aug).
		if aAll[0].ID != al1.ID {
			t.Fatalf("AlertsForUser(A) not newest-first: first=%q want=%q", aAll[0].ID, al1.ID)
		}

		// Filter by state="firing" and since.
		aFiring, err := s.AlertsForUser(ctx, uA.ID, t1.Add(-24*time.Hour), "firing")
		if err != nil {
			t.Fatalf("AlertsForUser(A, firing): %v", err)
		}
		if len(aFiring) != 1 || aFiring[0].ID != al1.ID {
			t.Fatalf("AlertsForUser(A, firing) = %+v, want [%s]", aFiring, al1.ID)
		}

		// AlertsAll filters by scope, state, since, and limit.
		opAlerts, err := s.AlertsAll(ctx, "operator", "firing", time.Time{}, 0)
		if err != nil {
			t.Fatalf("AlertsAll(operator, firing): %v", err)
		}
		if len(opAlerts) != 2 {
			t.Fatalf("AlertsAll(operator, firing) len = %d, want 2", len(opAlerts))
		}
		limited, err := s.AlertsAll(ctx, "", "firing", time.Time{}, 2)
		if err != nil {
			t.Fatalf("AlertsAll(limit=2): %v", err)
		}
		if len(limited) != 2 {
			t.Fatalf("AlertsAll(limit=2) len = %d, want 2", len(limited))
		}

		// Acceptance 3: AckAlert with another user's id -> ErrNotFound.
		if err := s.AckAlert(ctx, uB.ID, al1.ID, t3); err != ErrNotFound {
			t.Fatalf("AckAlert(wrong user) = %v, want ErrNotFound", err)
		}
		// Tenant cannot ack an operator-scope alert even when user_id matches.
		if err := s.AckAlert(ctx, uA.ID, opUserA.ID, t3); err != ErrNotFound {
			t.Fatalf("AckAlert(operator alert) = %v, want ErrNotFound", err)
		}
		if err := s.AckAlert(ctx, uA.ID, "al_doesnotx", t3); err != ErrNotFound {
			t.Fatalf("AckAlert(unknown) = %v, want ErrNotFound", err)
		}
		if err := s.AckAlert(ctx, uA.ID, al1.ID, t3); err != nil {
			t.Fatalf("AckAlert(owner): %v", err)
		}
		// Double ack -> ErrAlreadyAcked.
		if err := s.AckAlert(ctx, uA.ID, al1.ID, t3.Add(time.Minute)); err != ErrAlreadyAcked {
			t.Fatalf("AckAlert(double) = %v, want ErrAlreadyAcked", err)
		}
		acked, err := s.AlertByID(ctx, al1.ID)
		if err != nil || acked.AckedAt == nil || !acked.AckedAt.Equal(t3) {
			t.Fatalf("AlertByID after ack = (%+v, %v), want AckedAt=%v", acked, err, t3)
		}
		// Re-upserting with AckedAt=nil preserves AckedAt.
		afterReupsert, err := s.UpsertAlert(ctx, &Alert{
			Scope:        "tenant",
			UserID:       uA.ID,
			Rule:         "quota_80",
			Subject:      uA.ID,
			PeriodKey:    "2026-12",
			State:        "firing",
			Value:        9000,
			Threshold:    8000,
			FirstFiredAt: t3,
			LastSeenAt:   t3,
		})
		if err != nil {
			t.Fatalf("UpsertAlert after ack: %v", err)
		}
		if afterReupsert.AckedAt == nil || !afterReupsert.AckedAt.Equal(t3) {
			t.Fatalf("UpsertAlert clobbered AckedAt: %+v", afterReupsert)
		}

		// PruneAlerts deletes resolved/suppressed alerts older than cutoff, never firing alerts.
		// Seed an old firing alert to confirm firing alerts are never pruned.
		oldFiring, err := s.UpsertAlert(ctx, &Alert{
			Scope:        "tenant",
			UserID:       uA.ID,
			Rule:         "backend_down",
			Subject:      "srv_old",
			PeriodKey:    "ep1",
			State:        "firing",
			Value:        1,
			Threshold:    1,
			FirstFiredAt: oldTime,
			LastSeenAt:   oldTime,
		})
		if err != nil {
			t.Fatalf("UpsertAlert (old firing): %v", err)
		}
		cutoff := time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)
		pruned, err := s.PruneAlerts(ctx, cutoff)
		if err != nil {
			t.Fatalf("PruneAlerts: %v", err)
		}
		if pruned != 2 {
			t.Fatalf("PruneAlerts = %d, want 2 (old resolved + old suppressed)", pruned)
		}
		if _, err := s.AlertByID(ctx, alAResolved.ID); err != ErrNotFound {
			t.Fatalf("old resolved alert still exists: err=%v", err)
		}
		if _, err := s.AlertByID(ctx, oldFiring.ID); err != nil {
			t.Fatalf("old firing alert was pruned: err=%v", err)
		}
	})

	t.Run("alert channels", func(t *testing.T) {
		s := open(t)
		uA, err := s.CreateUser(ctx, 5101, "chan-a", "")
		if err != nil {
			t.Fatalf("CreateUser uA: %v", err)
		}
		uB, err := s.CreateUser(ctx, 5102, "chan-b", "")
		if err != nil {
			t.Fatalf("CreateUser uB: %v", err)
		}

		if _, err := s.AlertChannelForUser(ctx, uA.ID); err != ErrNotFound {
			t.Fatalf("AlertChannelForUser(empty) = %v, want ErrNotFound", err)
		}
		if _, err := s.AlertChannelByID(ctx, "ch_doesnotx"); err != ErrNotFound {
			t.Fatalf("AlertChannelByID(empty) = %v, want ErrNotFound", err)
		}
		if err := s.DeleteAlertChannel(ctx, uA.ID); err != ErrNotFound {
			t.Fatalf("DeleteAlertChannel(empty) = %v, want ErrNotFound", err)
		}

		// Reject empty URL or secret.
		if _, err := s.UpsertAlertChannel(ctx, &AlertChannel{UserID: uA.ID, URL: "", Secret: "whsec_fake_1"}); err == nil {
			t.Fatal("UpsertAlertChannel with empty URL succeeded")
		}
		if _, err := s.UpsertAlertChannel(ctx, &AlertChannel{UserID: uA.ID, URL: "https://hooks.example.test/a", Secret: ""}); err == nil {
			t.Fatal("UpsertAlertChannel with empty Secret succeeded")
		}

		t1 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
		t2 := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
		ch, err := s.UpsertAlertChannel(ctx, &AlertChannel{
			UserID:    uA.ID,
			Format:    "slack",
			URL:       "https://hooks.example.test/services/FAKE/PATH/A",
			URLHost:   "hooks.example.test",
			Secret:    "whsec_FAKE_SECRET_A_0000000000000000",
			Enabled:   true,
			CreatedAt: t1,
			UpdatedAt: t1,
		})
		if err != nil {
			t.Fatalf("UpsertAlertChannel(create): %v", err)
		}
		if !strings.HasPrefix(ch.ID, "ch_") || len(ch.ID) != 11 {
			t.Fatalf("channel ID = %q, want ch_ + 8 chars", ch.ID)
		}
		if ch.Kind != "webhook" || ch.Format != "slack" || !ch.Enabled {
			t.Fatalf("channel = %+v", ch)
		}

		got, err := s.AlertChannelForUser(ctx, uA.ID)
		if err != nil {
			t.Fatalf("AlertChannelForUser: %v", err)
		}
		if got.ID != ch.ID || got.URL != "https://hooks.example.test/services/FAKE/PATH/A" ||
			got.Secret != "whsec_FAKE_SECRET_A_0000000000000000" || got.URLHost != "hooks.example.test" {
			t.Fatalf("AlertChannelForUser round trip = %+v", got)
		}
		gotByID, err := s.AlertChannelByID(ctx, ch.ID)
		if err != nil || gotByID.UserID != uA.ID || gotByID.Secret != got.Secret {
			t.Fatalf("AlertChannelByID = (%+v, %v)", gotByID, err)
		}

		// User B has an isolated channel.
		chB, err := s.UpsertAlertChannel(ctx, &AlertChannel{
			UserID:  uB.ID,
			URL:     "https://discord.example.test/api/webhooks/FAKE/B",
			Secret:  "whsec_FAKE_SECRET_B_0000000000000000",
			Enabled: true,
		})
		if err != nil {
			t.Fatalf("UpsertAlertChannel(B): %v", err)
		}
		if chB.Format != "json" || chB.URLHost != "discord.example.test" {
			t.Fatalf("channel B defaults = %+v", chB)
		}

		// Upsert updates existing user A channel in place (preserves ID and CreatedAt).
		failAt := t2
		updated, err := s.UpsertAlertChannel(ctx, &AlertChannel{
			UserID:              uA.ID,
			Format:              "discord",
			URL:                 "https://discord.example.test/api/webhooks/FAKE/A2",
			URLHost:             "discord.example.test",
			Secret:              "whsec_FAKE_SECRET_A2_000000000000000",
			Enabled:             false,
			ConsecutiveFailures: 10,
			LastFailureAt:       &failAt,
			CreatedAt:           t2,
			UpdatedAt:           t2,
		})
		if err != nil {
			t.Fatalf("UpsertAlertChannel(update): %v", err)
		}
		if updated.ID != ch.ID {
			t.Fatalf("UpsertAlertChannel(update) changed ID to %q, want %q", updated.ID, ch.ID)
		}
		if !updated.CreatedAt.Equal(t1) || !updated.UpdatedAt.Equal(t2) {
			t.Fatalf("UpsertAlertChannel(update) timestamps = created:%v updated:%v", updated.CreatedAt, updated.UpdatedAt)
		}
		gotUpdated, err := s.AlertChannelForUser(ctx, uA.ID)
		if err != nil {
			t.Fatalf("AlertChannelForUser(after update): %v", err)
		}
		if gotUpdated.Format != "discord" || gotUpdated.Enabled || gotUpdated.ConsecutiveFailures != 10 ||
			gotUpdated.LastFailureAt == nil || !gotUpdated.LastFailureAt.Equal(failAt) ||
			gotUpdated.Secret != "whsec_FAKE_SECRET_A2_000000000000000" {
			t.Fatalf("AlertChannelForUser(after update) = %+v", gotUpdated)
		}

		// Delete A's channel; B's stays intact.
		if err := s.DeleteAlertChannel(ctx, uA.ID); err != nil {
			t.Fatalf("DeleteAlertChannel(A): %v", err)
		}
		if _, err := s.AlertChannelForUser(ctx, uA.ID); err != ErrNotFound {
			t.Fatalf("AlertChannelForUser(A after delete) = %v, want ErrNotFound", err)
		}
		if _, err := s.AlertChannelForUser(ctx, uB.ID); err != nil {
			t.Fatalf("AlertChannelForUser(B after A delete): %v", err)
		}
	})

	t.Run("alert deliveries", func(t *testing.T) {
		s := open(t)
		t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
		t1 := t0.Add(time.Minute)
		t2 := t0.Add(5 * time.Minute)
		old := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

		d1, err := s.CreateAlertDelivery(ctx, &AlertDelivery{
			AlertID:       "al_test0001",
			Channel:       "ch_test0001",
			Event:         "firing",
			Status:        "pending",
			Attempt:       0,
			NextAttemptAt: t0,
			CreatedAt:     t0,
			UpdatedAt:     t0,
		})
		if err != nil {
			t.Fatalf("CreateAlertDelivery(1): %v", err)
		}
		if !strings.HasPrefix(d1.ID, "dl_") || len(d1.ID) != 11 {
			t.Fatalf("delivery ID = %q, want dl_ + 8 chars", d1.ID)
		}
		d2, err := s.CreateAlertDelivery(ctx, &AlertDelivery{
			AlertID:       "al_test0001",
			Channel:       "operator_env",
			Event:         "firing",
			Status:        "pending",
			Attempt:       0,
			NextAttemptAt: t2,
			CreatedAt:     t0,
			UpdatedAt:     t0,
		})
		if err != nil {
			t.Fatalf("CreateAlertDelivery(2): %v", err)
		}
		dOld, err := s.CreateAlertDelivery(ctx, &AlertDelivery{
			AlertID:       "al_old00001",
			Channel:       "ch_test0001",
			Event:         "firing",
			Status:        "sent",
			Attempt:       1,
			NextAttemptAt: old,
			HTTPStatus:    200,
			CreatedAt:     old,
			UpdatedAt:     old,
		})
		if err != nil {
			t.Fatalf("CreateAlertDelivery(old): %v", err)
		}
		_ = dOld

		// At t1, only d1 is due (d2 is at t2, dOld is sent).
		due, err := s.DueAlertDeliveries(ctx, t1, 50)
		if err != nil {
			t.Fatalf("DueAlertDeliveries(t1): %v", err)
		}
		if len(due) != 1 || due[0].ID != d1.ID {
			t.Fatalf("DueAlertDeliveries(t1) = %+v, want [%s]", due, d1.ID)
		}

		// At t2 with limit 1, returns earliest due (d1).
		dueLim, err := s.DueAlertDeliveries(ctx, t2, 1)
		if err != nil {
			t.Fatalf("DueAlertDeliveries(t2, limit=1): %v", err)
		}
		if len(dueLim) != 1 || dueLim[0].ID != d1.ID {
			t.Fatalf("DueAlertDeliveries(t2, limit=1) = %+v, want [%s]", dueLim, d1.ID)
		}

		// UpdateAlertDelivery records retry backoff and error class.
		d1.Attempt = 1
		d1.Status = "pending"
		d1.NextAttemptAt = t2.Add(time.Minute)
		d1.HTTPStatus = 500
		d1.ErrorClass = "http_5xx"
		d1.UpdatedAt = t1
		if err := s.UpdateAlertDelivery(ctx, d1); err != nil {
			t.Fatalf("UpdateAlertDelivery: %v", err)
		}
		if err := s.UpdateAlertDelivery(ctx, &AlertDelivery{ID: "dl_unknown0", Status: "failed", NextAttemptAt: t1, UpdatedAt: t1}); err != ErrNotFound {
			t.Fatalf("UpdateAlertDelivery(unknown) = %v, want ErrNotFound", err)
		}

		// Now at t2, d2 is due and d1 is scheduled later.
		due2, err := s.DueAlertDeliveries(ctx, t2, 50)
		if err != nil {
			t.Fatalf("DueAlertDeliveries(t2 after update): %v", err)
		}
		if len(due2) != 1 || due2[0].ID != d2.ID {
			t.Fatalf("DueAlertDeliveries(t2 after update) = %+v, want [%s]", due2, d2.ID)
		}

		// AlertDeliveriesForAlert returns only rows for al_test0001 with updated fields.
		forAlert, err := s.AlertDeliveriesForAlert(ctx, "al_test0001")
		if err != nil {
			t.Fatalf("AlertDeliveriesForAlert: %v", err)
		}
		if len(forAlert) != 2 {
			t.Fatalf("AlertDeliveriesForAlert len = %d, want 2", len(forAlert))
		}
		var sawD1 bool
		for _, d := range forAlert {
			if d.ID == d1.ID {
				sawD1 = true
				if d.Attempt != 1 || d.HTTPStatus != 500 || d.ErrorClass != "http_5xx" {
					t.Fatalf("updated delivery mismatch: %+v", d)
				}
			}
		}
		if !sawD1 {
			t.Fatal("AlertDeliveriesForAlert missed d1")
		}

		// PruneAlertDeliveries removes rows strictly older than cutoff (30-day retention).
		pruned, err := s.PruneAlertDeliveries(ctx, t0.AddDate(0, 0, -30))
		if err != nil {
			t.Fatalf("PruneAlertDeliveries: %v", err)
		}
		if pruned != 1 {
			t.Fatalf("PruneAlertDeliveries = %d, want 1", pruned)
		}
		oldRows, err := s.AlertDeliveriesForAlert(ctx, "al_old00001")
		if err != nil || len(oldRows) != 0 {
			t.Fatalf("old delivery still present: (%+v, %v)", oldRows, err)
		}
	})

	t.Run("count tenant deliveries day", func(t *testing.T) {
		s := open(t)
		uA, err := s.CreateUser(ctx, 9101, "cap-a", "")
		if err != nil {
			t.Fatalf("CreateUser A: %v", err)
		}
		uB, err := s.CreateUser(ctx, 9102, "cap-b", "")
		if err != nil {
			t.Fatalf("CreateUser B: %v", err)
		}
		day := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
		prevDay := time.Date(2026, 12, 14, 23, 59, 59, 0, time.UTC)
		nextDay := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

		alA, err := s.UpsertAlert(ctx, &Alert{
			Scope: "tenant", UserID: uA.ID, Rule: "quota_100", Subject: uA.ID,
			PeriodKey: "2026-12", State: "firing", FirstFiredAt: day, LastSeenAt: day,
		})
		if err != nil {
			t.Fatalf("UpsertAlert A: %v", err)
		}
		alB, err := s.UpsertAlert(ctx, &Alert{
			Scope: "tenant", UserID: uB.ID, Rule: "quota_80", Subject: uB.ID,
			PeriodKey: "2026-12", State: "firing", FirstFiredAt: day, LastSeenAt: day,
		})
		if err != nil {
			t.Fatalf("UpsertAlert B: %v", err)
		}

		// Delivered today (with fractional nanoseconds to verify UTC day boundary comparison).
		tFrac := time.Date(2026, 12, 15, 0, 0, 0, 123456789, time.UTC)
		for _, d := range []*AlertDelivery{
			{AlertID: alA.ID, Channel: "ch_a", Event: "firing", Status: "delivered", Attempt: 1, NextAttemptAt: tFrac, CreatedAt: tFrac, UpdatedAt: tFrac},
			{AlertID: alA.ID, Channel: "ch_a", Event: "firing", Status: "pending", Attempt: 1, NextAttemptAt: day.Add(2 * time.Minute), CreatedAt: day, UpdatedAt: day.Add(time.Minute)},
			{AlertID: alA.ID, Channel: "ch_a", Event: "firing", Status: "failed", Attempt: 4, NextAttemptAt: day.Add(time.Hour), CreatedAt: day, UpdatedAt: day.Add(time.Hour)},
			// Excluded: unattempted pending, suppressed, operator_env, yesterday, tomorrow, user B.
			{AlertID: alA.ID, Channel: "ch_a", Event: "firing", Status: "pending", Attempt: 0, NextAttemptAt: day, CreatedAt: day, UpdatedAt: day},
			{AlertID: alA.ID, Channel: "ch_a", Event: "firing", Status: "suppressed", Attempt: 0, NextAttemptAt: day, CreatedAt: day, UpdatedAt: day},
			{AlertID: alA.ID, Channel: "operator_env", Event: "firing", Status: "delivered", Attempt: 1, NextAttemptAt: day, CreatedAt: day, UpdatedAt: day},
			{AlertID: alA.ID, Channel: "ch_a", Event: "firing", Status: "delivered", Attempt: 1, NextAttemptAt: prevDay, CreatedAt: prevDay, UpdatedAt: prevDay},
			{AlertID: alA.ID, Channel: "ch_a", Event: "firing", Status: "delivered", Attempt: 1, NextAttemptAt: nextDay, CreatedAt: nextDay, UpdatedAt: nextDay},
			{AlertID: alB.ID, Channel: "ch_b", Event: "firing", Status: "delivered", Attempt: 1, NextAttemptAt: day, CreatedAt: day, UpdatedAt: day},
		} {
			if _, err := s.CreateAlertDelivery(ctx, d); err != nil {
				t.Fatalf("CreateAlertDelivery(%+v): %v", d, err)
			}
		}

		gotA, err := s.CountTenantDeliveriesDay(ctx, uA.ID, day.Add(12*time.Hour))
		if err != nil {
			t.Fatalf("CountTenantDeliveriesDay(A): %v", err)
		}
		if gotA != 3 {
			t.Fatalf("CountTenantDeliveriesDay(A) = %d, want 3", gotA)
		}
		gotB, err := s.CountTenantDeliveriesDay(ctx, uB.ID, day)
		if err != nil {
			t.Fatalf("CountTenantDeliveriesDay(B): %v", err)
		}
		if gotB != 1 {
			t.Fatalf("CountTenantDeliveriesDay(B) = %d, want 1", gotB)
		}
	})

	t.Run("job runs", func(t *testing.T) {
		s := open(t)
		if _, err := s.GetJobRun(ctx, "prune_daily"); err != ErrNotFound {
			t.Fatalf("GetJobRun(empty) = %v, want ErrNotFound", err)
		}
		t1 := time.Date(2026, 12, 10, 0, 5, 0, 0, time.UTC)
		t2 := time.Date(2026, 12, 11, 0, 5, 0, 0, time.UTC)
		if err := s.UpsertJobRun(ctx, &JobRun{
			Job:        "prune_daily",
			LastRunAt:  t1,
			LastResult: "ok",
			Detail:     "usage_daily=12 key_usage_daily=4",
		}); err != nil {
			t.Fatalf("UpsertJobRun(1): %v", err)
		}
		r, err := s.GetJobRun(ctx, "prune_daily")
		if err != nil {
			t.Fatalf("GetJobRun(1): %v", err)
		}
		if r.Job != "prune_daily" || !r.LastRunAt.Equal(t1) || r.LastResult != "ok" || r.Detail != "usage_daily=12 key_usage_daily=4" {
			t.Fatalf("GetJobRun(1) = %+v", r)
		}
		if err := s.UpsertJobRun(ctx, &JobRun{
			Job:        "prune_daily",
			LastRunAt:  t2,
			LastResult: "error",
			Detail:     "database is locked",
		}); err != nil {
			t.Fatalf("UpsertJobRun(2): %v", err)
		}
		r2, err := s.GetJobRun(ctx, "prune_daily")
		if err != nil {
			t.Fatalf("GetJobRun(2): %v", err)
		}
		if !r2.LastRunAt.Equal(t2) || r2.LastResult != "error" || r2.Detail != "database is locked" {
			t.Fatalf("GetJobRun(2) = %+v", r2)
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

// TestOpenUpgrades463d56fSchema verifies Slice D4 acceptance criterion 4:
// opening an existing 463d56f-schema SQLite DB adds key_usage_daily (and its
// indexes) without touching any existing rows.
func TestOpenUpgrades463d56fSchema(t *testing.T) {
	ctx := context.Background()
	encKey := testEncKey(t)
	path := filepath.Join(t.TempDir(), "legacy.db")

	oldSchema := []string{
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

	rawDB, err := sql.Open(sqliteDriverName, path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	for _, stmt := range oldSchema {
		if _, err := rawDB.Exec(stmt); err != nil {
			rawDB.Close()
			t.Fatalf("exec old schema: %v", err)
		}
	}

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	tokenEnc, err := Encrypt(encKey, []byte("legacy-token"))
	if err != nil {
		rawDB.Close()
		t.Fatalf("Encrypt token: %v", err)
	}
	emptyEnc, err := Encrypt(encKey, []byte(""))
	if err != nil {
		rawDB.Close()
		t.Fatalf("Encrypt empty: %v", err)
	}

	if _, err := rawDB.Exec(
		`INSERT INTO users(id, github_id, github_login, avatar_url, created_at, plan) VALUES(?, ?, ?, ?, ?, ?)`,
		"u_legacy01", 46356, "legacyuser", "https://example.com/u.png", formatTime(now), "free",
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert user: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO api_keys(id, user_id, name, key_hash, key_prefix, scopes, rate_rps, rate_burst, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"k_legacy01", "u_legacy01", "legacy-key", HashAPIKey("mgk_0123456789abcdef0123456789abcdef"), "mgk_0123", "", 10, 20, formatTime(now),
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert api_key: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO servers(id, user_id, name, transport, url, auth_type, auth_token_enc, auth_user_enc, auth_pass_enc, headers, timeout_ms, tool_filter, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"srv_leg1", "u_legacy01", "demo", "http", "https://example.com/mcp", "bearer", tokenEnc, emptyEnc, emptyEnc, `{}`, 10000, `[]`, formatTime(now), formatTime(now),
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert server: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO usage_daily(user_id, server_id, day, calls, list_calls, errors, total_ms) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		"u_legacy01", "srv_leg1", "2026-12-01", 42, 5, 1, 900,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert usage_daily: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO sessions(id, user_id, expires_at) VALUES(?, ?, ?)`,
		"sess_legacy01", "u_legacy01", formatTime(now.Add(24*time.Hour)),
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert session: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("rawDB.Close: %v", err)
	}

	// Reopen with the new Open() code: key_usage_daily must be created and all existing rows intact.
	s, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("Open legacy DB: %v", err)
	}
	defer func() { _ = s.Close() }()

	u, err := s.UserByID(ctx, "u_legacy01")
	if err != nil || u.GitHubLogin != "legacyuser" {
		t.Fatalf("UserByID after upgrade = (%+v, %v)", u, err)
	}
	keys, err := s.KeysForUser(ctx, "u_legacy01")
	if err != nil || len(keys) != 1 || keys[0].ID != "k_legacy01" {
		t.Fatalf("KeysForUser after upgrade = (%+v, %v)", keys, err)
	}
	srvs, err := s.ServersForUser(ctx, "u_legacy01")
	if err != nil || len(srvs) != 1 || srvs[0].AuthToken != "legacy-token" {
		t.Fatalf("ServersForUser after upgrade = (%+v, %v)", srvs, err)
	}
	calls, lists, errs, ms, err := s.UsageDay(ctx, "u_legacy01", "srv_leg1", now)
	if err != nil || calls != 42 || lists != 5 || errs != 1 || ms != 900 {
		t.Fatalf("UsageDay after upgrade = (%d,%d,%d,%d, %v)", calls, lists, errs, ms, err)
	}
	sess, err := s.SessionByID(ctx, "sess_legacy01")
	if err != nil || sess.UserID != "u_legacy01" {
		t.Fatalf("SessionByID after upgrade = (%+v, %v)", sess, err)
	}

	// Verify key_usage_daily and its indexes exist and are usable.
	if err := s.RecordKeyUsage(ctx, "k_legacy01", "u_legacy01", now, KeyUsageDelta{Calls: 3, RateLimited: 1}); err != nil {
		t.Fatalf("RecordKeyUsage after upgrade: %v", err)
	}
	rows, err := s.KeyUsageForUser(ctx, "u_legacy01", now, now)
	if err != nil || len(rows) != 1 || rows[0].Calls != 3 || rows[0].RateLimited != 1 {
		t.Fatalf("KeyUsageForUser after upgrade = (%+v, %v)", rows, err)
	}
	for _, idx := range []string{"idx_key_usage_user_day", "idx_key_usage_day"} {
		var name string
		if err := s.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name); err != nil {
			t.Fatalf("expected index %q after upgrade: %v", idx, err)
		}
	}
}

// TestOpenMigratesPreD5bSchemaAddsHttp5xx verifies Slice D5b acceptance #5:
// a DB file created with the pre-D5b schema (both usage_daily and
// key_usage_daily without http_5xx), with existing rows, reopens with the
// new code — the http_5xx column exists on both tables afterwards, old rows
// are intact with http_5xx=0, new writes with Http5xx work, and a second
// reopen is idempotent.
func TestOpenMigratesPreD5bSchemaAddsHttp5xx(t *testing.T) {
	ctx := context.Background()
	encKey := testEncKey(t)
	path := filepath.Join(t.TempDir(), "pre_d5b.db")

	preD5bSchema := []string{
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
		`CREATE TABLE IF NOT EXISTS key_usage_daily(
			key_id       TEXT NOT NULL,
			user_id      TEXT NOT NULL,
			day          TEXT NOT NULL,
			calls        INTEGER NOT NULL DEFAULT 0,
			list_calls   INTEGER NOT NULL DEFAULT 0,
			errors       INTEGER NOT NULL DEFAULT 0,
			rate_limited INTEGER NOT NULL DEFAULT 0,
			wrong_tenant INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY(key_id, day)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_key_usage_user_day ON key_usage_daily(user_id, day)`,
		`CREATE INDEX IF NOT EXISTS idx_key_usage_day ON key_usage_daily(day)`,
	}

	rawDB, err := sql.Open(sqliteDriverName, path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	for _, stmt := range preD5bSchema {
		if _, err := rawDB.Exec(stmt); err != nil {
			rawDB.Close()
			t.Fatalf("exec pre-D5b schema: %v", err)
		}
	}

	day := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	if _, err := rawDB.Exec(
		`INSERT INTO usage_daily(user_id, server_id, day, calls, list_calls, errors, total_ms) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		"u_pre01", "srv_pre01", "2026-12-01", 17, 3, 2, 420,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert pre-D5b usage_daily: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO key_usage_daily(key_id, user_id, day, calls, list_calls, errors, rate_limited, wrong_tenant) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		"k_pre01", "u_pre01", "2026-12-01", 17, 3, 2, 4, 1,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert pre-D5b key_usage_daily: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("rawDB.Close: %v", err)
	}

	// Reopen with the new Open() code: http_5xx column must be added to both
	// tables and existing rows must stay intact with http_5xx=0.
	s, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("Open pre-D5b DB: %v", err)
	}
	defer func() { _ = s.Close() }()

	uRows, err := s.UsageRange(ctx, "u_pre01", "srv_pre01", day, day)
	if err != nil {
		t.Fatalf("UsageRange after migration: %v", err)
	}
	wantUsage := UsageRow{
		ServerID: "srv_pre01", Day: "2026-12-01",
		Calls: 17, ListCalls: 3, Errors: 2, Http5xx: 0, TotalMS: 420,
	}
	if len(uRows) != 1 || uRows[0] != wantUsage {
		t.Fatalf("usage_daily row after migration = %+v, want [%+v]", uRows, wantUsage)
	}

	kRows, err := s.KeyUsageForUser(ctx, "u_pre01", day, day)
	if err != nil {
		t.Fatalf("KeyUsageForUser after migration: %v", err)
	}
	wantKey := KeyUsageRow{
		KeyID: "k_pre01", UserID: "u_pre01", Day: "2026-12-01",
		Calls: 17, ListCalls: 3, Errors: 2, Http5xx: 0, RateLimited: 4, WrongTenant: 1,
	}
	if len(kRows) != 1 || kRows[0] != wantKey {
		t.Fatalf("key_usage_daily row after migration = %+v, want [%+v]", kRows, wantKey)
	}

	// Verify writing Http5xx deltas onto the migrated rows works.
	if err := s.RecordUsageDelta(ctx, "u_pre01", "srv_pre01", day, UsageDelta{Http5xx: 2}); err != nil {
		t.Fatalf("RecordUsageDelta after migration: %v", err)
	}
	if err := s.RecordKeyUsage(ctx, "k_pre01", "u_pre01", day, KeyUsageDelta{Http5xx: 2}); err != nil {
		t.Fatalf("RecordKeyUsage after migration: %v", err)
	}
	bySrv, err := s.UsageByServer(ctx, "u_pre01", day, day)
	if err != nil || len(bySrv) != 1 || bySrv[0].Http5xx != 2 || bySrv[0].Calls != 17 {
		t.Fatalf("UsageByServer after delta = (%+v, %v), want calls=17 http_5xx=2", bySrv, err)
	}
	kRows, err = s.KeyUsageForUser(ctx, "u_pre01", day, day)
	if err != nil || len(kRows) != 1 || kRows[0].Http5xx != 2 || kRows[0].Calls != 17 {
		t.Fatalf("KeyUsageForUser after delta = (%+v, %v), want calls=17 http_5xx=2", kRows, err)
	}

	// Reopening a second time must be idempotent.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("second Open after migration: %v", err)
	}
	defer func() { _ = s2.Close() }()
	bySrv2, err := s2.UsageByServer(ctx, "u_pre01", day, day)
	if err != nil || len(bySrv2) != 1 || bySrv2[0].Http5xx != 2 || bySrv2[0].Calls != 17 {
		t.Fatalf("UsageByServer after 2nd Open = (%+v, %v), want calls=17 http_5xx=2", bySrv2, err)
	}
}

// TestAlertChannelPlaintextNeverInDBFile verifies Slice D9 acceptance #4:
// the raw SQLite file bytes (main file and WAL) must never contain the
// webhook URL or signing secret plaintext, while url_host is stored for display
// and reopening decrypts both values cleanly.
func TestAlertChannelPlaintextNeverInDBFile(t *testing.T) {
	ctx := context.Background()
	encKey := testEncKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "cloud.db")
	s, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	u, err := s.CreateUser(ctx, 5201, "whfilecheck", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	webhookURL := "https://hooks.example.test/services/T000FAKE/B000FAKE/URL_SECRET_TOKEN_987654321"
	signingSecret := "whsec_FAKE_SIGNING_SECRET_0123456789abcdef"
	if _, err := s.UpsertAlertChannel(ctx, &AlertChannel{
		UserID:  u.ID,
		Format:  "slack",
		URL:     webhookURL,
		URLHost: "hooks.example.test",
		Secret:  signingSecret,
		Enabled: true,
	}); err != nil {
		t.Fatalf("UpsertAlertChannel: %v", err)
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
	raw := string(blob)
	if strings.Contains(raw, webhookURL) {
		t.Fatal("plaintext webhook URL appears in the database file")
	}
	if strings.Contains(raw, "URL_SECRET_TOKEN_987654321") {
		t.Fatal("plaintext webhook URL path secret appears in the database file")
	}
	if strings.Contains(raw, signingSecret) {
		t.Fatal("plaintext webhook signing secret appears in the database file")
	}
	if !strings.Contains(raw, "hooks.example.test") {
		t.Fatal("display-only url_host not found in the database file")
	}

	// Reopen and confirm decryption recovers both URL and signing secret.
	s2, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer func() { _ = s2.Close() }()
	got, err := s2.AlertChannelForUser(ctx, u.ID)
	if err != nil {
		t.Fatalf("AlertChannelForUser after reopen: %v", err)
	}
	if got.URL != webhookURL || got.Secret != signingSecret || got.URLHost != "hooks.example.test" {
		t.Fatalf("AlertChannelForUser after reopen = %+v", got)
	}
}

// TestOpenUpgradesPreD9Schema verifies Slice D9 acceptance #5:
// opening a DB created with the pre-D9 schema (with existing rows) adds
// alert_state, alert_channels, alert_deliveries, job_runs and their indexes
// without disturbing existing rows, and reopening again is idempotent.
func TestOpenUpgradesPreD9Schema(t *testing.T) {
	ctx := context.Background()
	encKey := testEncKey(t)
	path := filepath.Join(t.TempDir(), "pre_d9.db")

	preD9Schema := []string{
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
	}

	rawDB, err := sql.Open(sqliteDriverName, path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	for _, stmt := range preD9Schema {
		if _, err := rawDB.Exec(stmt); err != nil {
			rawDB.Close()
			t.Fatalf("exec pre-D9 schema: %v", err)
		}
	}

	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	tokenEnc, err := Encrypt(encKey, []byte("pred9-token"))
	if err != nil {
		rawDB.Close()
		t.Fatalf("Encrypt token: %v", err)
	}
	emptyEnc, err := Encrypt(encKey, []byte(""))
	if err != nil {
		rawDB.Close()
		t.Fatalf("Encrypt empty: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO users(id, github_id, github_login, avatar_url, created_at, plan) VALUES(?, ?, ?, ?, ?, ?)`,
		"u_pred9001", 90001, "pred9user", "https://example.com/p.png", formatTime(now), "free",
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert user: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO api_keys(id, user_id, name, key_hash, key_prefix, scopes, rate_rps, rate_burst, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"k_pred9001", "u_pred9001", "pred9-key", HashAPIKey("mgk_fedcba9876543210fedcba9876543210"), "mgk_fedc", "", 10, 20, formatTime(now),
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert api_key: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO servers(id, user_id, name, transport, url, auth_type, auth_token_enc, auth_user_enc, auth_pass_enc, headers, timeout_ms, tool_filter, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"srv_pd91", "u_pred9001", "demo", "http", "https://example.com/mcp", "bearer", tokenEnc, emptyEnc, emptyEnc, `{}`, 10000, `[]`, formatTime(now), formatTime(now),
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert server: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO usage_daily(user_id, server_id, day, calls, list_calls, errors, http_5xx, total_ms) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		"u_pred9001", "srv_pd91", "2026-12-08", 55, 4, 2, 1, 770,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert usage_daily: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO key_usage_daily(key_id, user_id, day, calls, list_calls, errors, http_5xx, rate_limited, wrong_tenant) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"k_pred9001", "u_pred9001", "2026-12-08", 55, 4, 2, 1, 3, 0,
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert key_usage_daily: %v", err)
	}
	if _, err := rawDB.Exec(
		`INSERT INTO sessions(id, user_id, expires_at) VALUES(?, ?, ?)`,
		"sess_pred9001", "u_pred9001", formatTime(now.Add(24*time.Hour)),
	); err != nil {
		rawDB.Close()
		t.Fatalf("insert session: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("rawDB.Close: %v", err)
	}

	s, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("Open pre-D9 DB: %v", err)
	}
	defer func() { _ = s.Close() }()

	// Existing rows must be intact.
	u, err := s.UserByID(ctx, "u_pred9001")
	if err != nil || u.GitHubLogin != "pred9user" {
		t.Fatalf("UserByID after upgrade = (%+v, %v)", u, err)
	}
	srvs, err := s.ServersForUser(ctx, "u_pred9001")
	if err != nil || len(srvs) != 1 || srvs[0].AuthToken != "pred9-token" {
		t.Fatalf("ServersForUser after upgrade = (%+v, %v)", srvs, err)
	}
	uRows, err := s.UsageRange(ctx, "u_pred9001", "srv_pd91", now, now)
	if err != nil || len(uRows) != 1 || uRows[0].Calls != 55 || uRows[0].Http5xx != 1 {
		t.Fatalf("UsageRange after upgrade = (%+v, %v)", uRows, err)
	}
	kRows, err := s.KeyUsageForUser(ctx, "u_pred9001", now, now)
	if err != nil || len(kRows) != 1 || kRows[0].Calls != 55 || kRows[0].RateLimited != 3 {
		t.Fatalf("KeyUsageForUser after upgrade = (%+v, %v)", kRows, err)
	}
	sess, err := s.SessionByID(ctx, "sess_pred9001")
	if err != nil || sess.UserID != "u_pred9001" {
		t.Fatalf("SessionByID after upgrade = (%+v, %v)", sess, err)
	}

	// All 4 new tables and 4 new indexes must exist and be usable.
	for _, tbl := range []string{"alert_state", "alert_channels", "alert_deliveries", "job_runs"} {
		var name string
		if err := s.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name=?`, tbl).Scan(&name); err != nil {
			t.Fatalf("expected table %q after upgrade: %v", tbl, err)
		}
	}
	for _, idx := range []string{
		"idx_alert_state_user",
		"idx_alert_state_state",
		"idx_alert_deliveries_due",
		"idx_alert_deliveries_alert",
	} {
		var name string
		if err := s.db.QueryRowContext(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name); err != nil {
			t.Fatalf("expected index %q after upgrade: %v", idx, err)
		}
	}

	al, err := s.UpsertAlert(ctx, &Alert{
		Scope: "tenant", UserID: "u_pred9001", Rule: "quota_80", Subject: "u_pred9001",
		PeriodKey: "2026-12", State: "firing", Value: 8000, Threshold: 8000,
		FirstFiredAt: now, LastSeenAt: now,
	})
	if err != nil {
		t.Fatalf("UpsertAlert after upgrade: %v", err)
	}
	ch, err := s.UpsertAlertChannel(ctx, &AlertChannel{
		UserID: "u_pred9001", URL: "https://hooks.example.test/FAKE", Secret: "whsec_FAKE_00000000000000000000", Enabled: true,
	})
	if err != nil {
		t.Fatalf("UpsertAlertChannel after upgrade: %v", err)
	}
	if _, err := s.CreateAlertDelivery(ctx, &AlertDelivery{
		AlertID: al.ID, Channel: ch.ID, Event: "firing", Status: "pending", NextAttemptAt: now,
	}); err != nil {
		t.Fatalf("CreateAlertDelivery after upgrade: %v", err)
	}
	if err := s.UpsertJobRun(ctx, &JobRun{Job: "alert_eval", LastRunAt: now, LastResult: "ok"}); err != nil {
		t.Fatalf("UpsertJobRun after upgrade: %v", err)
	}

	// Second reopen must be idempotent.
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	s2, err := Open(path, encKey)
	if err != nil {
		t.Fatalf("second Open after upgrade: %v", err)
	}
	defer func() { _ = s2.Close() }()
	if _, err := s2.AlertByID(ctx, al.ID); err != nil {
		t.Fatalf("AlertByID after second Open: %v", err)
	}
	if _, err := s2.GetJobRun(ctx, "alert_eval"); err != nil {
		t.Fatalf("GetJobRun after second Open: %v", err)
	}
}
