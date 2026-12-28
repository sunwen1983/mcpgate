package cloud

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestToolPolicyEvaluate(t *testing.T) {
	cases := []struct {
		name         string
		policy       ToolPolicy
		tool         string
		confirmed    bool
		wantDecision PolicyDecision
		wantRule     string
	}{
		{
			name:         "empty policy defaults to allow",
			policy:       ToolPolicy{},
			tool:         "echo",
			confirmed:    false,
			wantDecision: DecisionAllow,
			wantRule:     "default:allow",
		},
		{
			name: "allowlist glob permits matching tool",
			policy: ToolPolicy{
				AllowedTools: []string{"read_*", "github/list_*"},
			},
			tool:         "github/list_repos",
			confirmed:    false,
			wantDecision: DecisionAllow,
			wantRule:     "allow:github/list_*",
		},
		{
			name: "allowlist denies non-matching tool",
			policy: ToolPolicy{
				AllowedTools: []string{"read_*"},
			},
			tool:         "write_file",
			confirmed:    false,
			wantDecision: DecisionDeny,
			wantRule:     "not_in_allowed_tools",
		},
		{
			name: "deny wins over allow",
			policy: ToolPolicy{
				AllowedTools: []string{"*"},
				DeniedTools:  []string{"delete_*"},
			},
			tool:         "delete_repo",
			confirmed:    false,
			wantDecision: DecisionDeny,
			wantRule:     "deny:delete_*",
		},
		{
			name: "deny wins over confirm even when confirmed",
			policy: ToolPolicy{
				AllowedTools:         []string{"*"},
				DeniedTools:          []string{"*danger*"},
				ConfirmRequiredTools: []string{"*danger*"},
			},
			tool:         "github/danger_drop",
			confirmed:    true,
			wantDecision: DecisionDeny,
			wantRule:     "deny:*danger*",
		},
		{
			name: "confirm required blocks unconfirmed call",
			policy: ToolPolicy{
				ConfirmRequiredTools: []string{"deploy_*"},
			},
			tool:         "deploy_prod",
			confirmed:    false,
			wantDecision: DecisionConfirm,
			wantRule:     "confirm:deploy_*",
		},
		{
			name: "confirm required allows confirmed call",
			policy: ToolPolicy{
				ConfirmRequiredTools: []string{"deploy_*"},
			},
			tool:         "deploy_prod",
			confirmed:    true,
			wantDecision: DecisionAllow,
			wantRule:     "confirm:deploy_*:confirmed",
		},
		{
			name: "question mark single-char glob",
			policy: ToolPolicy{
				AllowedTools: []string{"v?_read"},
			},
			tool:         "v1_read",
			confirmed:    false,
			wantDecision: DecisionAllow,
			wantRule:     "allow:v?_read",
		},
		{
			name: "question mark does not match two chars",
			policy: ToolPolicy{
				AllowedTools: []string{"v?_read"},
			},
			tool:         "v10_read",
			confirmed:    false,
			wantDecision: DecisionDeny,
			wantRule:     "not_in_allowed_tools",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.policy.Validate(); err != nil {
				t.Fatalf("Validate() unexpected error: %v", err)
			}
			got := tc.policy.Evaluate(tc.tool, tc.confirmed)
			if got.Decision != tc.wantDecision || got.Rule != tc.wantRule {
				t.Errorf("Evaluate(%q, %v) = %+v, want {Decision:%q Rule:%q}",
					tc.tool, tc.confirmed, got, tc.wantDecision, tc.wantRule)
			}
		})
	}
}

func TestToolPolicyValidateRejectsBadGlob(t *testing.T) {
	p := ToolPolicy{DeniedTools: []string{"[unclosed"}}
	if err := p.Validate(); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("Validate() = %v, want ErrInvalidPolicy", err)
	}
}

func TestReceiptHashAndChainVerification(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 16, 0, 0, 0, time.UTC)

	r1 := &Receipt{
		ID:        "rcp_00000001",
		Seq:       1,
		UserID:    "u_alice001",
		KeyID:     "k_key00001",
		Server:    "demo-echo",
		Tool:      "echo",
		Decision:  DecisionAllow,
		Rule:      "default:allow",
		Timestamp: t0,
		PrevHash:  GenesisPrevHash,
	}
	r1.Hash = ComputeReceiptHash(*r1)

	// Independent ground-truth SHA-256 of the canonical JSON array literal.
	const wantR1Hash = "bcf245ad47c012cbdc9f7baf7810cc79ea8cd51c0ce2657de07e22f9823bad6e"
	if r1.Hash != wantR1Hash {
		t.Fatalf("ComputeReceiptHash(r1) = %q, want %q", r1.Hash, wantR1Hash)
	}

	r2 := &Receipt{
		ID:        "rcp_00000002",
		Seq:       2,
		UserID:    "u_alice001",
		KeyID:     "k_key00001",
		Server:    "demo-echo",
		Tool:      "delete_repo",
		Decision:  DecisionDeny,
		Rule:      "deny:delete_*",
		Timestamp: t0.Add(time.Second),
		PrevHash:  r1.Hash,
	}
	r2.Hash = ComputeReceiptHash(*r2)

	r3 := &Receipt{
		ID:        "rcp_00000003",
		Seq:       3,
		UserID:    "u_alice001",
		KeyID:     "k_key00001",
		Server:    "demo-echo",
		Tool:      "deploy_prod",
		Decision:  DecisionConfirm,
		Rule:      "confirm:deploy_*",
		Timestamp: t0.Add(2 * time.Second),
		PrevHash:  r2.Hash,
	}
	r3.Hash = ComputeReceiptHash(*r3)

	if err := VerifyReceiptChain([]*Receipt{r1, r2, r3}); err != nil {
		t.Fatalf("VerifyReceiptChain(valid) = %v, want nil", err)
	}
	if err := VerifyReceiptChain(nil); err != nil {
		t.Fatalf("VerifyReceiptChain(nil) = %v, want nil", err)
	}

	// Tamper cases: every mutation must fail verification.
	t.Run("tampered tool", func(t *testing.T) {
		bad := *r2
		bad.Tool = "read_repo"
		if err := VerifyReceiptChain([]*Receipt{r1, &bad, r3}); err == nil {
			t.Fatal("expected tamper error when tool is altered")
		}
	})
	t.Run("tampered decision", func(t *testing.T) {
		bad := *r2
		bad.Decision = DecisionAllow
		if err := VerifyReceiptChain([]*Receipt{r1, &bad, r3}); err == nil {
			t.Fatal("expected tamper error when decision is altered")
		}
	})
	t.Run("rehashed entry breaks downstream prev_hash", func(t *testing.T) {
		bad := *r2
		bad.Decision = DecisionAllow
		bad.Hash = ComputeReceiptHash(bad)
		if err := VerifyReceiptChain([]*Receipt{r1, &bad, r3}); err == nil {
			t.Fatal("expected tamper error when r2 is rehashed without updating r3.PrevHash")
		}
	})
	t.Run("deleted middle receipt", func(t *testing.T) {
		if err := VerifyReceiptChain([]*Receipt{r1, r3}); err == nil {
			t.Fatal("expected tamper error when middle receipt is deleted")
		}
	})
	t.Run("deleted genesis receipt", func(t *testing.T) {
		if err := VerifyReceiptChain([]*Receipt{r2, r3}); err == nil {
			t.Fatal("expected tamper error when genesis receipt seq=1 is deleted")
		}
	})
	t.Run("corrupted genesis prev_hash", func(t *testing.T) {
		bad := *r1
		bad.PrevHash = "1111111111111111111111111111111111111111111111111111111111111111"
		bad.Hash = ComputeReceiptHash(bad)
		if err := VerifyReceiptChain([]*Receipt{&bad}); err == nil {
			t.Fatal("expected tamper error when genesis prev_hash is wrong")
		}
	})
}

func TestStorePolicyAndReceipts(t *testing.T) {
	encKey := []byte("0123456789abcdef0123456789abcdef")
	stores := []struct {
		name string
		open func(t *testing.T) Store
	}{
		{
			name: "mem",
			open: func(t *testing.T) Store { return NewMemStore(encKey) },
		},
		{
			name: "sqlite",
			open: func(t *testing.T) Store {
				s, err := Open(filepath.Join(t.TempDir(), "test.db"), encKey)
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return s
			},
		},
	}

	for _, st := range stores {
		t.Run(st.name, func(t *testing.T) {
			ctx := context.Background()
			s := st.open(t)

			alice, err := s.CreateUser(ctx, 9001, "alice", "")
			if err != nil {
				t.Fatalf("CreateUser alice: %v", err)
			}
			bob, err := s.CreateUser(ctx, 9002, "bob", "")
			if err != nil {
				t.Fatalf("CreateUser bob: %v", err)
			}
			plainA, keyA, err := s.CreateAPIKey(ctx, alice.ID, "agent-a")
			if err != nil {
				t.Fatalf("CreateAPIKey alice: %v", err)
			}
			_, keyB, err := s.CreateAPIKey(ctx, bob.ID, "agent-b")
			if err != nil {
				t.Fatalf("CreateAPIKey bob: %v", err)
			}

			// New key defaults to empty policy.
			if !keyA.Policy.IsEmpty() {
				t.Fatalf("new key policy = %+v, want empty", keyA.Policy)
			}

			// Bob cannot update Alice's key policy.
			if _, err := s.UpdateAPIKeyPolicy(ctx, bob.ID, keyA.ID, ToolPolicy{DeniedTools: []string{"*"}}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("cross-tenant UpdateAPIKeyPolicy = %v, want ErrNotFound", err)
			}
			// Invalid glob rejected.
			if _, err := s.UpdateAPIKeyPolicy(ctx, alice.ID, keyA.ID, ToolPolicy{AllowedTools: []string{"[bad"}}); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("invalid glob UpdateAPIKeyPolicy = %v, want ErrInvalidPolicy", err)
			}

			// Persist policy and verify readback via both KeysForUser and UserByKeyHash.
			wantPol := ToolPolicy{
				AllowedTools:         []string{"read_*", "deploy_*"},
				DeniedTools:          []string{"delete_*"},
				ConfirmRequiredTools: []string{"deploy_*"},
			}
			updated, err := s.UpdateAPIKeyPolicy(ctx, alice.ID, keyA.ID, wantPol)
			if err != nil {
				t.Fatalf("UpdateAPIKeyPolicy: %v", err)
			}
			if !slices.Equal(updated.Policy.AllowedTools, wantPol.AllowedTools) ||
				!slices.Equal(updated.Policy.DeniedTools, wantPol.DeniedTools) ||
				!slices.Equal(updated.Policy.ConfirmRequiredTools, wantPol.ConfirmRequiredTools) {
				t.Fatalf("updated policy = %+v, want %+v", updated.Policy, wantPol)
			}
			_, resolved, err := s.UserByKeyHash(ctx, HashAPIKey(plainA))
			if err != nil {
				t.Fatalf("UserByKeyHash: %v", err)
			}
			if !slices.Equal(resolved.Policy.DeniedTools, wantPol.DeniedTools) {
				t.Fatalf("UserByKeyHash policy = %+v, want %+v", resolved.Policy, wantPol)
			}

			// Append hash-chained receipts for Alice and Bob (independent per-user chains).
			t0 := time.Date(2026, 12, 28, 16, 0, 0, 0, time.UTC)
			r1, err := s.AppendReceipt(ctx, &Receipt{
				UserID: alice.ID, KeyID: keyA.ID, Server: "srv", Tool: "read_file",
				Decision: DecisionAllow, Rule: "allow:read_*", Timestamp: t0,
			})
			if err != nil {
				t.Fatalf("AppendReceipt r1: %v", err)
			}
			r2, err := s.AppendReceipt(ctx, &Receipt{
				UserID: alice.ID, KeyID: keyA.ID, Server: "srv", Tool: "delete_file",
				Decision: DecisionDeny, Rule: "deny:delete_*", Timestamp: t0.Add(time.Second),
			})
			if err != nil {
				t.Fatalf("AppendReceipt r2: %v", err)
			}
			rb1, err := s.AppendReceipt(ctx, &Receipt{
				UserID: bob.ID, KeyID: keyB.ID, Server: "srv", Tool: "echo",
				Decision: DecisionAllow, Rule: "default:allow", Timestamp: t0.Add(2 * time.Second),
			})
			if err != nil {
				t.Fatalf("AppendReceipt rb1: %v", err)
			}

			if r1.Seq != 1 || r1.PrevHash != GenesisPrevHash {
				t.Fatalf("r1 = %+v, want seq=1 genesis prev_hash", r1)
			}
			if r2.Seq != 2 || r2.PrevHash != r1.Hash {
				t.Fatalf("r2 = %+v, want seq=2 prev_hash=%q", r2, r1.Hash)
			}
			if rb1.Seq != 1 || rb1.PrevHash != GenesisPrevHash {
				t.Fatalf("bob's chain should start at seq=1 genesis, got %+v", rb1)
			}

			// Query newest-first for Alice; reversing yields a valid chain.
			gotA, err := s.ReceiptsForUser(ctx, alice.ID, "", 10)
			if err != nil {
				t.Fatalf("ReceiptsForUser(alice): %v", err)
			}
			if len(gotA) != 2 || gotA[0].ID != r2.ID || gotA[1].ID != r1.ID {
				t.Fatalf("ReceiptsForUser(alice) = %+v, want [r2, r1]", gotA)
			}
			asc := []*Receipt{gotA[1], gotA[0]}
			if err := VerifyReceiptChain(asc); err != nil {
				t.Fatalf("VerifyReceiptChain(alice): %v", err)
			}
		})
	}
}

func TestSQLiteReceiptTamperDetection(t *testing.T) {
	encKey := []byte("0123456789abcdef0123456789abcdef")
	s, err := Open(filepath.Join(t.TempDir(), "tamper.db"), encKey)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = s.Close() }()

	ctx := context.Background()
	u, err := s.CreateUser(ctx, 9010, "tamperuser", "")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_, k, err := s.CreateAPIKey(ctx, u.ID, "k1")
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	t0 := time.Date(2026, 12, 28, 16, 0, 0, 0, time.UTC)
	r1, err := s.AppendReceipt(ctx, &Receipt{
		UserID: u.ID, KeyID: k.ID, Server: "srv", Tool: "delete_all",
		Decision: DecisionDeny, Rule: "deny:delete_*", Timestamp: t0,
	})
	if err != nil {
		t.Fatalf("AppendReceipt 1: %v", err)
	}
	if _, err := s.AppendReceipt(ctx, &Receipt{
		UserID: u.ID, KeyID: k.ID, Server: "srv", Tool: "read_ok",
		Decision: DecisionAllow, Rule: "default:allow", Timestamp: t0.Add(time.Second),
	}); err != nil {
		t.Fatalf("AppendReceipt 2: %v", err)
	}

	// Tamper directly with the SQLite row (changing deny -> allow).
	if _, err := s.db.ExecContext(ctx, `UPDATE policy_receipts SET decision = 'allow' WHERE id = ?`, r1.ID); err != nil {
		t.Fatalf("tamper SQL: %v", err)
	}

	got, err := s.ReceiptsForUser(ctx, u.ID, "", 10)
	if err != nil {
		t.Fatalf("ReceiptsForUser: %v", err)
	}
	slices.Reverse(got)
	if err := VerifyReceiptChain(got); !errors.Is(err, ErrReceiptTampered) {
		t.Fatalf("VerifyReceiptChain after SQL tamper = %v, want ErrReceiptTampered", err)
	}
}
