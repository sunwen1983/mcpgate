package cloud

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestSecretPolicyValidationNormalizationAndDecisions(t *testing.T) {
	// Zero value defaults to off and is disabled.
	var empty SecretPolicy
	if empty.EffectiveMode() != SecretModeOff {
		t.Fatalf("empty.EffectiveMode() = %q, want %q", empty.EffectiveMode(), SecretModeOff)
	}
	if empty.IsEnabled() {
		t.Fatal("empty SecretPolicy should not be enabled")
	}
	if err := empty.Validate(); err != nil {
		t.Fatalf("empty.Validate() = %v, want nil", err)
	}

	cases := []struct {
		raw          SecretMode
		wantMode     SecretMode
		wantEnabled  bool
		wantDecision PolicyDecision
	}{
		{"", SecretModeOff, false, ""},
		{"off", SecretModeOff, false, ""},
		{"  OFF  ", SecretModeOff, false, ""},
		{"warn", SecretModeWarn, true, DecisionSecretWarn},
		{"WARN", SecretModeWarn, true, DecisionSecretWarn},
		{"block", SecretModeBlock, true, DecisionSecretBlock},
		{"redact", SecretModeRedact, true, DecisionSecretRedact},
	}
	for _, tc := range cases {
		p := SecretPolicy{Mode: tc.raw}.Normalize()
		if err := p.Validate(); err != nil {
			t.Errorf("SecretPolicy{%q}.Normalize().Validate() = %v, want nil", tc.raw, err)
		}
		if p.EffectiveMode() != tc.wantMode {
			t.Errorf("raw=%q EffectiveMode() = %q, want %q", tc.raw, p.EffectiveMode(), tc.wantMode)
		}
		if p.IsEnabled() != tc.wantEnabled {
			t.Errorf("raw=%q IsEnabled() = %v, want %v", tc.raw, p.IsEnabled(), tc.wantEnabled)
		}
		if p.Decision() != tc.wantDecision {
			t.Errorf("raw=%q Decision() = %q, want %q", tc.raw, p.Decision(), tc.wantDecision)
		}
	}

	for _, bad := range []SecretMode{"allow", "deny", "mask", "strict", "on"} {
		p := SecretPolicy{Mode: bad}
		if err := p.Validate(); !errors.Is(err, ErrInvalidSecretPolicy) {
			t.Errorf("SecretPolicy{%q}.Validate() = %v, want ErrInvalidSecretPolicy", bad, err)
		}
	}

	// IsSecretDecision classifies only secret_* receipt decisions.
	for _, d := range []PolicyDecision{DecisionSecretWarn, DecisionSecretBlock, DecisionSecretRedact} {
		if !IsSecretDecision(d) {
			t.Errorf("IsSecretDecision(%q) = false, want true", d)
		}
	}
	for _, d := range []PolicyDecision{DecisionAllow, DecisionDeny, DecisionConfirm, DecisionBudgetWarn, DecisionBudgetDeny} {
		if IsSecretDecision(d) {
			t.Errorf("IsSecretDecision(%q) = true, want false", d)
		}
	}
}

func TestStoreSecretPolicyPersistenceAndReceipts(t *testing.T) {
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
				s, err := Open(filepath.Join(t.TempDir(), "secret_policy.db"), encKey)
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

			alice, err := s.CreateUser(ctx, 9201, "alice", "")
			if err != nil {
				t.Fatalf("CreateUser alice: %v", err)
			}
			bob, err := s.CreateUser(ctx, 9202, "bob", "")
			if err != nil {
				t.Fatalf("CreateUser bob: %v", err)
			}
			plainA, keyA, err := s.CreateAPIKey(ctx, alice.ID, "agent-a")
			if err != nil {
				t.Fatalf("CreateAPIKey alice: %v", err)
			}

			// New key defaults to mode=off (unconfigured).
			if keyA.SecretPolicy.IsEnabled() || keyA.SecretPolicy.EffectiveMode() != SecretModeOff {
				t.Fatalf("new key secret policy = %+v, want off", keyA.SecretPolicy)
			}

			// Cross-tenant update fails with ErrNotFound.
			if _, err := s.UpdateAPIKeySecretPolicy(ctx, bob.ID, keyA.ID, SecretPolicy{Mode: SecretModeBlock}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("cross-tenant UpdateAPIKeySecretPolicy = %v, want ErrNotFound", err)
			}

			// Invalid mode fails with ErrInvalidSecretPolicy.
			if _, err := s.UpdateAPIKeySecretPolicy(ctx, alice.ID, keyA.ID, SecretPolicy{Mode: "bogus"}); !errors.Is(err, ErrInvalidSecretPolicy) {
				t.Fatalf("invalid UpdateAPIKeySecretPolicy = %v, want ErrInvalidSecretPolicy", err)
			}

			// Round-trip all valid modes and confirm UserByKeyHash + KeysForUser see updates.
			for _, mode := range []SecretMode{SecretModeWarn, SecretModeBlock, SecretModeRedact, SecretModeOff} {
				updated, err := s.UpdateAPIKeySecretPolicy(ctx, alice.ID, keyA.ID, SecretPolicy{Mode: mode})
				if err != nil {
					t.Fatalf("UpdateAPIKeySecretPolicy(%q): %v", mode, err)
				}
				if updated.SecretPolicy.EffectiveMode() != mode {
					t.Fatalf("updated mode = %q, want %q", updated.SecretPolicy.EffectiveMode(), mode)
				}
				_, resolved, err := s.UserByKeyHash(ctx, HashAPIKey(plainA))
				if err != nil {
					t.Fatalf("UserByKeyHash: %v", err)
				}
				if resolved.SecretPolicy.EffectiveMode() != mode {
					t.Fatalf("UserByKeyHash mode = %q, want %q", resolved.SecretPolicy.EffectiveMode(), mode)
				}
				keys, err := s.KeysForUser(ctx, alice.ID)
				if err != nil || len(keys) != 1 || keys[0].SecretPolicy.EffectiveMode() != mode {
					t.Fatalf("KeysForUser = (%+v, %v), want mode %q", keys, err, mode)
				}
			}

			// Secret receipts verify cleanly inside the shared hash-chained receipt log.
			t0 := time.Date(2026, 12, 29, 15, 0, 0, 0, time.UTC)
			rule := FormatSecretRule([]SecretFinding{{
				Type:        DetectorAWSAccessKey,
				Path:        "arguments.text",
				Fingerprint: "deadbeef",
			}})
			for i, dec := range []PolicyDecision{DecisionAllow, DecisionSecretWarn, DecisionSecretBlock, DecisionSecretRedact} {
				rRule := rule
				if dec == DecisionAllow {
					rRule = "default:allow"
				}
				if _, err := s.AppendReceipt(ctx, &Receipt{
					UserID: alice.ID, KeyID: keyA.ID, Server: "srv", Tool: "echo",
					Decision: dec, Rule: rRule, Timestamp: t0.Add(time.Duration(i) * time.Second),
				}); err != nil {
					t.Fatalf("AppendReceipt(%q): %v", dec, err)
				}
			}
			recs, err := s.ReceiptsForUser(ctx, alice.ID, "", 10)
			if err != nil {
				t.Fatalf("ReceiptsForUser: %v", err)
			}
			if len(recs) != 4 {
				t.Fatalf("receipts len = %d, want 4", len(recs))
			}
			slices.Reverse(recs)
			if err := VerifyReceiptChain(recs); err != nil {
				t.Fatalf("VerifyReceiptChain with secret decisions: %v", err)
			}
		})
	}
}
