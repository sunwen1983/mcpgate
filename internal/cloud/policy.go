package cloud

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// ErrInvalidPolicy is returned when a tool policy contains an invalid glob pattern.
var ErrInvalidPolicy = errors.New("cloud: invalid tool policy")

// errReceiptRequiredFields is returned when AppendReceipt is missing required fields.
var errReceiptRequiredFields = errors.New("cloud: receipt user_id, key_id, tool, and decision are required")

// ErrReceiptTampered is returned when a receipt hash or hash-chain link does not verify.
var ErrReceiptTampered = errors.New("cloud: receipt chain verification failed")

// GenesisPrevHash is the prev_hash of the first receipt (seq == 1) in a user's chain.
const GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

// PolicyDecision is the deterministic gatekeeper verdict for a tool call.
type PolicyDecision string

const (
	DecisionAllow        PolicyDecision = "allow"
	DecisionDeny         PolicyDecision = "deny"
	DecisionConfirm      PolicyDecision = "confirm"
	DecisionBudgetWarn   PolicyDecision = "budget_warn"
	DecisionBudgetDeny   PolicyDecision = "budget_deny"
	DecisionSecretWarn   PolicyDecision = "secret_warn"
	DecisionSecretBlock  PolicyDecision = "secret_block"
	DecisionSecretRedact PolicyDecision = "secret_redact"
)

// ToolPolicy configures per-API-key tool access rules using glob patterns.
// Empty lists allow all tools by default. DeniedTools always wins over
// AllowedTools and ConfirmRequiredTools.
type ToolPolicy struct {
	AllowedTools         []string `json:"allowed_tools"`
	DeniedTools          []string `json:"denied_tools"`
	ConfirmRequiredTools []string `json:"confirm_required_tools"`
}

// PolicyResult is the deterministic outcome of evaluating a ToolPolicy
// against a tool name.
type PolicyResult struct {
	Decision PolicyDecision
	Rule     string
}

// IsEmpty reports whether no allow, deny, or confirm rules are configured.
func (p ToolPolicy) IsEmpty() bool {
	return len(p.AllowedTools) == 0 && len(p.DeniedTools) == 0 && len(p.ConfirmRequiredTools) == 0
}

// Normalize returns a copy of p with whitespace trimmed and empty patterns removed.
func (p ToolPolicy) Normalize() ToolPolicy {
	return ToolPolicy{
		AllowedTools:         normalizePatterns(p.AllowedTools),
		DeniedTools:          normalizePatterns(p.DeniedTools),
		ConfirmRequiredTools: normalizePatterns(p.ConfirmRequiredTools),
	}
}

func normalizePatterns(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		if s := strings.TrimSpace(raw); s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Validate checks that every glob pattern in p is syntactically valid.
func (p ToolPolicy) Validate() error {
	for _, list := range []struct {
		name     string
		patterns []string
	}{
		{"allowed_tools", p.AllowedTools},
		{"denied_tools", p.DeniedTools},
		{"confirm_required_tools", p.ConfirmRequiredTools},
	} {
		for _, pat := range list.patterns {
			if err := validateGlob(pat); err != nil {
				return fmt.Errorf("%w: %s pattern %q: %v", ErrInvalidPolicy, list.name, pat, err)
			}
		}
	}
	return nil
}

// Evaluate applies deterministic per-key policy precedence to tool:
//  1. DeniedTools always wins (even when confirmed).
//  2. If AllowedTools is non-empty, tool must match at least one pattern.
//  3. If ConfirmRequiredTools matches, confirmed calls are allowed;
//     unconfirmed calls return DecisionConfirm.
//  4. Otherwise allowed (matching allow rule or default:allow).
func (p ToolPolicy) Evaluate(tool string, confirmed bool) PolicyResult {
	for _, pat := range p.DeniedTools {
		if matchGlob(pat, tool) {
			return PolicyResult{Decision: DecisionDeny, Rule: "deny:" + pat}
		}
	}
	matchedAllow := ""
	if len(p.AllowedTools) > 0 {
		for _, pat := range p.AllowedTools {
			if matchGlob(pat, tool) {
				matchedAllow = pat
				break
			}
		}
		if matchedAllow == "" {
			return PolicyResult{Decision: DecisionDeny, Rule: "not_in_allowed_tools"}
		}
	}
	for _, pat := range p.ConfirmRequiredTools {
		if matchGlob(pat, tool) {
			if confirmed {
				return PolicyResult{Decision: DecisionAllow, Rule: "confirm:" + pat + ":confirmed"}
			}
			return PolicyResult{Decision: DecisionConfirm, Rule: "confirm:" + pat}
		}
	}
	if matchedAllow != "" {
		return PolicyResult{Decision: DecisionAllow, Rule: "allow:" + matchedAllow}
	}
	return PolicyResult{Decision: DecisionAllow, Rule: "default:allow"}
}

// validateGlob checks glob syntax using path.Match semantics (character
// classes, escapes), allowing '/' to be matched like any other character.
func validateGlob(pattern string) error {
	if strings.ContainsRune(pattern, '\x00') {
		return errors.New("pattern must not contain NUL byte")
	}
	_, err := path.Match(pattern, "")
	return err
}

// matchGlob matches tool name against a glob pattern where '*' matches any
// sequence of runes (including '/'), '?' matches any single rune, and '[...]'
// matches character classes per path.Match.
func matchGlob(pattern, name string) bool {
	if strings.ContainsRune(pattern, '\x00') || strings.ContainsRune(name, '\x00') {
		return false
	}
	if !strings.ContainsRune(name, '/') && !strings.ContainsRune(pattern, '/') {
		ok, _ := path.Match(pattern, name)
		return ok
	}
	// Replace '/' with NUL so '*' spans '/' while retaining path.Match semantics.
	ok, _ := path.Match(
		strings.ReplaceAll(pattern, "/", "\x00"),
		strings.ReplaceAll(name, "/", "\x00"),
	)
	return ok
}

// Receipt is one append-only evidence record for a tool-call policy decision.
// KeyID is the opaque key ID (k_...), never the secret API key or its hash.
type Receipt struct {
	ID        string         `json:"id"`
	Seq       int64          `json:"seq"`
	UserID    string         `json:"user_id"`
	KeyID     string         `json:"key_id"`
	Server    string         `json:"server"`
	Tool      string         `json:"tool"`
	Decision  PolicyDecision `json:"decision"`
	Rule      string         `json:"rule"`
	Timestamp time.Time      `json:"timestamp"`
	PrevHash  string         `json:"prev_hash"`
	Hash      string         `json:"hash"`
}

// ComputeReceiptHash computes the hex-encoded SHA-256 over prev_hash and all
// receipt fields using a canonical JSON array so field boundaries cannot collide.
func ComputeReceiptHash(r Receipt) string {
	payload, _ := json.Marshal([]any{
		r.ID,
		r.Seq,
		r.UserID,
		r.KeyID,
		r.Server,
		r.Tool,
		string(r.Decision),
		r.Rule,
		formatTime(r.Timestamp),
		r.PrevHash,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// VerifyReceiptChain verifies a complete ordered (seq ascending, starting at
// seq == 1) receipt chain for one user. It checks genesis prev_hash,
// consecutive sequence numbers, prev_hash linkage, and each SHA-256 digest.
func VerifyReceiptChain(receipts []*Receipt) error {
	for i, r := range receipts {
		if r == nil {
			return fmt.Errorf("%w: nil receipt at index %d", ErrReceiptTampered, i)
		}
		if i == 0 {
			if r.Seq != 1 {
				return fmt.Errorf("%w: chain must start at seq 1, got %d", ErrReceiptTampered, r.Seq)
			}
			if r.PrevHash != GenesisPrevHash {
				return fmt.Errorf("%w: genesis receipt seq 1 has invalid prev_hash %q", ErrReceiptTampered, r.PrevHash)
			}
		} else {
			prev := receipts[i-1]
			if r.Seq != prev.Seq+1 {
				return fmt.Errorf("%w: non-consecutive seq %d after %d", ErrReceiptTampered, r.Seq, prev.Seq)
			}
			if r.PrevHash != prev.Hash {
				return fmt.Errorf("%w: prev_hash mismatch at seq %d", ErrReceiptTampered, r.Seq)
			}
		}
		want := ComputeReceiptHash(*r)
		if r.Hash != want {
			return fmt.Errorf("%w: hash mismatch at seq %d", ErrReceiptTampered, r.Seq)
		}
	}
	return nil
}

func cloneToolPolicy(p ToolPolicy) ToolPolicy {
	var out ToolPolicy
	if p.AllowedTools != nil {
		out.AllowedTools = append([]string(nil), p.AllowedTools...)
	}
	if p.DeniedTools != nil {
		out.DeniedTools = append([]string(nil), p.DeniedTools...)
	}
	if p.ConfirmRequiredTools != nil {
		out.ConfirmRequiredTools = append([]string(nil), p.ConfirmRequiredTools...)
	}
	return out
}

func cloneReceipt(r *Receipt) *Receipt {
	if r == nil {
		return nil
	}
	cp := *r
	cp.Timestamp = r.Timestamp.UTC()
	return &cp
}
