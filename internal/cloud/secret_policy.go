package cloud

import (
	"errors"
	"fmt"
	"strings"
)

// ErrInvalidSecretPolicy is returned when a per-key SecretGate policy specifies
// an unsupported enforcement mode.
var ErrInvalidSecretPolicy = errors.New("cloud: invalid secret policy")

// SecretMode controls deterministic SecretGate enforcement for an API key.
type SecretMode string

const (
	SecretModeOff    SecretMode = "off"
	SecretModeWarn   SecretMode = "warn"
	SecretModeBlock  SecretMode = "block"
	SecretModeRedact SecretMode = "redact"
)

// SecretPolicy configures per-API-key SecretGate scanning and enforcement on
// tool-call arguments and responses. An empty or "off" mode disables scanning
// with zero behavior change.
type SecretPolicy struct {
	Mode SecretMode `json:"mode"`
}

// EffectiveMode returns the normalized enforcement mode, defaulting empty to
// SecretModeOff.
func (p SecretPolicy) EffectiveMode() SecretMode {
	if p.Mode == "" {
		return SecretModeOff
	}
	return p.Mode
}

// IsEnabled reports whether secret scanning is active for this key.
func (p SecretPolicy) IsEnabled() bool {
	return p.EffectiveMode() != SecretModeOff
}

// Normalize returns a copy of p with Mode trimmed and lowercased. Empty Mode
// is normalized to SecretModeOff.
func (p SecretPolicy) Normalize() SecretPolicy {
	m := SecretMode(strings.ToLower(strings.TrimSpace(string(p.Mode))))
	if m == "" {
		m = SecretModeOff
	}
	return SecretPolicy{Mode: m}
}

// Validate checks that Mode is empty or one of off, warn, block, redact.
func (p SecretPolicy) Validate() error {
	switch p.EffectiveMode() {
	case SecretModeOff, SecretModeWarn, SecretModeBlock, SecretModeRedact:
		return nil
	default:
		return fmt.Errorf("%w: unsupported mode %q (must be off, warn, block, or redact)", ErrInvalidSecretPolicy, p.Mode)
	}
}

// Decision returns the PolicyDecision recorded on a receipt when this policy
// matches a secret, or empty when mode is off.
func (p SecretPolicy) Decision() PolicyDecision {
	switch p.EffectiveMode() {
	case SecretModeWarn:
		return DecisionSecretWarn
	case SecretModeBlock:
		return DecisionSecretBlock
	case SecretModeRedact:
		return DecisionSecretRedact
	default:
		return ""
	}
}

// IsSecretDecision reports whether d is a SecretGate receipt decision.
func IsSecretDecision(d PolicyDecision) bool {
	switch d {
	case DecisionSecretWarn, DecisionSecretBlock, DecisionSecretRedact:
		return true
	default:
		return false
	}
}

// SecretDetectorTypes returns the deduplicated detector types from findings in
// order of first appearance. Safe for error messages, headers, and logs.
func SecretDetectorTypes(findings []SecretFinding) []SecretDetectorType {
	if len(findings) == 0 {
		return nil
	}
	seen := make(map[SecretDetectorType]struct{}, len(findings))
	out := make([]SecretDetectorType, 0, len(findings))
	for _, f := range findings {
		if _, dup := seen[f.Type]; dup {
			continue
		}
		seen[f.Type] = struct{}{}
		out = append(out, f.Type)
	}
	return out
}

// FormatSecretDetectorList joins deduplicated detector types with ", ".
func FormatSecretDetectorList(findings []SecretFinding) string {
	types := SecretDetectorTypes(findings)
	if len(types) == 0 {
		return ""
	}
	parts := make([]string, len(types))
	for i, t := range types {
		parts[i] = string(t)
	}
	return strings.Join(parts, ", ")
}

// FormatSecretWarning builds a secret-free warning summary naming detector
// types and locations only — never the secret value.
func FormatSecretWarning(location string, findings []SecretFinding) string {
	if len(findings) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(findings))
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		item := fmt.Sprintf("%s at %s", f.Type, f.Path)
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		parts = append(parts, item)
	}
	if location == "" {
		return fmt.Sprintf("secret detected (%s)", strings.Join(parts, ", "))
	}
	return fmt.Sprintf("secret detected in %s (%s)", location, strings.Join(parts, ", "))
}
