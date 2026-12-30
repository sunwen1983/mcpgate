package cloud

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
)

// SecretDetectorType identifies the deterministic detector rule that matched
// a secret span. It is safe to include in receipts, logs, warning headers,
// JSON-RPC error messages, and [REDACTED:<type>] placeholders.
type SecretDetectorType string

const (
	DetectorAWSAccessKey       SecretDetectorType = "aws_access_key"
	DetectorGitHubToken        SecretDetectorType = "github_token"
	DetectorStripeKey          SecretDetectorType = "stripe_key"
	DetectorOpenAIAnthropicKey SecretDetectorType = "openai_anthropic_key"
	DetectorPrivateKey         SecretDetectorType = "private_key"
	DetectorJWT                SecretDetectorType = "jwt"
	DetectorHighEntropyAssign  SecretDetectorType = "high_entropy_assignment"

	// HighEntropyMinLength and HighEntropyMinBitsPerByte are the documented
	// thresholds for the generic high-entropy assignment detector.
	HighEntropyMinLength      = 16
	HighEntropyMinBitsPerByte = 3.6
)

// SecretFinding describes one detected secret without retaining the secret
// value itself. Fingerprint is the first 8 hex characters (32 bits) of
// SHA-256(matched_span), used solely for deduplicating repeated leaks.
//
// Why truncated 8-hex SHA-256 instead of a full hash?
// A full 256-bit SHA-256 digest of a structured or low-entropy credential
// allows offline dictionary/brute-force confirmation if audit receipts are
// exposed. Truncating to 32 bits makes the fingerprint non-reversible and
// non-identifying across the keyspace while remaining sufficient to group
// duplicate exposures within a tenant's recent events.
type SecretFinding struct {
	Type        SecretDetectorType `json:"type"`
	Path        string             `json:"path"`
	Fingerprint string             `json:"fingerprint"`
}

type secretSpan struct {
	finding SecretFinding
	start   int
	end     int
}

var (
	reAWSAccessKey   = regexp.MustCompile(`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}`)
	reGitHubToken    = regexp.MustCompile(`(?:ghp_[A-Za-z0-9]{36,255}|gho_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{30,255})`)
	reStripeKey      = regexp.MustCompile(`(?:sk_live|sk_test|whsec)_[A-Za-z0-9]{24,255}`)
	reOpenAIKey      = regexp.MustCompile(`sk-(?:ant-[A-Za-z0-9_-]{20,255}|proj-[A-Za-z0-9_-]{20,255}|[A-Za-z0-9_-]{24,255})`)
	rePrivateKeyFull = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	rePrivateKeyHead = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[ \t]*\r?\n[A-Za-z0-9+/=\r\n]{24,}`)
	reJWT            = regexp.MustCompile(`ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}`)
	reSecretAssign   = regexp.MustCompile(`(?i)\b[a-z0-9_.-]*(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[ \t]*[:=][ \t]*["']?([^\s"'` + "`" + `,;]{16,256})["']?`)
	reSensitiveKey   = regexp.MustCompile(`(?i)(?:^|[._-])(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)(?:$|[._-])`)
	reUUID           = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	rePureHex        = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

func isTokenBoundaryByte(b byte) bool {
	return !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_')
}

func hasTokenBoundaries(s string, start, end int) bool {
	if start > 0 && !isTokenBoundaryByte(s[start-1]) {
		return false
	}
	if end < len(s) && !isTokenBoundaryByte(s[end]) {
		return false
	}
	return true
}

// SecretFingerprint computes the truncated 8-hex-char (32-bit) SHA-256
// fingerprint of a matched secret for non-reversible deduplication only.
func SecretFingerprint(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:8]
}

// shannonEntropy computes Shannon entropy in bits per byte.
func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func isValidOpenAIAnthropicKey(raw string) bool {
	body := strings.TrimPrefix(raw, "sk-")
	if reUUID.MatchString(body) {
		return false
	}
	if strings.HasPrefix(body, "ant-") || strings.HasPrefix(body, "proj-") {
		return shannonEntropy(body) >= 3.2
	}
	var hasUpper, hasLower, hasDigit bool
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	return classes >= 2 && shannonEntropy(body) >= 3.5
}

func isValidJWT(raw string) bool {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return false
	}
	if _, hasAlg := hdr["alg"]; !hasAlg {
		if _, hasTyp := hdr["typ"]; !hasTyp {
			return false
		}
	}
	payBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var pay map[string]any
	return json.Unmarshal(payBytes, &pay) == nil
}

func isPureHexHash(v string) bool {
	if !rePureHex.MatchString(v) {
		return false
	}
	switch len(v) {
	case 32, 40, 64, 128: // MD5, SHA-1, SHA-256, SHA-512
		return true
	default:
		return false
	}
}

func isHighEntropySecretValue(v string) bool {
	if len(v) < HighEntropyMinLength {
		return false
	}
	if strings.HasPrefix(v, "[REDACTED:") {
		return false
	}
	if reUUID.MatchString(v) || isPureHexHash(v) {
		return false
	}
	lower := strings.ToLower(v)
	for _, marker := range []string{"placeholder", "example", "changeme", "not-a-real-secret", "your_api_key", "your-api-key"} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSymbol {
		classes++
	}
	if classes < 2 {
		return false
	}
	// Require either 3+ character classes (e.g., upper+lower+digit) or
	// high entropy (>= 3.8) with at least one digit/upper so lowercase
	// hyphenated English phrases never trigger false positives.
	ent := shannonEntropy(v)
	if classes >= 3 {
		return ent >= HighEntropyMinBitsPerByte
	}
	return (hasDigit || hasUpper) && ent >= 3.8
}

func spanOverlaps(existing []secretSpan, start, end int) bool {
	for _, sp := range existing {
		if start < sp.end && end > sp.start {
			return true
		}
	}
	return false
}

func detectSpans(path, s string) []secretSpan {
	if s == "" {
		return nil
	}
	var spans []secretSpan
	addRegex := func(re *regexp.Regexp, typ SecretDetectorType, boundary bool, validate func(string) bool) {
		for _, idx := range re.FindAllStringIndex(s, -1) {
			start, end := idx[0], idx[1]
			if boundary && !hasTokenBoundaries(s, start, end) {
				continue
			}
			if spanOverlaps(spans, start, end) {
				continue
			}
			raw := s[start:end]
			if validate != nil && !validate(raw) {
				continue
			}
			spans = append(spans, secretSpan{
				finding: SecretFinding{
					Type:        typ,
					Path:        path,
					Fingerprint: SecretFingerprint(raw),
				},
				start: start,
				end:   end,
			})
		}
	}

	// Specific, structured detectors run first and claim their spans so
	// generic high-entropy assignment detection never double-reports them.
	addRegex(rePrivateKeyFull, DetectorPrivateKey, false, nil)
	addRegex(rePrivateKeyHead, DetectorPrivateKey, false, nil)
	addRegex(reAWSAccessKey, DetectorAWSAccessKey, true, nil)
	addRegex(reGitHubToken, DetectorGitHubToken, true, nil)
	addRegex(reStripeKey, DetectorStripeKey, true, nil)
	addRegex(reOpenAIKey, DetectorOpenAIAnthropicKey, true, isValidOpenAIAnthropicKey)
	addRegex(reJWT, DetectorJWT, true, isValidJWT)

	for _, match := range reSecretAssign.FindAllStringSubmatchIndex(s, -1) {
		if len(match) < 4 || match[2] < 0 || match[3] < 0 {
			continue
		}
		start, end := match[2], match[3]
		if spanOverlaps(spans, start, end) {
			continue
		}
		raw := s[start:end]
		if !isHighEntropySecretValue(raw) {
			continue
		}
		spans = append(spans, secretSpan{
			finding: SecretFinding{
				Type:        DetectorHighEntropyAssign,
				Path:        path,
				Fingerprint: SecretFingerprint(raw),
			},
			start: start,
			end:   end,
		})
	}

	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})
	return spans
}

// ScanText scans a single string value at path for deterministic secret
// patterns and returns findings containing detector type, location, and
// non-reversible 8-hex SHA-256 fingerprint (never the secret value).
func ScanText(path, s string) []SecretFinding {
	spans := detectSpans(path, s)
	if len(spans) == 0 {
		return nil
	}
	out := make([]SecretFinding, 0, len(spans))
	for _, sp := range spans {
		out = append(out, sp.finding)
	}
	return out
}

// FormatSecretRule formats deduplicated findings into a deterministic receipt
// rule string ("secret:<type>@<path>#<fp8>,...") containing only detector
// types, paths, and truncated 8-hex fingerprints — never secret values.
func FormatSecretRule(findings []SecretFinding) string {
	if len(findings) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(findings))
	parts := make([]string, 0, len(findings))
	for _, f := range findings {
		token := fmt.Sprintf("%s@%s#%s", f.Type, f.Path, f.Fingerprint)
		if _, dup := seen[token]; dup {
			continue
		}
		seen[token] = struct{}{}
		parts = append(parts, token)
	}
	return "secret:" + strings.Join(parts, ",")
}

// ParseSecretRule parses a receipt rule formatted by FormatSecretRule back
// into SecretFinding metadata for API/dashboard display.
func ParseSecretRule(rule string) []SecretFinding {
	if !strings.HasPrefix(rule, "secret:") {
		return nil
	}
	body := strings.TrimPrefix(rule, "secret:")
	if body == "" {
		return nil
	}
	var out []SecretFinding
	for _, item := range strings.Split(body, ",") {
		at := strings.IndexByte(item, '@')
		hash := strings.LastIndexByte(item, '#')
		if at <= 0 || hash <= at+1 || hash >= len(item)-1 {
			continue
		}
		out = append(out, SecretFinding{
			Type:        SecretDetectorType(item[:at]),
			Path:        item[at+1 : hash],
			Fingerprint: item[hash+1:],
		})
	}
	return out
}

func redactTextWithSpans(s string, spans []secretSpan) string {
	if len(spans) == 0 {
		return s
	}
	var b strings.Builder
	cursor := 0
	for _, sp := range spans {
		if sp.start < cursor || sp.end > len(s) {
			continue
		}
		b.WriteString(s[cursor:sp.start])
		b.WriteString("[REDACTED:")
		b.WriteString(string(sp.finding.Type))
		b.WriteByte(']')
		cursor = sp.end
	}
	b.WriteString(s[cursor:])
	return b.String()
}

func scanStringField(path, keyName, s string, redact bool) (string, []SecretFinding) {
	spans := detectSpans(path, s)
	if len(spans) == 0 && keyName != "" && reSensitiveKey.MatchString(keyName) {
		trimmed := strings.TrimSpace(s)
		if !strings.ContainsAny(trimmed, " \t\r\n") && isHighEntropySecretValue(trimmed) {
			start := strings.Index(s, trimmed)
			spans = []secretSpan{{
				finding: SecretFinding{
					Type:        DetectorHighEntropyAssign,
					Path:        path,
					Fingerprint: SecretFingerprint(trimmed),
				},
				start: start,
				end:   start + len(trimmed),
			}}
		}
	}
	if len(spans) == 0 {
		return s, nil
	}
	findings := make([]SecretFinding, 0, len(spans))
	for _, sp := range spans {
		findings = append(findings, sp.finding)
	}
	if !redact {
		return s, findings
	}
	return redactTextWithSpans(s, spans), findings
}

// ScanAndRedactValue walks an arbitrary JSON-decoded value rooted at rootPath
// in deterministic sorted-key order. When redact is true, it returns a copy
// with every matched secret span replaced by "[REDACTED:<type>]" without
// mutating the input value. When redact is false, it returns v untouched
// alongside any findings.
func ScanAndRedactValue(rootPath string, v any, redact bool) (any, []SecretFinding) {
	var findings []SecretFinding
	out := walkSecretValue(rootPath, "", v, redact, &findings)
	return out, findings
}

func walkSecretValue(path, keyName string, v any, redact bool, findings *[]SecretFinding) any {
	switch val := v.(type) {
	case string:
		next, found := scanStringField(path, keyName, val, redact)
		if len(found) > 0 {
			*findings = append(*findings, found...)
		}
		return next
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out map[string]any
		if redact {
			out = make(map[string]any, len(val))
		}
		for _, k := range keys {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			child := walkSecretValue(childPath, k, val[k], redact, findings)
			if redact {
				out[k] = child
			}
		}
		if redact {
			return out
		}
		return val
	case []any:
		var out []any
		if redact {
			out = make([]any, len(val))
		}
		for i, elem := range val {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			child := walkSecretValue(childPath, "", elem, redact, findings)
			if redact {
				out[i] = child
			}
		}
		if redact {
			return out
		}
		return val
	default:
		return v
	}
}

// ScanConfigText performs an AuditGate-style static scan of raw configuration
// text (YAML, JSON, .env), reporting line-numbered paths without ever
// returning the secret value.
func ScanConfigText(source, content string) []SecretFinding {
	if content == "" {
		return nil
	}
	if source == "" {
		source = "config"
	}
	spans := detectSpans(source, content)
	if len(spans) == 0 {
		return nil
	}
	out := make([]SecretFinding, 0, len(spans))
	for _, sp := range spans {
		line := 1 + strings.Count(content[:sp.start], "\n")
		f := sp.finding
		f.Path = fmt.Sprintf("%s:line:%d", source, line)
		out = append(out, f)
	}
	return out
}

// AuditServerConfig performs an AuditGate-style static check on a cloud
// Server's plaintext fields (URL and custom Headers) for accidentally embedded
// secrets. Encrypted credential fields (AuthToken, AuthUser, AuthPass) are
// intentionally excluded because they are AES-256-GCM encrypted at rest.
func AuditServerConfig(srv *Server) []SecretFinding {
	if srv == nil {
		return nil
	}
	prefix := "server." + srv.Name
	var out []SecretFinding
	if srv.URL != "" {
		out = append(out, ScanText(prefix+".url", srv.URL)...)
	}
	if len(srv.Headers) > 0 {
		names := make([]string, 0, len(srv.Headers))
		for k := range srv.Headers {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			_, found := scanStringField(prefix+".headers."+k, k, srv.Headers[k], false)
			out = append(out, found...)
		}
	}
	return out
}
