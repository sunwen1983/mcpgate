package cloud

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestScanTextProviderTokenDetectors(t *testing.T) {
	// Construct synthetic test tokens via concatenation so GitHub push protection
	// or static scanners on the repo never mistake test fixtures for live secrets.
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	awsTempKey := "ASIA" + "1234567890ABCDEF"
	ghClassic := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
	ghOAuth := "gho_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	ghFine := "github_pat_" + "11ABCDEFG0123456789abc_DEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz1"
	stripeLive := "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
	stripeTest := "sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc"
	stripeWhsec := "whsec_" + "1234567890abcdefghijklmnop"
	openaiKey := "sk-" + "proj-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"
	anthropicKey := "sk-" + "ant-api03-AbCdEf1234567890GhIjKlMnOpQrStUvWxYz"

	positives := []struct {
		name     string
		input    string
		wantType SecretDetectorType
		wantRaw  string
	}{
		{"aws_akia", "aws_key=" + awsKey, DetectorAWSAccessKey, awsKey},
		{"aws_asia", "using " + awsTempKey + " for session", DetectorAWSAccessKey, awsTempKey},
		{"github_ghp", "token " + ghClassic, DetectorGitHubToken, ghClassic},
		{"github_gho", "Authorization: Bearer " + ghOAuth, DetectorGitHubToken, ghOAuth},
		{"github_pat", "pat=" + ghFine, DetectorGitHubToken, ghFine},
		{"stripe_live", "key=" + stripeLive, DetectorStripeKey, stripeLive},
		{"stripe_test", "key=" + stripeTest, DetectorStripeKey, stripeTest},
		{"stripe_whsec", "sig=" + stripeWhsec, DetectorStripeKey, stripeWhsec},
		{"openai_sk_proj", "OPENAI=" + openaiKey, DetectorOpenAIAnthropicKey, openaiKey},
		{"anthropic_sk_ant", "ANTHROPIC=" + anthropicKey, DetectorOpenAIAnthropicKey, anthropicKey},
	}

	for _, tc := range positives {
		t.Run("pos_"+tc.name, func(t *testing.T) {
			findings := ScanText("arguments.text", tc.input)
			if len(findings) != 1 {
				t.Fatalf("ScanText(%q) returned %d findings (%+v), want 1", tc.name, len(findings), findings)
			}
			f := findings[0]
			if f.Type != tc.wantType {
				t.Errorf("Type = %q, want %q", f.Type, tc.wantType)
			}
			if f.Path != "arguments.text" {
				t.Errorf("Path = %q, want arguments.text", f.Path)
			}
			// Independent SHA-256 first-8-hex verification.
			sum := sha256.Sum256([]byte(tc.wantRaw))
			wantFP := hex.EncodeToString(sum[:])[:8]
			if f.Fingerprint != wantFP {
				t.Errorf("Fingerprint = %q, want %q", f.Fingerprint, wantFP)
			}
			if len(f.Fingerprint) != 8 {
				t.Errorf("Fingerprint len = %d, want 8", len(f.Fingerprint))
			}
			// Secret value must NEVER appear in the finding's rule or summary.
			rule := FormatSecretRule(findings)
			if strings.Contains(rule, tc.wantRaw) {
				t.Errorf("FormatSecretRule leaked raw secret: %q", rule)
			}
		})
	}

	negatives := []struct {
		name  string
		input string
	}{
		{"uuid", "request_id=550e8400-e29b-41d4-a716-446655440000"},
		{"sha256_hash", "digest=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"normal_prose", "Please explain how AWS AKIA keys, ghp_ tokens, sk_live_ keys, and sk- prefixes work in docs."},
		{"aws_lowercase", "akiaiosfodnn7example"},
		{"aws_embedded", "XAKIAIOSFODNN7EXAMPLE1"},
		{"github_too_short", "ghp_short123"},
		{"stripe_publishable", "pk_live_51AbCdEfGhIjKlMnOpQrStUvWx"},
		{"stripe_too_short", "sk_live_short"},
		{"sk_uuid_slug", "sk-550e8400-e29b-41d4-a716-446655440000"},
		{"sk_kebab_prose", "sk-this-is-a-normal-english-kebab-slug"},
	}

	for _, tc := range negatives {
		t.Run("neg_"+tc.name, func(t *testing.T) {
			findings := ScanText("arguments.text", tc.input)
			if len(findings) != 0 {
				t.Errorf("ScanText(%q) unexpectedly matched %+v", tc.input, findings)
			}
		})
	}
}

func TestScanTextPrivateKeyJWTAndHighEntropyDetectors(t *testing.T) {
	rsaPEM := "-----BEGIN " + "RSA PRIVATE KEY-----\n" +
		"MIIEowIBAAKCAQEAnFakeTestKeyMaterial0123456789abcdef\n" +
		"-----END " + "RSA PRIVATE KEY-----"
	edPEM := "-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" +
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n" +
		"-----END " + "OPENSSH PRIVATE KEY-----"
	pkcs8PEM := "-----BEGIN " + "PRIVATE KEY-----\n" +
		"MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQ==\n" +
		"-----END " + "PRIVATE KEY-----"
	// Standard HS256 JWT: {"alg":"HS256","typ":"JWT"}.{"sub":"1234567890","name":"Jane"}.<sig>
	sampleJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
		".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkphbmUifQ" +
		".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	highEntropyAPIKey := "k9Xm2pQ8vR4wN7zB3cF6jL1t"
	highEntropySecret := "S3cr3t!V4lu3#9xKmPq2wR7zB"
	highEntropyPass := "pA9$mK2#xQ7!vN4@rL8z"

	positives := []struct {
		name     string
		input    string
		wantType SecretDetectorType
		wantRaw  string
	}{
		{"pem_rsa", "key:\n" + rsaPEM, DetectorPrivateKey, rsaPEM},
		{"pem_openssh", edPEM, DetectorPrivateKey, edPEM},
		{"pem_pkcs8", pkcs8PEM, DetectorPrivateKey, pkcs8PEM},
		{"jwt_bearer", "Authorization: Bearer " + sampleJWT, DetectorJWT, sampleJWT},
		{"assign_api_key", "api_key=" + highEntropyAPIKey, DetectorHighEntropyAssign, highEntropyAPIKey},
		{"assign_secret_quoted", `secret="` + highEntropySecret + `"`, DetectorHighEntropyAssign, highEntropySecret},
		{"assign_password_colon", "password: " + highEntropyPass, DetectorHighEntropyAssign, highEntropyPass},
	}

	for _, tc := range positives {
		t.Run("pos_"+tc.name, func(t *testing.T) {
			findings := ScanText("arguments.payload", tc.input)
			if len(findings) != 1 {
				t.Fatalf("ScanText(%q) returned %d findings (%+v), want 1", tc.name, len(findings), findings)
			}
			if findings[0].Type != tc.wantType {
				t.Errorf("Type = %q, want %q", findings[0].Type, tc.wantType)
			}
			sum := sha256.Sum256([]byte(tc.wantRaw))
			wantFP := hex.EncodeToString(sum[:])[:8]
			if findings[0].Fingerprint != wantFP {
				t.Errorf("Fingerprint = %q, want %q", findings[0].Fingerprint, wantFP)
			}
		})
	}

	negatives := []struct {
		name  string
		input string
	}{
		{"public_key_pem", "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----"},
		{"certificate_pem", "-----BEGIN CERTIFICATE-----\nMIIDXTCCAkWgAwIBAgIJAJC1HiIAZAiU\n-----END CERTIFICATE-----"},
		{"prose_mention_begin", "Never paste BEGIN PRIVATE KEY blocks into chat."},
		{"fake_jwt_non_json", "eyNotValidJsonHeader123.eyNotValidJsonPayload456.signature12345678901234"},
		{"dot_separated_versions", "release.20261229.build1234567890123456"},
		{"assign_uuid", "api_key=550e8400-e29b-41d4-a716-446655440000"},
		{"assign_md5_hash", "secret=d41d8cd98f00b204e9800998ecf8427e"},
		{"assign_sha1_hash", "secret=da39a3ee5e6b4b0d3255bfef95601890afd80709"},
		{"assign_sha256_hash", "password=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"assign_low_entropy_prose", "password=not-a-real-secret-just-english"},
		{"assign_short", "secret=changeme"},
		{"assign_already_redacted", "api_key=[REDACTED:high_entropy_assignment]"},
		{"normal_prose", "Configure your api_key= or password= environment variable before starting the server."},
	}

	for _, tc := range negatives {
		t.Run("neg_"+tc.name, func(t *testing.T) {
			findings := ScanText("arguments.payload", tc.input)
			if len(findings) != 0 {
				t.Errorf("ScanText(%q) unexpectedly matched %+v", tc.input, findings)
			}
		})
	}
}

func TestScanAndRedactJSONValueAndStaticConfigAudit(t *testing.T) {
	awsKey := "AKIA" + "IOSFODNN7EXAMPLE"
	ghTok := "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"
	highEnt := "k9Xm2pQ8vR4wN7zB3cF6jL1t"

	payload := map[string]any{
		"note":    "hello world",
		"api_key": highEnt,
		"env": map[string]any{
			"cmd": "curl -u " + awsKey + " -H 'Authorization: Bearer " + ghTok + "' https://example.com",
		},
		"items": []any{
			"safe",
			map[string]any{"secret": "550e8400-e29b-41d4-a716-446655440000"}, // UUID: must NOT match
		},
	}

	// Scan only (redact=false): original values stay untouched.
	untouched, scanFindings := ScanAndRedactValue("arguments", payload, false)
	if len(scanFindings) != 3 {
		t.Fatalf("scanFindings = %+v (len %d), want 3", scanFindings, len(scanFindings))
	}
	untouchedMap := untouched.(map[string]any)
	if untouchedMap["api_key"] != highEnt {
		t.Fatalf("redact=false mutated api_key: %v", untouchedMap["api_key"])
	}

	// Redact (redact=true): every secret span is replaced with [REDACTED:<type>].
	redactedVal, findings := ScanAndRedactValue("arguments", payload, true)
	if len(findings) != 3 {
		t.Fatalf("findings = %+v (len %d), want 3", findings, len(findings))
	}

	// Deterministic sorted key traversal: api_key, then env.cmd (aws then github).
	wantOrder := []struct {
		typ  SecretDetectorType
		path string
	}{
		{DetectorHighEntropyAssign, "arguments.api_key"},
		{DetectorAWSAccessKey, "arguments.env.cmd"},
		{DetectorGitHubToken, "arguments.env.cmd"},
	}
	for i, w := range wantOrder {
		if findings[i].Type != w.typ || findings[i].Path != w.path {
			t.Errorf("finding[%d] = (%q, %q), want (%q, %q)", i, findings[i].Type, findings[i].Path, w.typ, w.path)
		}
	}

	rm := redactedVal.(map[string]any)
	if rm["note"] != "hello world" {
		t.Errorf("note = %v, want hello world", rm["note"])
	}
	if rm["api_key"] != "[REDACTED:high_entropy_assignment]" {
		t.Errorf("redacted api_key = %v, want [REDACTED:high_entropy_assignment]", rm["api_key"])
	}
	wantCmd := "curl -u [REDACTED:aws_access_key] -H 'Authorization: Bearer [REDACTED:github_token]' https://example.com"
	if gotCmd := rm["env"].(map[string]any)["cmd"]; gotCmd != wantCmd {
		t.Errorf("redacted cmd = %q, want %q", gotCmd, wantCmd)
	}
	// Original payload map must not be mutated in place either.
	if payload["api_key"] != highEnt {
		t.Errorf("original input map was mutated")
	}

	// FormatSecretRule + ParseSecretRule round-trip.
	rule := FormatSecretRule(findings)
	for _, raw := range []string{awsKey, ghTok, highEnt} {
		if strings.Contains(rule, raw) {
			t.Fatalf("FormatSecretRule leaked raw secret %q in %q", raw, rule)
		}
	}
	parsed := ParseSecretRule(rule)
	if len(parsed) != 3 {
		t.Fatalf("ParseSecretRule(%q) = %+v, want 3 entries", rule, parsed)
	}
	for i, f := range findings {
		if parsed[i] != f {
			t.Errorf("parsed[%d] = %+v, want %+v", i, parsed[i], f)
		}
	}

	// AuditGate-style static config checks: ScanConfigText + AuditServerConfig.
	cfgYAML := "listen: \":8080\"\nbackends:\n  - name: prod\n    headers:\n      X-Token: " + ghTok + "\n"
	cfgFindings := ScanConfigText("config.yaml", cfgYAML)
	if len(cfgFindings) != 1 || cfgFindings[0].Type != DetectorGitHubToken || cfgFindings[0].Path != "config.yaml:line:5" {
		t.Fatalf("ScanConfigText = %+v, want 1 github_token at config.yaml:line:5", cfgFindings)
	}

	srv := &Server{
		Name:      "billing",
		URL:       "https://api.example.com/mcp?key=" + awsKey,
		AuthType:  "bearer",
		AuthToken: ghTok, // encrypted at rest: AuditServerConfig intentionally ignores encrypted auth fields
		Headers: map[string]string{
			"X-Debug-Key": "sk_" + "live_" + "51AbCdEfGhIjKlMnOpQrStUvWx",
			"X-Safe":      "hello",
		},
	}
	srvFindings := AuditServerConfig(srv)
	if len(srvFindings) != 2 {
		t.Fatalf("AuditServerConfig = %+v, want 2 findings (url + X-Debug-Key header)", srvFindings)
	}
	if srvFindings[0].Path != "server.billing.url" || srvFindings[0].Type != DetectorAWSAccessKey {
		t.Errorf("srvFindings[0] = %+v", srvFindings[0])
	}
	if srvFindings[1].Path != "server.billing.headers.X-Debug-Key" || srvFindings[1].Type != DetectorStripeKey {
		t.Errorf("srvFindings[1] = %+v", srvFindings[1])
	}
}
