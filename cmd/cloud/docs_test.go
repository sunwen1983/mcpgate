package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Every MGK_*/STRIPE_* environment variable read by the cloud code or
// the deploy entrypoint must have its own entry in docs/cloud.md (a
// "### `VAR`" heading or a "- **`VAR`**" bullet). MGK_DB_PATH shipped
// in deploy/entrypoint.sh and fly.toml with only a passing mention in
// the deploy-status prose; this keeps the env-var reference complete.
func TestEveryCloudEnvVarIsDocumented(t *testing.T) {
	varRe := regexp.MustCompile(`\b(?:MGK|STRIPE)_[A-Z_]+\b`)
	found := map[string]bool{}

	scan := func(path string) {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range varRe.FindAllString(string(data), -1) {
			found[name] = true
		}
	}

	for _, root := range []string{"../../cmd", "../../internal"} {
		err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if !info.IsDir() && strings.HasSuffix(path, ".go") &&
				!strings.HasSuffix(path, "_test.go") {
				scan(path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	scan("../../deploy/entrypoint.sh")
	scan("../../fly.toml")

	if len(found) == 0 {
		t.Fatal("no env vars found in source; test is broken")
	}

	doc, err := os.ReadFile("../../docs/cloud.md")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(found))
	for name := range found {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !strings.Contains(string(doc), "### `"+name+"`") &&
			!strings.Contains(string(doc), "- **`"+name+"`**") {
			t.Errorf("env var %s has no entry in docs/cloud.md", name)
		}
	}
}

// Gatekeeper (per-key tool policy + receipts), CostGate (per-key
// budgets), and SecretGate (per-key secret scanning) shipped
// Dec 28-30, 2026 with README coverage but no entry in docs/cloud.md,
// the cloud control-plane reference. Every policy, budget,
// secret-policy, secret-events, and receipts route registered in
// server.go must be documented there so the reference cannot drift
// behind the API again.
func TestGatekeeperCostGateSecretGateEndpointsDocumented(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routeRe := regexp.MustCompile(`"(?:GET|PUT) (/api/v1/(?:keys/\{id\}/(?:policy|budget|secret-policy)|budgets|secret-events|receipts))"`)
	routes := map[string]bool{}
	for _, m := range routeRe.FindAllStringSubmatch(string(src), -1) {
		routes[m[1]] = true
	}
	if len(routes) == 0 {
		t.Fatal("no policy/budget/receipts routes found in server.go; test is broken")
	}

	doc, err := os.ReadFile("../../docs/cloud.md")
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(routes))
	for r := range routes {
		names = append(names, r)
	}
	sort.Strings(names)
	for _, r := range names {
		if !strings.Contains(string(doc), r) {
			t.Errorf("route %s is not documented in docs/cloud.md", r)
		}
	}
}

// Hosted mcpgate Cloud deployed the dashboard quickstart, plan table,
// and live-mode Stripe billing on Dec 28, 2026 (plus Gatekeeper/CostGate
// Dec 29 and SecretGate Dec 31). Guard README.md and docs/cloud.md so
// they cannot silently drift back to claiming the hosted deployment is
// pre-deploy or has Stripe billing disabled.
func TestHostedCloudStatusDocsAreCurrent(t *testing.T) {
	normalize := func(s string) string {
		return strings.ToLower(strings.Join(strings.Fields(s), " "))
	}

	readmeBytes, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := normalize(string(readmeBytes))

	cloudBytes, err := os.ReadFile("../../docs/cloud.md")
	if err != nil {
		t.Fatal(err)
	}
	cloudRaw := string(cloudBytes)
	cloud := normalize(cloudRaw)

	_, deployStatusRaw, ok := strings.Cut(cloudRaw, "## Deploy status")
	if !ok {
		t.Fatal("docs/cloud.md is missing '## Deploy status' section")
	}
	deployStatus := normalize(deployStatusRaw)

	checks := []struct {
		target   string
		content  string
		absent   []string
		required []string
	}{
		{
			target:  "README.md",
			content: readme,
			absent: []string{
				"goes live once billing is configured on the hosted deployment",
				"billing stays disabled",
				"not yet deployed",
			},
			required: []string{
				"stripe checkout",
				"live mode",
			},
		},
		{
			target:  "docs/cloud.md",
			content: cloud,
			absent: []string{
				"against the free-tier quota",
			},
		},
		{
			target:  "docs/cloud.md Deploy status",
			content: deployStatus,
			absent: []string{
				"merged to `main` but not yet deployed",
				"not yet deployed to the hosted",
				"stripe test-mode billing",
				"billing stays disabled",
				"billing not yet enabled",
			},
			required: []string{
				"live mode",
				"stripe checkout",
				"gatekeeper",
				"costgate",
				"secretgate",
			},
		},
	}

	for _, c := range checks {
		for _, stale := range c.absent {
			if strings.Contains(c.content, stale) {
				t.Errorf("%s contains stale hosted-status claim %q", c.target, stale)
			}
		}
		for _, marker := range c.required {
			if !strings.Contains(c.content, marker) {
				t.Errorf("%s is missing live hosted-status marker %q", c.target, marker)
			}
		}
	}
}
