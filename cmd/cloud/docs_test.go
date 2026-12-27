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
