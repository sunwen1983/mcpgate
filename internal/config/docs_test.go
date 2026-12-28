package config

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Every YAML key accepted by the config structs must appear in
// docs/configuration.md, which calls itself the full configuration
// reference. The tls block (tls/cert_file/key_file/min_version) was
// documented only in the README and missing from the reference; this
// keeps the reference complete as keys are added.
func TestEveryConfigKeyIsDocumented(t *testing.T) {
	src, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	keyRe := regexp.MustCompile(`yaml:"([a-z_]+)`)
	found := map[string]bool{}
	for _, m := range keyRe.FindAllStringSubmatch(string(src), -1) {
		found[m[1]] = true
	}
	if len(found) == 0 {
		t.Fatal("no yaml keys found in config.go; test is broken")
	}

	doc, err := os.ReadFile("../../docs/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(found))
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !strings.Contains(string(doc), k) {
			t.Errorf("config key %q is not documented in docs/configuration.md", k)
		}
	}
}
