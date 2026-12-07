package cloud

import (
	"strings"
	"testing"
)

func TestGenerateAPIKeyFormat(t *testing.T) {
	key, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	if !strings.HasPrefix(key, "mgk_") {
		t.Fatalf("key %q lacks mgk_ prefix", key)
	}
	if len(key) != 4+32 {
		t.Fatalf("key length = %d, want 36", len(key))
	}
	for _, c := range key[4:] {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			t.Fatalf("key %q contains non-alphanumeric char %q", key, c)
		}
	}
}

func TestGenerateAPIKeyUnique(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 100; i++ {
		key, err := GenerateAPIKey()
		if err != nil {
			t.Fatalf("GenerateAPIKey: %v", err)
		}
		if seen[key] {
			t.Fatalf("duplicate key generated: %q", key)
		}
		seen[key] = true
	}
}

func TestHashAPIKey(t *testing.T) {
	key, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	hash := HashAPIKey(key)
	if len(hash) != 64 {
		t.Fatalf("hash length = %d, want 64 hex chars", len(hash))
	}
	for _, c := range hash {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			t.Fatalf("hash %q is not lowercase hex", hash)
		}
	}
	if hash == key {
		t.Fatal("hash equals plaintext key")
	}
	if HashAPIKey(key) != hash {
		t.Fatal("HashAPIKey is not deterministic")
	}
	other, _ := GenerateAPIKey()
	if HashAPIKey(other) == hash {
		t.Fatal("two different keys hash to the same value")
	}
}

func TestKeyPrefix(t *testing.T) {
	key, err := GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	if got := KeyPrefix(key); got != key[:8] {
		t.Fatalf("KeyPrefix = %q, want %q", got, key[:8])
	}
}
