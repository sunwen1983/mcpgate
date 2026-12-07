package cloud

import (
	"bytes"
	"strings"
	"testing"
)

func testEncKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	encKey := testEncKey(t)
	plain := []byte("my-backend-bearer-token")
	ct, err := Encrypt(encKey, plain)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ct, plain) {
		t.Fatal("ciphertext equals plaintext")
	}
	got, err := Decrypt(encKey, ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round trip = %q, want %q", got, plain)
	}
}

func TestEncryptNonceRandomness(t *testing.T) {
	encKey := testEncKey(t)
	ct1, err := Encrypt(encKey, []byte("same plaintext"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	ct2, err := Encrypt(encKey, []byte("same plaintext"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("two encryptions of the same plaintext are identical (nonce not random)")
	}
}

func TestDecryptWrongKeyFails(t *testing.T) {
	encKey := testEncKey(t)
	ct, err := Encrypt(encKey, []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	wrong := make([]byte, 32)
	if _, err := Decrypt(wrong, ct); err == nil {
		t.Fatal("Decrypt with the wrong key succeeded")
	}
}

func TestDecryptTamperedFails(t *testing.T) {
	encKey := testEncKey(t)
	ct, err := Encrypt(encKey, []byte("secret"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	ct[len(ct)-1] ^= 0xff
	if _, err := Decrypt(encKey, ct); err == nil {
		t.Fatal("Decrypt of tampered ciphertext succeeded")
	}
}

func TestDecryptShortCiphertextFails(t *testing.T) {
	if _, err := Decrypt(testEncKey(t), []byte("tiny")); err == nil {
		t.Fatal("Decrypt of too-short ciphertext succeeded")
	}
}

func TestEncryptEmptyPlaintext(t *testing.T) {
	encKey := testEncKey(t)
	ct, err := Encrypt(encKey, nil)
	if err != nil {
		t.Fatalf("Encrypt(nil): %v", err)
	}
	if ct != nil {
		t.Fatalf("Encrypt(nil) = %v, want nil (no credential stored)", ct)
	}
	got, err := Decrypt(encKey, nil)
	if err != nil {
		t.Fatalf("Decrypt(nil): %v", err)
	}
	if got != nil {
		t.Fatalf("Decrypt(nil) = %v, want nil", got)
	}
}

func TestEncryptionKeyFromEnv(t *testing.T) {
	t.Setenv("MGK_ENC_KEY", strings.Repeat("ab", 32))
	key, err := EncryptionKeyFromEnv()
	if err != nil {
		t.Fatalf("EncryptionKeyFromEnv: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("key length = %d, want 32", len(key))
	}
	for _, bad := range []string{
		"",
		"ab",                           // too short
		strings.Repeat("ab", 31),       // 31 bytes
		strings.Repeat("ab", 33),       // 33 bytes
		strings.Repeat("zz", 32),       // not hex
		strings.Repeat("ab", 32) + " ", // trailing space
	} {
		t.Setenv("MGK_ENC_KEY", bad)
		if _, err := EncryptionKeyFromEnv(); err == nil {
			t.Fatalf("EncryptionKeyFromEnv(%q) succeeded, want error", bad)
		}
	}
}
