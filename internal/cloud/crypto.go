package cloud

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

// EncKeyLength is the required AES-256 key size in bytes.
const EncKeyLength = 32

// nonceLength is the GCM nonce size.
const nonceLength = 12

// Encrypt encrypts plaintext with AES-256-GCM under encKey and returns
// nonce || ciphertext, with a fresh random nonce per call. A nil or
// empty plaintext encrypts to nil, so "no credential" stays NULL in
// the database instead of an encrypted empty string.
func Encrypt(encKey, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, nil
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLength)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// Decrypt reverses Encrypt. It fails on a wrong key, tampered input,
// or input shorter than the nonce. A nil ciphertext decrypts to nil.
func Decrypt(encKey, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, nil
	}
	if len(ciphertext) < nonceLength {
		return nil, errors.New("cloud: ciphertext too short")
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, ct := ciphertext[:nonceLength], ciphertext[nonceLength:]
	return gcm.Open(nil, nonce, ct, nil)
}

// EncryptionKeyFromEnv reads the AES-256 key from MGK_ENC_KEY, which
// must be 32 bytes encoded as 64 hex chars. The key is never hardcoded
// and never written to any file.
func EncryptionKeyFromEnv() ([]byte, error) {
	raw := os.Getenv("MGK_ENC_KEY")
	if raw == "" {
		return nil, errors.New("cloud: MGK_ENC_KEY is not set")
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("cloud: MGK_ENC_KEY is not hex: %w", err)
	}
	if len(key) != EncKeyLength {
		return nil, fmt.Errorf("cloud: MGK_ENC_KEY must decode to %d bytes, got %d", EncKeyLength, len(key))
	}
	return key, nil
}
