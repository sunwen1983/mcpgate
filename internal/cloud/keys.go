// Package cloud is the multi-tenant store for mcpgate Cloud (M1).
//
// It holds users, API keys, registered servers, usage aggregates, and
// dashboard sessions in SQLite, plus an in-memory fake implementing the
// same Store interface for gateway tests. The gateway must never import
// SQLite in its request-path tests; it programs against Store only.
//
// Key handling: API keys are `mgk_` + 32 random chars. Only the SHA-256
// hash is ever persisted; the full value is returned once at creation.
// Backend credentials are AES-256-GCM encrypted with a key supplied by
// the caller (from env MGK_ENC_KEY in production); plaintext tokens
// never touch the database file.
package cloud

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
)

// Free-tier limits, decided 2026-12-03 (spec §8).
const (
	// MonthlyCallQuota is the free-tier tools/call budget per user per
	// calendar month. tools/list does not count toward it.
	MonthlyCallQuota = 10_000
	// MaxServersPerUser is the free-tier server cap.
	MaxServersPerUser = 5
	// MaxKeysPerUser is the free-tier API key cap.
	MaxKeysPerUser = 3
	// UsageRetentionDays is how long usage_daily rows are kept; older
	// rows are deleted, with no rollup in M1.
	UsageRetentionDays = 90
)

// KeyPrefixStr is the API key prefix. The full format is
// `mgk_` + 32 random alphanumeric chars.
const KeyPrefixStr = "mgk_"

const keyRandomLength = 32

var keyAlphabet = []byte("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

// GenerateAPIKey returns a fresh API key: `mgk_` + 32 random chars
// from crypto/rand. The caller must show it to the user once; it is
// never stored — only its SHA-256 hash is persisted.
func GenerateAPIKey() (string, error) {
	buf := make([]byte, keyRandomLength)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyAlphabet))))
		if err != nil {
			return "", err
		}
		buf[i] = keyAlphabet[n.Int64()]
	}
	return KeyPrefixStr + string(buf), nil
}

// HashAPIKey returns the hex SHA-256 of the full key. This is what the
// store persists; the plaintext key appears nowhere in the database.
func HashAPIKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// KeyPrefix returns the first 8 chars of the key (`mgk_xxxx`), for
// display only. It is not a secret and not enough to authenticate.
func KeyPrefix(key string) string {
	if len(key) < 8 {
		return key
	}
	return key[:8]
}
