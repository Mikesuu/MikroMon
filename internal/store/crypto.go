package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// encPrefix marks a value encrypted with AES-256-GCM.
// Stored format: enc:v1:base64(nonce || ciphertext)
const encPrefix = "enc:v1:"

// ensureAuthSecret generates and persists auth_secret if it does not exist yet.
// It lives in the store layer so both credential encryption (here) and session
// signing (web layer) share the same secret without a circular dependency.
func (s *Store) ensureAuthSecret() error {
	if s.GetSetting("auth_secret") != "" {
		return nil
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return fmt.Errorf("generate auth_secret: %w", err)
	}
	if err := s.SetSetting("auth_secret", hex.EncodeToString(b)); err != nil {
		return fmt.Errorf("persist auth_secret: %w", err)
	}
	return nil
}

func (s *Store) secretCipher() (cipher.AEAD, error) {
	sec := s.GetSetting("auth_secret")
	if sec == "" {
		return nil, fmt.Errorf("auth_secret is not initialized")
	}
	key := sha256.Sum256([]byte(sec))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// encryptSecret encrypts a plaintext credential for storage.
// Empty values stay empty so "leave unchanged" semantics keep working.
func (s *Store) encryptSecret(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	gcm, err := s.secretCipher()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// decryptSecret decrypts a stored credential. Values without the enc:v1:
// prefix are legacy plaintext and are returned as-is (they get encrypted on
// the next SaveRouter).
func (s *Store) decryptSecret(stored string) (string, error) {
	if stored == "" || !strings.HasPrefix(stored, encPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil {
		// Not valid base64: a legacy plaintext password that happens to
		// start with the prefix. Treat it as plaintext.
		return stored, nil
	}
	gcm, err := s.secretCipher()
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("encrypted credential too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("decrypt credential: %w", err)
	}
	return string(plain), nil
}
