package config

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"esim-manager/internal/domain"
)

const (
	DefaultPBKDF2Iterations = 600_000
	DefaultPasswordLength   = 24
	pbkdf2SaltLen           = 16
	pbkdf2KeyLen            = 32
	pbkdf2Prefix            = "pbkdf2-sha256"
)

const bootstrapAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^&*-_=+"

// HashPassword hashes password using PBKDF2-HMAC-SHA256 with 600,000 iterations and a 16-byte random salt.
func HashPassword(password string) (string, error) {
	return HashPasswordWithIterations(password, DefaultPBKDF2Iterations)
}

// HashPasswordWithIterations hashes password with a specific iteration count (>= 10000).
func HashPasswordWithIterations(password string, iterations int) (string, error) {
	if password == "" {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "password cannot be empty")
	}
	if iterations < 10_000 {
		return "", domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "iterations must be >= 10000")
	}
	salt := make([]byte, pbkdf2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, iterations, pbkdf2KeyLen)
	if err != nil {
		return "", fmt.Errorf("derive pbkdf2 key: %w", err)
	}
	return fmt.Sprintf("$%s$i=%d$%s$%s",
		pbkdf2Prefix,
		iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies password against a stored $pbkdf2-sha256$i=...$salt$dk string in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	if password == "" || encoded == "" {
		return false, nil
	}
	parts := strings.Split(encoded, "$")
	// Expected: ["", "pbkdf2-sha256", "i=600000", "<salt>", "<dk>"]
	if len(parts) != 5 || parts[0] != "" || parts[1] != pbkdf2Prefix {
		return false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "unsupported password hash format")
	}
	if !strings.HasPrefix(parts[2], "i=") {
		return false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "missing pbkdf2 iteration count")
	}
	iter, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iter <= 0 {
		return false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid pbkdf2 iteration count")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) == 0 {
		return false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid pbkdf2 salt")
	}
	wantDK, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(wantDK) == 0 {
		return false, domain.NewError(domain.ErrInvalidArgument, domain.CodeInvalidArgument, "invalid pbkdf2 derived key")
	}

	gotDK, err := pbkdf2.Key(sha256.New, password, salt, iter, len(wantDK))
	if err != nil {
		return false, fmt.Errorf("derive pbkdf2 key: %w", err)
	}
	return subtle.ConstantTimeCompare(gotDK, wantDK) == 1, nil
}

// GenerateBootstrapPassword generates a cryptographically random password of length n (default 24).
func GenerateBootstrapPassword(n int) (string, error) {
	if n <= 0 {
		n = DefaultPasswordLength
	}
	max := big.NewInt(int64(len(bootstrapAlphabet)))
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("generate random password char: %w", err)
		}
		out[i] = bootstrapAlphabet[idx.Int64()]
	}
	return string(out), nil
}

// GenerateRandomSecret returns n cryptographically random bytes (default 32).
func GenerateRandomSecret(n int) ([]byte, error) {
	if n <= 0 {
		n = 32
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("generate random secret: %w", err)
	}
	return buf, nil
}
