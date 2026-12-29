package sbom

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

const sessionTokenTTL = time.Minute

func (s *Service) CreateSessionToken() string {
	expiresAt := strconv.FormatInt(time.Now().Add(sessionTokenTTL).Unix(), 10)
	return expiresAt + "." + s.signSessionExpiry(expiresAt)
}

func (s *Service) IsValidSessionToken(token string) bool {
	expiresAt, signature, found := strings.Cut(token, ".")
	if !found {
		return false
	}

	if !hmac.Equal([]byte(signature), []byte(s.signSessionExpiry(expiresAt))) {
		return false
	}

	expiresAtUnix, err := strconv.ParseInt(expiresAt, 10, 64)
	if err != nil {
		return false
	}

	return time.Now().Unix() < expiresAtUnix
}

func (s *Service) signSessionExpiry(expiresAt string) string {
	mac := hmac.New(sha256.New, s.sessionTokenKey)
	mac.Write([]byte(expiresAt))
	return hex.EncodeToString(mac.Sum(nil))
}
