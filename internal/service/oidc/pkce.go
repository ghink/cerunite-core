package oidc

import (
	"crypto/sha256"
	"encoding/base64"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// validEncodedProof 验证一个 32 字节凭证的规范 URL 安全编码
func validEncodedProof(value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

// matchesS256Proof 校验 verifier 的字符集并比较其 SHA-256 质询值
func matchesS256Proof(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for _, ch := range verifier {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.' || ch == '_' || ch == '~') {
			return false
		}
	}
	hash := sha256.Sum256([]byte(verifier))
	return security.Equal(base64.RawURLEncoding.EncodeToString(hash[:]), challenge)
}
