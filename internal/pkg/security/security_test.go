package security

import (
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// initialise 初始化独立的加密测试配置
func initialise(t *testing.T) {
	t.Helper()
	if err := Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); err != nil {
		t.Fatal(err)
	}
}

// TestEncryptionKeyValidation 区分长度不匹配与 Base64 解码失败
func TestEncryptionKeyValidation(t *testing.T) {
	for _, size := range []int{0, 31, 33} {
		raw, err := DecodeEncryptionKey(base64.StdEncoding.EncodeToString(make([]byte, size)))
		if raw != nil || !errors.Is(err, apperrors.ErrEncryptionKeyInvalid) {
			t.Fatalf("unexpected result for key length %d", size)
		}
	}
	var malformed base64.CorruptInputError
	_, err := DecodeEncryptionKey("!")
	if !errors.Is(err, apperrors.ErrEncryptionKeyInvalid) || !errors.As(err, &malformed) {
		t.Fatal("key decoding did not preserve the sentinel and encoding cause")
	}
}

// TestUIDFormatAndUniqueness 验证 UID 格式和唯一性
func TestUIDFormatAndUniqueness(t *testing.T) {
	seen := make(map[string]bool)
	for range 10000 {
		uid := UID()
		if !ValidResourceID(uid) || seen[uid] {
			t.Fatalf("invalid or duplicate UID: %q", uid)
		}
		seen[uid] = true
	}
	if !ValidUID("abcdefghijkl") || ValidResourceID("abcdefghijkl") {
		t.Fatal("only account UIDs may consist entirely of letters")
	}
	for _, invalid := range []string{"", "abcdefghijk", "012345678901", "abc123DEF456", "abc123def45-", "abc123def4567"} {
		if ValidUID(invalid) {
			t.Errorf("accepted invalid UID %q", invalid)
		}
	}
}

// TestPasswordVerificationAndPolicy 验证密码和策略
func TestPasswordVerificationAndPolicy(t *testing.T) {
	initialise(t)
	password := "correct horse battery staple"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	second, err := HashPassword(password)
	if err != nil || second == hash {
		t.Fatal("password hashes must use independent salts")
	}
	if !VerifyPassword(hash, password) {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword(hash, "incorrect horse battery staple") {
		t.Fatal("incorrect password accepted")
	}

	for _, malformed := range []string{"", "not-a-hash", strings.Replace(hash, "m=19456", "m=2147483647", 1),
		strings.Replace(hash, "v=19", "v=16", 1), data.StrConcat(hash, "extra"), "$argon2id$v=19$m=19456,t=2,p=1$bad$bad"} {
		if VerifyPassword(malformed, password) {
			t.Fatal("malformed or unbounded PHC accepted")
		}
	}
	if VerifyPassword(hash, strings.Repeat("p", 129)) {
		t.Fatal("oversized password accepted")
	}
	for _, invalid := range []string{"short", strings.Repeat("a", 129)} {
		if _, err := HashPassword(invalid); err == nil {
			t.Fatal("password policy bypassed")
		}
	}
}

// TestSealedValuesRejectTamperingAndOtherKeys 验证密封的值，防止篡改以及其他密钥
func TestSealedValuesRejectTamperingAndOtherKeys(t *testing.T) {
	initialise(t)
	plaintext := "JBSWY3DPEHPK3PXP"
	sealed, err := Seal(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Seal(plaintext)
	if err != nil || second == sealed {
		t.Fatal("encryption reused nonce")
	}
	got, err := Open(sealed)

	if err != nil || got != plaintext {
		t.Fatal("encrypted value did not round trip")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(sealed, "v1."))
	raw[len(raw)-1] ^= 1
	tampered := data.StrConcat("v1.", base64.RawURLEncoding.EncodeToString(raw))
	if _, err := Open(tampered); err == nil {
		t.Fatal("tampering accepted")
	}
	for _, invalid := range []string{"", data.StrConcat("v2.", sealed[3:]), "v1.AAAA", "v1.***"} {
		if _, err := Open(invalid); err == nil {
			t.Fatal("invalid sealed value accepted")
		}
	}
	if err := Init(base64.StdEncoding.EncodeToString([]byte("11234567890123456789012345678901")), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(sealed); err == nil {
		t.Fatal("encrypted value opened with unrelated key")
	}
}

// TestTokenCodeAndKeySeparation 验证令牌代码和密钥的分离
func TestTokenCodeAndKeySeparation(t *testing.T) {
	initialise(t)
	if len(Token()) != 43 {
		t.Fatal("token must encode 256 bits")
	}
	uuidV4 := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	if !uuidV4.MatchString(UUID()) {
		t.Fatal("expected a canonical lower-case version 4 UUID")
	}
	for range 100 {
		code := Code()
		if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
			t.Fatal("invalid verification code")
		}
	}

	if mac, err := MAC("private@example.com"); err != nil || mac == Digest("private@example.com") {
		t.Fatal("HMAC must be keyed")
	}
	if Equal("one", "two") || !Equal("same", "same") {
		t.Fatal("constant-time comparison failed")
	}
	if err := Init("not-base64", 2); err == nil {
		t.Fatal("invalid key accepted")
	}
}

// TestMACRejectsMissingKey 验证未初始化安全组件无法签署或验证摘要
func TestMACRejectsMissingKey(t *testing.T) {
	previous := macKey
	t.Cleanup(func() { macKey = previous })
	macKey = nil
	if hash, err := MAC("uninitialised"); hash != "" || !errors.Is(err, apperrors.ErrSecurityNotInitialised) {
		t.Fatal("uninitialised MAC did not fail closed", err)
	}
}
