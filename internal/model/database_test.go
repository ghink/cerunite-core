package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestDatabaseUserCannotLeakInternalFields 验证数据库用户不能泄露内部字段
func TestDatabaseUserCannotLeakInternalFields(t *testing.T) {
	email := "user@example.com"
	u := User{ID: "77006ea9-ceaa-4462-a262-cf9ee8edff75", UID: "abc123def456", Email: &email, PasswordHash: "private-hash",
		TOTPSecret: "encrypted-secret", TOTPLastStep: 123, Admin: true}
	raw, err := json.Marshal(u)
	if err != nil || string(raw) != "{}" {
		t.Fatalf("database user serialised: %s (%v)", raw, err)
	}
	raw, err = json.Marshal(u.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), u.UID) || !strings.Contains(string(raw), `"totp_enabled":true`) {
		t.Fatal("public user missing public identity")
	}
	for _, secret := range []string{u.ID, u.PasswordHash, u.TOTPSecret, "totp_last_step"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("public user leaked %q", secret)
		}
	}
}

// TestAuthenticationModelsHideUUIDsAndSecrets 验证身份验证模型，隐藏 UUI、DS 和秘密信息
func TestAuthenticationModelsHideUUIDsAndSecrets(t *testing.T) {
	uuid := "77006ea9-ceaa-4462-a262-cf9ee8edff75"
	values := []any{
		Session{ID: "opaque-session-id", UserID: uuid, TokenHash: "secret-token-hash", CSRF: "secret-csrf"},
		Credential{ID: "public-credential-id", UserID: uuid, Data: "secret-credential-data"},
		RecoveryCode{UserID: uuid, Hash: "secret-recovery-code"},
		Client{ID: "public-client-id", SecretHash: "secret-client-hash"},
	}
	for _, value := range values {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), uuid) || strings.Contains(string(raw), "secret-") {
			t.Fatalf("authentication model leaked secrets: %s", raw)
		}
	}
}
