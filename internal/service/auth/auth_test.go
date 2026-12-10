package auth

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"github.com/pquerna/otp/totp"
)

// TestTOTPSkewAndReplayStep 验证临时令牌倾斜和重放步骤
func TestTOTPSkewAndReplayStep(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	now := time.Unix(1700000000, 0)
	for _, offset := range []int64{-1, 0, 1} {
		at := now.Add(time.Duration(offset) * 30 * time.Second)
		code, err := totp.GenerateCode(secret, at)
		if err != nil {
			t.Fatal(err)
		}
		step, ok := TOTPStep(secret, code, now)
		if !ok || step != at.Unix()/30 {
			t.Fatalf("offset %d: got step=%d valid=%v", offset, step, ok)
		}
	}
	expired, _ := totp.GenerateCode(secret, now.Add(-2*time.Minute))
	if _, ok := TOTPStep(secret, expired, now); ok {
		t.Fatal("accepted expired TOTP")
	}
	if _, ok := TOTPStep(secret, "12345", now); ok {
		t.Fatal("accepted malformed TOTP")
	}
}

// TestIdentifierNormalisation 验证标识符标准化
func TestIdentifierNormalisation(t *testing.T) {
	for input, want := range map[string]string{" Person@Example.COM ": "person@example.com", "+1 (202) 555-0123": "+12025550123"} {
		got, err := NormaliseIdentifier(input)
		if err != nil || got != want {
			t.Errorf("NormaliseIdentifier(%q) = %q, error %v", input, got, err)
		}
	}
	for _, input := range []string{"Person <person@example.com>", "123456789", "a@example.com\r\nBcc: attacker@example.com", "+123", ""} {
		if _, err := NormaliseIdentifier(input); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

// TestWebAuthnOnlyUsesPublicUID 仅验证网络认证是否使用公共 UID
func TestWebAuthnOnlyUsesPublicUID(t *testing.T) {
	actor := &WebUser{User: &model.User{ID: "2907aa6f-ed17-4a64-bc51-43f99569f0fb", UID: "a1b2c3d4e5f6", DisplayName: "Test"}}
	if !bytes.Equal(actor.WebAuthnID(), []byte(actor.User.UID)) || actor.WebAuthnName() != actor.User.UID {
		t.Fatal("WebAuthn identity must be the public UID")
	}
	data, _ := json.Marshal(actor.User.Public())
	if bytes.Contains(data, []byte(actor.User.ID)) {
		t.Fatal("internal UUID leaked")
	}
}

// TestAuthStampRejectsCredentialAndContactChanges 验证认证印章，拒绝凭据和联系信息变更
func TestAuthStampRejectsCredentialAndContactChanges(t *testing.T) {
	email := "one@example.com"
	u := model.User{PasswordHash: "old", Email: &email}
	before := AuthStamp(&u)
	for _, mutate := range []func(*model.User){func(u *model.User) { u.PasswordHash = "new" }, func(u *model.User) { u.TOTPSecret = "new" },
		func(u *model.User) { u.Admin = true }, func(u *model.User) { u.Disabled = true }, func(u *model.User) { p := "two@example.com"; u.Email = &p }} {
		copy := u
		mutate(&copy)
		if AuthStamp(&copy) == before {
			t.Fatal("security change did not invalidate challenge")
		}
	}
	u.DisplayName = "New name"
	u.TOTPLastStep = 42
	if AuthStamp(&u) != before {
		t.Fatal("non-credential update invalidated challenge")
	}
}

// TestRecentRejectsStaleAndFutureAuthentication 验证最近的拒绝记录以及旧的和未来即将进行的身份验证
func TestRecentRejectsStaleAndFutureAuthentication(t *testing.T) {
	for _, stamp := range []time.Time{time.Now().Add(-11 * time.Minute), time.Now().Add(time.Hour)} {
		if Recent(&model.Session{AuthTime: stamp}) {
			t.Fatal("accepted out-of-window authentication")
		}
	}
	if !Recent(&model.Session{AuthTime: time.Now().Add(-time.Minute)}) {
		t.Fatal("rejected recent authentication")
	}
}
