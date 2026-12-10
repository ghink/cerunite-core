package auth

import (
	"context"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// TestSupportSessionDeadlineAndElevation 验证是否支持会话截止日期和权限提升
func TestSupportSessionDeadlineAndElevation(t *testing.T) {
	now := time.Now().UTC()
	passwordEnd, pauseEnd := now.Add(time.Hour), now.Add(15*time.Minute)
	u := &model.User{TemporaryPasswordHash: "hashed", TemporaryPasswordExpiresAt: &passwordEnd, TOTPPausedUntil: &pauseEnd}
	source := &model.Session{
		Proof:        model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		SupportStamp: SupportStamp(u),
		ExpiresAt:    pauseEnd,
		Audience:     "account",
	}
	ctx := WithBrowserAuthority(context.Background(), source, u)
	s := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, TemporaryPassword: true, TOTPPaused: true},
		Audience:  "account",
		Method:    "temporary-password+totp-paused",
		ExpiresAt: now.Add(24 * time.Hour),
	}

	if err := supportSession(ctx, u, s, now, FreshAuthentication); err != nil || !s.ExpiresAt.Equal(pauseEnd) || s.SupportStamp == "" {
		t.Fatal("support deadline lost", err)
	}

	// 在管理员升级过程中保持租约的完整性
	admin := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		Audience:  "admin",
		Method:    "totp",
		MFA:       true,
		ExpiresAt: passwordEnd,
	}

	err := supportSession(ctx, u, admin, now, AddedSecondFactor)
	if err != nil || !admin.ExpiresAt.Equal(pauseEnd) || admin.SupportStamp != source.SupportStamp {
		t.Fatal("elevation escaped support lease", err)
	}

	original := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		Audience:  "account",
		Method:    "password",
		ExpiresAt: passwordEnd,
	}

	if err := supportSession(ctx, u, original, now, FreshAuthentication); err != nil || original.SupportStamp != "" {
		t.Fatal("original password was classified as support", err)
	}

	if err := supportSession(ctx, u, s, pauseEnd, FreshAuthentication); err == nil {
		t.Fatal("expired TOTP pause accepted")
	}

	credentialsBefore, proofBefore := CredentialStamp(u), AuthStamp(u)
	u.TemporaryPasswordHash = "replacement"

	if CredentialStamp(u) != credentialsBefore || AuthStamp(u) == proofBefore {
		t.Fatal("support invalidation affected independent credentials or retained pending proof")
	}

	if err := supportSession(ctx, u, admin, now, AddedSecondFactor); err == nil {
		t.Fatal("stale elevated proof accepted")
	}
}
