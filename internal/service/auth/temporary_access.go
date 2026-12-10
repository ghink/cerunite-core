package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"go.gh.ink/json"
)

// TemporaryPasswordActive 验证临时账号密码是否处于激活状态
func TemporaryPasswordActive(u *model.User, now time.Time) bool {
	return u.TemporaryPasswordHash != "" && u.TemporaryPasswordExpiresAt != nil && u.TemporaryPasswordExpiresAt.After(now)
}

// TOTPPaused 判断账号是否仍处于临时暂停 TOTP 验证的状态
func TOTPPaused(u *model.User, now time.Time) bool {
	return u.TOTPPausedUntil != nil && u.TOTPPausedUntil.After(now)
}

// SupportStamp 获取当前的临时支持访问版本
func SupportStamp(u *model.User) string {
	raw, _ := json.Marshal([]any{u.TemporaryPasswordHash, u.TemporaryPasswordExpiresAt, u.TOTPPausedUntil})
	return security.Digest(string(raw))
}

// supportSession 对新账号会话应用临时支持限制
func supportSession(ctx context.Context, u *model.User, s *model.Session, now time.Time, source VerificationSource) error {

	// 限制有效期至提供的权限截止日期
	limit := func(deadline time.Time) {
		if deadline.Before(s.ExpiresAt) {
			s.ExpiresAt = deadline
		}
	}

	if s.Proof.TemporaryPassword {
		if !TemporaryPasswordActive(u, now) {
			return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.support_session")
		}

		s.SupportStamp = SupportStamp(u)
		limit(*u.TemporaryPasswordExpiresAt)
	}

	if s.Proof.TOTPPaused {
		if !TOTPPaused(u, now) {
			return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.support_session")
		}

		s.SupportStamp = SupportStamp(u)
		limit(*u.TOTPPausedUntil)
	}
	// 在管理员提升期间保留临时支持版本和截止日期
	if s.Audience == "admin" || source != FreshAuthentication {
		current, _ := CurrentBrowserAuthority(ctx)

		if current != nil && current.SupportStamp != "" {
			if current.SupportStamp != SupportStamp(u) {
				return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.support_session")
			}

			s.SupportStamp = current.SupportStamp
			limit(current.ExpiresAt)
		}
	}

	if !s.ExpiresAt.After(now) {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.support_session")
	}

	return nil
}
