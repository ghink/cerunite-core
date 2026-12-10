package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"xorm.io/xorm"
)

// Reauthentication 携带用于续订会话权限的凭据
type Reauthentication struct {
	// Password 提供当前账号密码
	Password string
	// Code 为账号提供第二个验证因素
	Code string
	// ChallengeID 为没有密码的账号发出一个联系质询
	ChallengeID string
	// ContactCode 提供用于联系质询的代码
	ContactCode string
}

// reauthenticationProof 保留原始会话和已验证的替换权限
type reauthenticationProof struct {
	session     *model.Session
	user        *model.User
	factors     model.AuthenticationProof
	challengeID string
	challenge   *CodeChallenge
}

// Reauthenticate 重新获取会话权限并返回已提交的替换载体
func Reauthenticate(
	ctx context.Context, input Reauthentication, request BrowserAuthentication, session *model.Session, user *model.User,
) (*model.Session, string, error) {
	proof, err := verifyReauthentication(ctx, session, user, input, request.Browser)

	if err != nil {
		return nil, "", err
	}

	token, err := persistReauthentication(ctx, proof, request.Address)
	if err != nil {
		return nil, "", apperrors.WithContext(err, "auth.reauthenticate")
	}
	return proof.session, token, nil
}

// verifyReauthentication 捕获原始会话并验证提供的凭据
func verifyReauthentication(ctx context.Context, s *model.Session, u *model.User, input Reauthentication, browser string) (*reauthenticationProof, error) {
	if s == nil || u == nil || s.Audience != "account" && s.Audience != "admin" {
		return nil, apperrors.ErrAuthenticationRequired
	}

	proof, err := verifyReauthenticationPrimary(ctx, s, u, input, browser)

	if err != nil {
		return nil, err
	}

	if u.TOTPSecret != "" {
		// 账号启用第二因素时，在主凭据之外继续检查本次提交的验证码
		factor, err := VerifyFactor(ctx, u, input.Code)

		if err != nil {
			return nil, err
		}

		if factor == "" {
			return nil, apperrors.ErrVerificationExpired
		}

		proof.factors.Second = factor
	}

	if s.Audience == "admin" && !proof.factors.HasMFA() {
		return nil, apperrors.ErrPasskeyReauthenticationRequired
	}

	return proof, nil
}

// verifyReauthenticationPrimary 在没有密码或联系码的情况下，验证账号的密码或联系码
func verifyReauthenticationPrimary(
	ctx context.Context, s *model.Session, u *model.User, input Reauthentication, browser string,
) (*reauthenticationProof, error) {
	if input.ChallengeID != "" {
		challenge, err := verifyContactReauthentication(ctx, u, input, browser)

		if err != nil {
			return nil, err
		}

		return &reauthenticationProof{
			session: s, user: u, factors: ContactProof(challenge.Identifier), challengeID: input.ChallengeID, challenge: challenge,
		}, nil
	}

	if u.PasswordHash == "" {
		return nil, apperrors.ErrContactReauthenticationRequired
	}

	if err := verifyRenewalPassword(ctx, u, input.Password); err != nil {
		return nil, SessionFailure(err, apperrors.ErrVerificationExpired, "auth.verify_reauthentication_primary")
	}

	return &reauthenticationProof{session: s, user: u, factors: model.NewAuthenticationProof(model.FactorPassword)}, nil
}

// persistReauthentication 授予新的权限，并同时轮换会话密钥
func persistReauthentication(ctx context.Context, proof *reauthenticationProof, address string) (string, error) {
	var token string
	var updated model.Session
	operation := "auth.reauthenticate.begin"
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		operation = "auth.reauthenticate.lock"
		now, err := lockReauthentication(tx, proof)
		if err != nil {
			return err
		}

		// 在保留底层会话身份和有效期的同时，替换秘密信息
		operation = "auth.reauthenticate.write"
		token = security.Token()
		updated = model.Session{AuthTime: now, Proof: proof.factors, Method: proof.factors.Method(), MFA: proof.factors.HasMFA(),
			TokenHash: security.Digest(token), CSRF: security.Token()}
		n, err := tx.ID(proof.session.ID).Cols("auth_time", "authentication", "method", "mfa", "token_hash", "csrf").Update(&updated)
		if err != nil {
			return err
		}
		if n != 1 {
			operation = ""
			return apperrors.ErrVerificationExpired
		}

		operation = "auth.reauthenticate.audit"
		record := repository.AuditRecord(ctx, proof.user.UID, proof.user.UID, auditevent.AuthReauthenticated, address)

		// 再次认证的审计与本次凭据更新共用事务，只有两项都成功才能接受新会话状态
		if err := repository.WriteAudit(ctx, database.TransactionOf(tx), record); err != nil {
			return err
		}

		operation = ""
		if err := consumeReauthenticationCode(ctx, proof); err != nil {
			return err
		}
		operation = "auth.reauthenticate.commit"
		return nil
	})
	if err != nil {
		if operation == "" {
			return "", err
		}
		return "", SessionFailure(err, apperrors.ErrVerificationExpired, operation)
	}

	proof.session.AuthTime, proof.session.Proof = updated.AuthTime, updated.Proof
	proof.session.Method, proof.session.MFA = updated.Method, updated.MFA
	proof.session.TokenHash, proof.session.CSRF = updated.TokenHash, updated.CSRF
	proof.session.ObserveDatabaseTime(updated.AuthTime)
	return token, nil
}

// lockReauthentication 重新验证凭据的修订版本以及准确的实时浏览器会话
func lockReauthentication(tx *xorm.Session, proof *reauthenticationProof) (time.Time, error) {
	// 在当前事务中锁定账号并复核凭据版本，后续写入使用同一份账号状态
	if err := LockUser(tx, proof.user); err != nil {
		return time.Time{}, err
	}

	var live model.Session
	found, err := tx.Where("id=?", proof.session.ID).ForUpdate().Get(&live)

	if err != nil {
		return time.Time{}, err
	}

	if !found || live.UserID != proof.user.ID || live.Audience != proof.session.Audience ||
		live.TokenHash != proof.session.TokenHash || live.SupportStamp != proof.session.SupportStamp || live.Proof != proof.session.Proof || !live.Proof.Valid() {
		return time.Time{}, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_reauthentication")
	}
	now, err := database.WallClock(tx)
	if err != nil {
		return time.Time{}, apperrors.WithContext(err, "auth.reauthenticate.clock")
	}
	if !live.ExpiresAt.After(now) {
		return time.Time{}, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_reauthentication")
	}
	return now, nil
}
