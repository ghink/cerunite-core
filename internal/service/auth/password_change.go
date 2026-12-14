package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"xorm.io/xorm"
)

// passwordChangeChallenge 存储与浏览器相关的密码替换证据
type passwordChangeChallenge struct {
	UserID   string                    `json:"user_id"`
	Browser  string                    `json:"browser"`
	Stamp    string                    `json:"stamp"`
	ClientID string                    `json:"client_id"`
	Proof    model.AuthenticationProof `json:"proof"`
}

// requirePasswordChange 当原始密码已过期时，会创建一个密码替换质询
func requirePasswordChange(ctx context.Context, u *model.User, evidence AuthenticationEvidence, request BrowserAuthentication) (string, error) {
	if browserRequestFor(ctx).audience != accountAudience || evidence.Proof.Primary != model.FactorPassword || evidence.Proof.TemporaryPassword {
		return "", nil
	}

	p, err := policy.Get(ctx)

	if err != nil {
		return "", err
	}

	if !policy.PasswordExpired(p, u) {
		return "", nil
	}

	if evidence.Proof.TOTPPaused {
		return "", apperrors.ErrOriginalAuthenticationRequired
	}

	// 在浏览器中保存经过验证的凭证和账号修订信息
	browser, err := request.challengeBinding()
	if err != nil {
		return "", err
	}
	id := security.Token()
	pending := passwordChangeChallenge{
		UserID:   u.ID,
		Browser:  security.Digest(browser),
		Stamp:    AuthStamp(u),
		ClientID: CurrentSourceApplication(ctx).ID,
		Proof:    evidence.Proof,
	}

	if err = cache.Put(ctx, "password-change", id, pending, 5*time.Minute); err != nil {
		return "", err
	}

	return id, nil
}

// ReplaceRequiredPassword 在验证浏览器质询后，执行密码更改并创建新会话
func ReplaceRequiredPassword(
	ctx context.Context, challengeID, password string, request BrowserAuthentication,
) (AuthenticationResult, *SourceApplication, error) {
	if allowed, err := cache.Allow(ctx, "password-complete-ip", request.Address, 20, 5*time.Minute); err != nil {
		return AuthenticationResult{}, nil, err
	} else if !allowed {
		return AuthenticationResult{}, nil, apperrors.ErrRequestRateLimited
	}
	change, err := verifyPasswordChange(ctx, challengeID, request.Browser)
	if err != nil {
		return AuthenticationResult{}, nil, err
	}

	// 通过密码更改和会话审计，保留已验证的应用
	u, pending := change.user, change.challenge
	source := SourceApplication{ID: pending.ClientID}
	ctx = WithSourceApplication(ctx, source)
	checkAccount := func() error {
		return RejectCurrentPassword(ctx, u, password)
	}
	var result AuthenticationResult

	// 按当前实例的密码策略验证候选密码，再把通过校验的结果交给写入步骤
	err = policy.WithPassword(ctx, password, u, checkAccount, func(accepted policy.PasswordWrite) error {
		var issueErr error
		result, issueErr = change.replace(ctx, request, challengeID, accepted)
		return issueErr
	})
	if err != nil {
		return AuthenticationResult{}, &source, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.complete_password_change")
	}

	// 已提交的密码使质询的账号标记失效
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()

	// 只有缓存里仍是本次使用的挑战时才删除，保留之后签发的新挑战
	_, err = cache.RemoveIfEqual(cleanup, "password-change", challengeID, change.snapshot)
	logger.RetainFailure(ctx, apperrors.WithContext(err, "auth.password_change.cleanup"))
	UnlockAfterPasswordChange(ctx, result.User)
	return result, &source, nil
}

// passwordChangeEvidence 保留账号和经过验证的与浏览器相关的替代凭证
type passwordChangeEvidence struct {
	user      *model.User
	challenge passwordChangeChallenge
	snapshot  string
}

// verifyPasswordChange 加载账号及其与浏览器相关的替代证据
func verifyPasswordChange(ctx context.Context, challengeID, browser string) (*passwordChangeEvidence, error) {
	var pending passwordChangeChallenge

	snapshot, err := cache.GetSnapshot(ctx, "password-change", challengeID, &pending)
	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.verify_password_change")
	}

	if !pending.Proof.Valid() || !security.Equal(pending.Browser, security.Digest(browser)) {
		return nil, denied()
	}

	u, err := repository.ByID(ctx, pending.UserID)

	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.verify_password_change")
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if u.Disabled || AuthStamp(u) != pending.Stamp {
		return nil, denied()
	}

	return &passwordChangeEvidence{user: u, challenge: pending, snapshot: snapshot}, nil
}

// replace 在同时更改凭据和会话时，检查当前的替换证据
func (change *passwordChangeEvidence) replace(
	ctx context.Context, request BrowserAuthentication, id string, accepted policy.PasswordWrite,
) (AuthenticationResult, error) {
	write := func(tx *xorm.Session) error {
		if err := accepted.Hold(tx); err != nil {
			return err
		}
		var current passwordChangeChallenge
		if err := cache.Get(ctx, "password-change", id, &current); err != nil {
			return err
		}
		if current != change.challenge {
			return denied()
		}
		return replaceExpiredPassword(ctx, tx, change.user, accepted.Hash, request.Address)
	}
	evidence := AuthenticationEvidence{Proof: change.challenge.Proof}
	user, session, token, err := ReplaceBrowserSession(ctx, request, change.user, evidence, write)
	return AuthenticationResult{User: user, Session: session, Token: token}, err
}

// replaceExpiredPassword 提交新的凭据、会话撤销以及身份验证事件
func replaceExpiredPassword(ctx context.Context, tx *xorm.Session, u *model.User, hash, address string) error {
	if err := repository.ReplacePassword(ctx, tx, u, hash, false); err != nil {
		return err
	}
	audit := database.TransactionOf(tx)
	if err := repository.WriteAudit(ctx, audit, repository.AuditRecord(ctx, u.UID, u.UID, auditevent.AccountPasswordChange, address)); err != nil {
		return err
	}
	return repository.WriteAudit(ctx, audit, repository.AuditRecord(ctx, u.UID, u.UID, auditevent.AuthLogin, address))
}
