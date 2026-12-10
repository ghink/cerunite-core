package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"xorm.io/xorm"
)

// BrowserAuthentication 携带浏览器身份验证所使用的请求输入
type BrowserAuthentication struct {
	// Browser 是否使用现有的浏览器绑定来检查待处理的质询
	Browser string
	// EnsureBrowser 在发出新的浏览器质询时获取一个绑定
	EnsureBrowser func() string
	// PreviousToken 是否为当前受众的现有凭据
	PreviousToken string
	// Address 记录客户端地址用于限流和审计目的
	Address string
	// UserAgent 在会话创建时记录浏览器的用户代理信息
	UserAgent string
	// Origin 是否浏览器来源与通行密钥仪式相关联
	Origin string
}

// challengeBinding 在不替换现有绑定的情况下，为发布获取一个有效的绑定
func (request BrowserAuthentication) challengeBinding() (string, error) {
	if len(request.Browser) >= 32 && len(request.Browser) <= 128 {
		return request.Browser, nil
	}
	if request.EnsureBrowser == nil {
		return "", denied()
	}
	return request.EnsureBrowser(), nil
}

// AuthenticationResult 表示一个新的浏览器质询或已确认的身份验证会话
type AuthenticationResult struct {
	// MFAChallengeID 标识一个待处理的第二因素质询
	MFAChallengeID string
	// PasswordChangeChallengeID 标识一个必需的密码替换项
	PasswordChangeChallengeID string
	// User 持有与已提交的会话相关联的账号
	User *model.User
	// Session 保存新建的已验证会话和 CSRF 凭证
	Session *model.Session
	// Token 持有携带的凭据以在会话 Cookie 中传递
	Token string
}

// BeginAuthentication 将经过验证的主凭证推进到其登录结果或二次因素质询阶段
func BeginAuthentication(ctx context.Context, user *model.User, proof model.AuthenticationProof, request BrowserAuthentication) (AuthenticationResult, error) {
	proof, pending, err := preparePrimaryAuthentication(ctx, user, proof, request)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if pending == nil {
		return CompleteAuthentication(ctx, user, AuthenticationEvidence{Proof: proof}, request)
	}
	id := security.Token()
	if err := pending.store(ctx, id); err != nil {
		return AuthenticationResult{}, err
	}
	return AuthenticationResult{MFAChallengeID: id}, nil
}

// issueBoundLogin 通过会话或二次验证质询来提交一次性的主要证据
func issueBoundLogin(ctx context.Context, user *model.User, primary model.AuthenticationProof, request BrowserAuthentication,
	write func(*xorm.Session) error,
) (AuthenticationResult, error) {
	proof, pending, err := preparePrimaryAuthentication(ctx, user, primary, request)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if pending != nil {
		return issueBoundChallenge(ctx, pending, write)
	}
	return issueLoginSession(ctx, user, AuthenticationEvidence{Proof: proof}, request, sessionAccountChange{update: write})
}

// issueBoundChallenge 在提交相应的账号写入操作之前，发布第二个验证因素，并在提交后返回其 ID
func issueBoundChallenge(ctx context.Context, pending *MFAChallenge, write func(*xorm.Session) error) (AuthenticationResult, error) {
	id := security.Token()
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		if err := write(tx); err != nil {
			return err
		}
		return pending.store(ctx, id)
	})
	if err != nil {
		return AuthenticationResult{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.primary.challenge")
	}
	return AuthenticationResult{MFAChallengeID: id}, nil
}

// preparePrimaryAuthentication 验证主要凭证并准备所需的第二验证因素
func preparePrimaryAuthentication(
	ctx context.Context, user *model.User, proof model.AuthenticationProof, request BrowserAuthentication,
) (model.AuthenticationProof, *MFAChallenge, error) {
	if !proof.Valid() {
		return proof, nil, denied()
	}
	audience := browserRequestFor(ctx).audience
	if user.TOTPSecret != "" && TOTPPaused(user, time.Now()) && audience == accountAudience {
		proof.TOTPPaused = true
		return proof, nil, nil
	}
	if user.TOTPSecret == "" {
		if audience == administratorAudience {
			return proof, nil, apperrors.ErrAdministratorFactorRequired
		}
		return proof, nil, nil
	}

	// 在将新质询绑定到浏览器之前，保留当前的验证纪元
	epoch, err := prepareVerification(ctx, user, "mfa")
	if err != nil {
		return proof, nil, err
	}
	browser, err := request.challengeBinding()
	if err != nil {
		return proof, nil, err
	}
	pending := MFAChallenge{UserID: user.ID, Browser: security.Digest(browser), Audience: string(audience), Proof: proof,
		Stamp: AuthStamp(user), ClientID: CurrentSourceApplication(ctx).ID, Epoch: epoch}
	return proof, &pending, nil
}

// store 为验证窗口保存与浏览器相关的第二因素质询
func (pending *MFAChallenge) store(ctx context.Context, id string) error {
	return cache.Put(ctx, "mfa", id, pending, 5*time.Minute)
}

// CompleteAuthentication 验证所需的密码替换，并提交已认证的会话
func CompleteAuthentication(
	ctx context.Context, user *model.User, evidence AuthenticationEvidence, request BrowserAuthentication,
) (AuthenticationResult, error) {
	if !evidence.valid() {
		return AuthenticationResult{}, denied()
	}
	id, err := requirePasswordChange(ctx, user, evidence, request)
	if err != nil || id != "" {
		return AuthenticationResult{PasswordChangeChallengeID: id}, err
	}

	return issueLoginSession(ctx, user, evidence, request, sessionAccountChange{})
}

// issueLoginSession 将登录操作及其相关的账号变更一起完成
func issueLoginSession(
	ctx context.Context, user *model.User, evidence AuthenticationEvidence, request BrowserAuthentication, change sessionAccountChange,
) (AuthenticationResult, error) {
	updated, session, token, err := newSessionAfterChange(ctx, user, evidence, request, change, true)
	if err != nil {
		return AuthenticationResult{}, SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.complete")
	}
	return AuthenticationResult{User: updated, Session: session, Token: token}, nil
}
