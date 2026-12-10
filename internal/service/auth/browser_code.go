package auth

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"xorm.io/xorm"
)

// RequestVerificationCode 为允许的目的创建一个与浏览器相关的联系质询
func RequestVerificationCode(ctx context.Context, identifier, purpose string, request BrowserAuthentication) (string, error) {
	if purpose != "register" && purpose != "login" && purpose != "reset" {
		return "", apperrors.ErrVerificationPurposeInvalid
	}
	settings, err := policy.Get(ctx)
	if err != nil {
		return "", err
	}
	audience := browserRequestFor(ctx).audience
	if purpose == "register" && (!settings.Registration || audience == administratorAudience) {
		return "", apperrors.ErrRegistrationUnavailable
	}
	identifier, err = NormaliseIdentifier(identifier)
	if err != nil {
		return "", apperrors.ErrContactIdentifierInvalid
	}

	// 当联系人未识别账号时，保持不透明的质询行为
	userID := ""
	if purpose != "register" {
		user, err := repository.ByIdentifier(ctx, identifier)
		if err != nil && !errors.Is(err, apperrors.ErrRecordNotFound) {
			return "", SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.code")
		}
		if user != nil {
			userID = user.ID
		}
	}
	browser, err := request.challengeBinding()
	if err != nil {
		return "", err
	}
	return SendCode(ctx, identifier, purpose, browser, string(audience), userID, request.Address, CurrentSourceApplication(ctx))
}

// CheckRegistration 仅允许在当前实例的策略下注册账号
func CheckRegistration(ctx context.Context) error {
	settings, err := policy.Get(ctx)
	if err != nil {
		return err
	}
	if !settings.Registration || browserRequestFor(ctx).audience != accountAudience {
		return apperrors.ErrRegistrationUnavailable
	}
	return nil
}

// RegisterAccount 创建已验证的账号及其首个浏览器会话
func RegisterAccount(ctx context.Context, challengeID, code, password, displayName string, request BrowserAuthentication) (AuthenticationResult, error) {
	if err := CheckRegistration(ctx); err != nil {
		return AuthenticationResult{}, err
	}
	if !validate.DisplayName(displayName, true) {
		return AuthenticationResult{}, apperrors.ErrRegistrationProfileInvalid
	}
	audience := string(browserRequestFor(ctx).audience)
	challenge, err := VerifyCode(ctx, challengeID, code, "register", request.Browser, audience, false)
	if err != nil {
		return AuthenticationResult{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.register.verify")
	}
	candidate, err := registrationCandidate(ctx, challenge, displayName)
	if err != nil {
		return AuthenticationResult{}, err
	}

	// 使用验证后的注册信息，提交已批准的密码
	proof := registrationProof{id: challengeID, challenge: challenge}
	var result AuthenticationResult

	// 按当前实例的密码策略验证候选密码，再把通过校验的结果交给写入步骤
	err = policy.WithPassword(ctx, password, candidate, nil, func(accepted policy.PasswordWrite) error {
		var issueErr error
		result, issueErr = createRegisteredAccount(ctx, proof, displayName, accepted, request)
		return issueErr
	})
	if err == nil {
		ClearCommittedCode(ctx, challengeID, challenge, "auth.register.cleanup")
	}
	return result, err
}

// AuthenticateContact 通过生成的会话或第二个验证因素，提交与浏览器相关的联系证据
func AuthenticateContact(ctx context.Context, challengeID, code string, request BrowserAuthentication) (AuthenticationResult, *SourceApplication, error) {
	audience := string(browserRequestFor(ctx).audience)
	challenge, err := VerifyCode(ctx, challengeID, code, "login", request.Browser, audience, false)
	if err != nil {
		return AuthenticationResult{}, nil, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.code_login")
	}
	user, err := verifiedContactAccount(ctx, challenge)
	if err != nil {
		return AuthenticationResult{}, nil, err
	}
	source := SourceApplication{ID: challenge.ClientID}
	ctx = WithSourceApplication(ctx, source)

	// 保留凭证以对抗同一锁定账号，该账号将接收下一个登录步骤
	claim := func(tx *xorm.Session) error {
		// 在当前事务中锁定账号并复核凭据版本，后续写入使用同一份账号状态
		if err := LockUser(tx, user); err != nil {
			return SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.code_login.account")
		}
		err := ClaimContactCode(ctx, tx, challengeID, challenge)
		return SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.code_login.claim")
	}
	result, err := issueBoundLogin(ctx, user, ContactProof(challenge.Identifier), request, claim)
	if err == nil {
		// 数据库操作已提交，此时才清理与这次操作对应的验证码挑战
		ClearCommittedCode(ctx, challengeID, challenge, "auth.code_login.cleanup")
	}
	return result, &source, err
}

// AuthenticateSecondFactor 验证浏览器质询并使用已注册的第二种验证因素
func AuthenticateSecondFactor(ctx context.Context, challengeID, code, browser string) (*model.User, AuthenticationEvidence, SourceApplication, error) {
	if allowed, err := cache.Allow(ctx, "mfa-attempt", challengeID, 5, 5*time.Minute); err != nil {
		return nil, AuthenticationEvidence{}, SourceApplication{}, err
	} else if !allowed {
		return nil, AuthenticationEvidence{}, SourceApplication{}, denied()
	}

	// 将待处理的质询与浏览器和当前账号权限绑定
	var pending MFAChallenge
	if err := cache.Get(ctx, "mfa", challengeID, &pending); err != nil {
		return nil, AuthenticationEvidence{}, SourceApplication{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.mfa")
	}
	audience := string(browserRequestFor(ctx).audience)
	if !pending.Proof.Valid() || pending.Audience != audience || !security.Equal(pending.Browser, security.Digest(browser)) {
		return nil, AuthenticationEvidence{}, SourceApplication{}, denied()
	}
	user, err := repository.ByID(ctx, pending.UserID)
	if err != nil {
		return nil, AuthenticationEvidence{}, SourceApplication{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.mfa")
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if user == nil || user.Disabled || pending.Stamp != AuthStamp(user) {
		return nil, AuthenticationEvidence{}, SourceApplication{}, denied()
	}

	// 在获取待处理的浏览器凭证之前，先完成验证因素
	factor, err := verifySecondFactor(ctx, user, code, &pending.Epoch)
	if err != nil {
		return nil, AuthenticationEvidence{}, SourceApplication{}, err
	} else if factor == "" {
		return nil, AuthenticationEvidence{}, SourceApplication{}, denied()
	}

	// 从缓存中原子取出一次性挑战，同一标识只能由一个请求继续处理
	if err = cache.Take(ctx, "mfa", challengeID, &pending); err != nil {
		return nil, AuthenticationEvidence{}, SourceApplication{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.mfa")
	}
	pending.Proof.Second = factor
	return user, AuthenticationEvidence{Proof: pending.Proof}, SourceApplication{ID: pending.ClientID}, nil
}
