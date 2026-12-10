package auth

import (
	"context"
	"encoding/json"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// AuthenticateAdministratorFactor 针对当前账号会话验证额外的验证因素
func AuthenticateAdministratorFactor(ctx context.Context, code string, request BrowserAuthentication) (AuthenticationResult, error) {
	session, user := CurrentBrowserAuthority(ctx)
	if session == nil || user == nil {
		return AuthenticationResult{}, apperrors.ErrAuthenticationRequired
	}
	factor, err := VerifyFactor(ctx, user, code)
	if err != nil {
		return AuthenticationResult{}, err
	} else if factor == "" {
		return AuthenticationResult{}, denied()
	}
	return CompleteAuthentication(ctx, user, AdditionalFactorEvidence(session, factor), request)
}

// AuthenticateElevationPasskey 验证与会话相关的断言，并授予管理员会话权限
func AuthenticateElevationPasskey(ctx context.Context, id string, credential json.RawMessage, request BrowserAuthentication) (AuthenticationResult, error) {
	assertion, err := finishPasskeyAssertionFor(ctx, id, credential, request)
	if err != nil {
		return AuthenticationResult{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.elevate_passkey_finish")
	}
	return CompleteAuthentication(ctx, assertion.user, assertion.evidence, request)
}

// AuthenticateRecent 从当前账号发起管理员会话，该账号已启用多因素认证
func AuthenticateRecent(ctx context.Context, request BrowserAuthentication) (AuthenticationResult, error) {
	session, user := CurrentBrowserAuthority(ctx)
	if session == nil || user == nil {
		return AuthenticationResult{}, apperrors.ErrAuthenticationRequired
	}
	if !session.Proof.HasMFA() || !Recent(session) {
		return AuthenticationResult{}, apperrors.ErrSecondFactorRequired
	}
	return CompleteAuthentication(ctx, user, RecentEvidence(session), request)
}
