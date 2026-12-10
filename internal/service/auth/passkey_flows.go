package auth

import (
	"context"
	"encoding/json"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// AuthenticatePasskey 验证与浏览器相关的断言证据，并启动账号会话
func AuthenticatePasskey(ctx context.Context, id string, credential json.RawMessage, request BrowserAuthentication) (AuthenticationResult, error) {
	assertion, err := finishPasskeyLogin(ctx, id, credential, request)
	if err != nil {
		return AuthenticationResult{}, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.passkey_finish")
	}
	return CompleteAuthentication(ctx, assertion.user, assertion.evidence, request)
}
