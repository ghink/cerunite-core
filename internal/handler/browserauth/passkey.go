package browserauth

import (
	"encoding/json"

	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/gofiber/fiber/v3"
)

// passkeyInput 持有质询和浏览器生成的 WebAuthn 凭据
type passkeyInput struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

// PasskeyBegin 为浏览器登录发起可发现的通行密钥质询
func PasskeyBegin(c fiber.Ctx) error {
	options, id, err := auth.BeginPasskeyLogin(c.Context(), browsertransport.Authentication(c))
	return passkeyChallengeResponse(c, options, id, auth.SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.passkey_begin"))
}

// PasskeyFinish 验证一个浏览器的通行密钥断言，并传递账号会话信息
func PasskeyFinish(c fiber.Ctx) error {
	var input passkeyInput
	if err := bind(c, &input); err != nil {
		return err
	}
	result, err := auth.AuthenticatePasskey(c.Context(), input.ChallengeID, input.Credential, browsertransport.Authentication(c))
	return authenticationResponse(c, result, err)
}

// ElevatePasskeyBegin 为当前账号会话创建一个与会话绑定的通行密钥质询
func ElevatePasskeyBegin(c fiber.Ctx) error {
	options, id, err := auth.BeginPasskeyAssertionFor(c.Context(), browsertransport.Authentication(c))
	return passkeyChallengeResponse(c, options, id, auth.SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.elevate_passkey_begin"))
}

// ElevatePasskeyFinish 验证当前账号的通行密钥，并启动管理员会话
func ElevatePasskeyFinish(c fiber.Ctx) error {
	var input passkeyInput
	if err := bind(c, &input); err != nil {
		return err
	}
	result, err := auth.AuthenticateElevationPasskey(c.Context(), input.ChallengeID, input.Credential, browsertransport.Authentication(c))
	return authenticationResponse(c, result, err)
}

// ElevateRecent 从账号的近期多因素认证中提供一个管理员会话
func ElevateRecent(c fiber.Ctx) error {
	result, err := auth.AuthenticateRecent(c.Context(), browsertransport.Authentication(c))
	return authenticationResponse(c, result, err)
}

// passkeyChallengeResponse 统一返回质询标识和 WebAuthn 规定的公钥选项
func passkeyChallengeResponse(c fiber.Ctx, options any, challengeID string, err error) error {
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"challenge_id": challengeID, "public_key": options})
}
