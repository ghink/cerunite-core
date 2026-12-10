package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/service/policy"

	"github.com/gofiber/fiber/v3"
)

// challengeInput 携带浏览器验证端点所接受的字段
type challengeInput struct {
	ChallengeID string `json:"challenge_id"`
	Code        string `json:"code"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
	TOTPCode    string `json:"totp_code"`
}

// Code 请求进行联系验证质询
func Code(c fiber.Ctx) error {
	var input struct {
		Identifier string `json:"identifier"`
		Purpose    string `json:"purpose"`
	}
	if err := bind(c, &input); err != nil {
		return err
	}
	id, err := auth.RequestVerificationCode(c.Context(), input.Identifier, input.Purpose, browsertransport.Authentication(c))
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"challenge_id": id})
}

// Register 从验证的质询中创建一个账号
func Register(c fiber.Ctx) error {
	ctx := policy.WithRequestSnapshot(c.Context())
	c.SetContext(ctx)
	if err := auth.CheckRegistration(ctx); err != nil {
		return err
	}
	var input challengeInput
	if err := bind(c, &input); err != nil {
		return err
	}
	result, err := auth.RegisterAccount(ctx, input.ChallengeID, input.Code, input.Password, input.DisplayName, browsertransport.Authentication(c))
	return authenticationResponse(c, result, err)
}

// CodeLogin 使用验证过的联系代码开始浏览器身份验证
func CodeLogin(c fiber.Ctx) error {
	var input challengeInput
	if err := bind(c, &input); err != nil {
		return err
	}
	request := browsertransport.Authentication(c)
	result, source, err := auth.AuthenticateContact(c.Context(), input.ChallengeID, input.Code, request)
	if source != nil {
		c.SetContext(auth.WithSourceApplication(c.Context(), *source))
	}
	return authenticationResponse(c, result, err)
}

// MFA 通过浏览器绑定的第二因素质询完成登录
func MFA(c fiber.Ctx) error {
	var input challengeInput
	if err := bind(c, &input); err != nil {
		return err
	}
	request := browsertransport.Authentication(c)
	user, proof, source, err := auth.AuthenticateSecondFactor(c.Context(), input.ChallengeID, input.Code, request.Browser)
	if err != nil {
		return err
	}

	// 第二因素验证完成后恢复原请求的来源应用，再按该应用的上下文完成登录
	ctx := auth.WithSourceApplication(c.Context(), source)
	c.SetContext(ctx)
	result, err := auth.CompleteAuthentication(ctx, user, proof, request)
	return authenticationResponse(c, result, err)
}

// ElevateTOTP 使用新的第二因素完成管理员权限提升
func ElevateTOTP(c fiber.Ctx) error {
	var input struct {
		Code string `json:"code"`
	}
	if err := bind(c, &input); err != nil {
		return err
	}
	result, err := auth.AuthenticateAdministratorFactor(c.Context(), input.Code, browsertransport.Authentication(c))
	return authenticationResponse(c, result, err)
}
