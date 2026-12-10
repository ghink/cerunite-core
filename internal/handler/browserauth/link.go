package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"github.com/gofiber/fiber/v3"
)

// RequestLink 排队处理电子邮件登录或密码恢复链接
func RequestLink(c fiber.Ctx) error {
	var input struct {
		Email     string `json:"email"`
		Purpose   string `json:"purpose"`
		RequestID string `json:"request_id"`
	}
	if bind(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.request_link")
	}
	if err := auth.RequestEmailLink(c.Context(), input.Email, input.Purpose, input.RequestID, browsertransport.Authentication(c)); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}

// InspectLink 验证有效电子邮件链接的公开用途和有效期
func InspectLink(c fiber.Ctx) error {
	var input struct {
		Token string `json:"token"`
	}
	if bind(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.inspect_link")
	}
	link, err := auth.InspectEmailLink(c.Context(), input.Token, browsertransport.Authentication(c))
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(fiber.Map{"purpose": link.Purpose, "email": link.Email, "expires_at": link.ExpiresAt, "request_id": link.RequestID})
}

// CompleteLink 兑换一个电子邮件链接并传递账号操作结果
func CompleteLink(c fiber.Ctx) error {
	var input struct {
		Token    string `json:"token"`
		Password string `json:"password"`
		MFA      string `json:"mfa_code"`
	}
	if bind(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.complete_link")
	}
	result, reset, err := auth.RedeemEmailLink(c.Context(), input.Token, input.Password, input.MFA, browsertransport.Authentication(c))
	if err != nil {
		return err
	}

	// 密码重置成功后清理浏览器会话，登录用途的链接则继续返回认证结果
	if reset {
		browsertransport.ClearSession(c)
		return c.JSON(fiber.Map{"password_reset": true})
	}
	return authenticationResponse(c, result, nil)
}
