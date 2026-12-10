package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Captcha 在执行认证操作之前需要配置人工验证
func Captcha(action string) fiber.Handler {
	return func(c fiber.Ctx) error {
		verification, err := auth.PrepareCaptcha(c.Context(), c.IP())
		if err != nil {
			return err
		}
		if verification == nil {
			return c.Next()
		}
		var input struct {
			Captcha auth.CaptchaProof `json:"captcha"`
		}
		if httprequest.BindJSON(c, &input) != nil {
			return apperrors.ErrCaptchaRequired
		}
		if err := verification.Verify(c.Context(), input.Captcha, action); err != nil {
			return err
		}
		return c.Next()
	}
}

// Source 在身份验证前附加浏览器验证的应用上下文
func Source(c fiber.Ctx) error {
	var input struct {
		RequestID string `json:"request_id"`
	}
	if httprequest.BindJSON(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.source")
	}
	if input.RequestID != "" {
		source, err := auth.ResolveLoginSource(c.Context(), input.RequestID, browsertransport.Binding(c))
		if err != nil {
			return err
		}
		c.SetContext(auth.WithSourceApplication(c.Context(), source))
	}
	return c.Next()
}
