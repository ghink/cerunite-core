package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"

	"github.com/gofiber/fiber/v3"
)

// DeviceClaim 将提交的设备码与浏览器关联
func DeviceClaim(c fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	if err := oidc.CheckDeviceClaimAdmission(c.Context(), c.IP()); err != nil {
		return err
	}
	var input struct {
		Code string `json:"user_code"`
	}
	if httprequest.LimitedJSON(c, &input, 8192) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.device_claim")
	}

	// 当用户案例存储其绑定时，创建浏览器 cookie
	id, err := oidc.ClaimDevice(c.Context(), input.Code, func() string { return browsertransport.EnsureBinding(c) })
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"request_id": id})
}

// DeviceInteraction 显示经过验证的浏览器设备授权提示
func DeviceInteraction(c fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	bound, err := oidc.LoadDeviceInteraction(c.Context(), c.Params("id"), browsertransport.Binding(c))
	if err != nil {
		return err
	}
	prompt, err := oidc.DescribeDeviceInteraction(c.Context(), bound, c.Cookies(auth.CookieName("account")))
	if err != nil {
		return err
	}
	return c.JSON(prompt)
}

// DeviceDecide 绑定并记录经过认证的设备的授权同意决策
func DeviceDecide(c fiber.Ctx) error {
	bound, err := oidc.LoadDeviceInteraction(c.Context(), c.Params("id"), browsertransport.Binding(c))
	if err != nil {
		return err
	}
	var input struct {
		Accept *bool `json:"accept"`
	}
	if err := httprequest.LimitedJSON(c, &input, 8192); err != nil {
		return apperrors.WithContext(err, "oidc.device_decide.bind")
	}
	if input.Accept == nil {
		return apperrors.WithContext(apperrors.ErrConsentDecisionRequired, "oidc.device_decide")
	}

	// 将权威账号和应用归属信息传递到响应边界
	session, user := auth.CurrentBrowserAuthority(c.Context())
	status, applicationID, err := oidc.DecideDeviceInteraction(c.Context(), bound, session, user, *input.Accept, c.IP())
	if applicationID != "" {
		c.SetContext(repository.WithAuditClient(c.Context(), applicationID))
	}
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"status": status})
}
