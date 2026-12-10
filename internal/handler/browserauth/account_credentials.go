package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/account"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// accountAuthority 绑定验证过的账号会话和可信的请求地址
func accountAuthority(c fiber.Ctx) account.Authority {
	s, u := auth.CurrentBrowserAuthority(c.Context())
	return account.Authority{Session: s, User: u, Address: c.IP()}
}

// bindAccountJSON 解码浏览器账号请求体
func bindAccountJSON(c fiber.Ctx, dst any) error {
	return apperrors.WithContext(httprequest.JSONBody(c, dst), "account.bind")
}

// AccountPassword 在成功时绑定密码更改并清除之前的会话
func AccountPassword(c fiber.Ctx) error {
	a := accountAuthority(c)
	var req struct {
		CurrentPassword string `json:"current_password"`
		Password        string `json:"password"`
	}
	if err := bindAccountJSON(c, &req); err != nil {
		return err
	}
	if err := account.ChangePassword(c.Context(), database.ForContext(c.Context()), a, req.CurrentPassword, req.Password); err != nil {
		return err
	}
	browsertransport.ClearSession(c)
	return c.JSON(fiber.Map{"ok": true})
}

// AccountContactCode 绑定替代联系人并传递其质询标识符
func AccountContactCode(c fiber.Ctx) error {
	a := accountAuthority(c)
	var req struct {
		Identifier string `json:"identifier"`
	}
	if err := bindAccountJSON(c, &req); err != nil {
		return err
	}

	// 将验证码挑战绑定到本次浏览器和会话受众，响应只带后续验证需要的挑战标识
	id, err := account.SendContactCode(
		c.Context(), a, req.Identifier, auth.BrowserAudience(c.Context()), func() string { return browsertransport.EnsureBinding(c) },
	)
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"challenge_id": id})
}

// AccountContact 绑定凭证并清除已撤销的会话 Cookie
func AccountContact(c fiber.Ctx) error {
	a := accountAuthority(c)
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Code        string `json:"code"`
	}
	if err := bindAccountJSON(c, &req); err != nil {
		return err
	}
	if err := account.ChangeContact(
		c.Context(), database.ForContext(c.Context()), a, req.ChallengeID, req.Code, browsertransport.Binding(c), auth.BrowserAudience(c.Context()),
	); err != nil {
		return err
	}
	browsertransport.ClearSession(c)
	return c.JSON(fiber.Map{"ok": true})
}
