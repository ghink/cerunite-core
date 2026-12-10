package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/service/account"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// AccountSessions 为已登录的账号显示一页活动会话信息
func AccountSessions(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	session, user := auth.CurrentBrowserAuthority(c.Context())
	views, total, err := account.BrowserSessions(c.Context(), database.ForContext(c.Context()), user.ID, session.ID, page, geolocation.Default.Lookup)
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, views, total))
}

// RevokeAccountSession 当前时，撤销所请求的会话并清除本地会话 Cookie
func RevokeAccountSession(c fiber.Ctx) error {
	input := browserSessionRevocation(c)
	id := c.Params("id")
	continuation, err := account.RevokeBrowserSession(c.Context(), database.ForContext(c.Context()), input, id)
	if err != nil {
		return err
	}
	currentEnded := id == input.Session.ID
	if currentEnded {
		browsertransport.ClearLogoutSessions(c)
	}
	return c.JSON(fiber.Map{"ok": true, "logout_url": continuation, "current_session_ended": currentEnded})
}

// LogoutAllAccountSessions 撤销所有会话并清除本地会话 Cookie
func LogoutAllAccountSessions(c fiber.Ctx) error {
	continuation, err := account.RevokeAllBrowserSessions(c.Context(), database.ForContext(c.Context()), browserSessionRevocation(c))
	if err != nil {
		return err
	}
	browsertransport.ClearLogoutSessions(c)
	return c.JSON(fiber.Map{"ok": true, "logout_url": continuation})
}

// browserSessionRevocation 绑定账号权限和注销继续数据
func browserSessionRevocation(c fiber.Ctx) account.SessionRevocation {
	session, user := auth.CurrentBrowserAuthority(c.Context())
	return account.SessionRevocation{
		Session: session, User: user, Address: c.IP(), Locale: i18n.Locale(c.Context(), "zh-CN"),
		AdministratorToken: c.Cookies(auth.CookieName("admin")),
		ReturnURL:          data.StrConcat(config.Get().URLs.Account, "/login"),
		BrowserBinding:     func() string { return browsertransport.EnsureBinding(c) },
	}
}
