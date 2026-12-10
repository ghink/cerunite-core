// Package browser 将浏览器凭据和身份验证元数据绑定到 HTTP 请求中
package browser

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"github.com/gofiber/fiber/v3"
)

// AdminAudience 在身份验证或请求绑定之前声明管理员受众
func AdminAudience(c fiber.Ctx) error {
	c.SetContext(auth.WithAdministratorAudience(c.Context()))
	return c.Next()
}

// BindAuthority 将浏览器边界验证的账号和会话附加起来
func BindAuthority(c fiber.Ctx, session *model.Session, user *model.User) {
	c.SetContext(auth.WithBrowserAuthority(c.Context(), session, user))
}

// Binding 读取浏览器绑定 Cookie
func Binding(c fiber.Ctx) string {
	return c.Cookies(auth.CookieName("browser"))
}

// EnsureBinding 重新使用或生成新的质询所需的浏览器绑定
func EnsureBinding(c fiber.Ctx) string {
	if value := Binding(c); len(value) >= 32 && len(value) <= 128 {
		return value
	}
	value := security.Token()
	c.Cookie(&fiber.Cookie{
		Name: auth.CookieName("browser"), Value: value, Path: "/", HTTPOnly: true,
		Secure: !config.Get().Development, SameSite: "Lax", MaxAge: 86400,
	})
	return value
}

// Authentication 捕获浏览器凭证、地址和会话元数据，用于身份验证场景
func Authentication(c fiber.Ctx) auth.BrowserAuthentication {
	return auth.BrowserAuthentication{
		Browser: Binding(c), EnsureBrowser: func() string { return EnsureBinding(c) },
		PreviousToken: c.Cookies(auth.CookieName(auth.BrowserAudience(c.Context()))), Address: c.IP(), UserAgent: c.Get("User-Agent"),
		Origin: c.Get("Origin"),
	}
}

// AdministratorAuthority 捕获原始浏览器管理员权限和关联账号 Cookie
func AdministratorAuthority(c fiber.Ctx) auth.AdministratorAuthority {
	session, user := auth.CurrentBrowserAuthority(c.Context())
	return auth.AdministratorAuthority{
		Session: session, User: user, AccountTokenHash: security.Digest(c.Cookies(auth.CookieName("account"))),
	}
}

// SetSession 写入经过验证的会话 Cookie
func SetSession(c fiber.Ctx, session *model.Session, token string) {
	c.Cookie(&fiber.Cookie{
		Name: auth.CookieName(session.Audience), Value: token, Path: "/", HTTPOnly: true,
		Secure: !config.Get().Development, SameSite: "Lax", Expires: session.ExpiresAt,
		MaxAge: int(session.ExpiresAt.Sub(session.AuthorityTime()).Seconds()),
	})
}

// ClearSession 销毁当前请求受众的会话 Cookie
func ClearSession(c fiber.Ctx) {
	ClearAudienceSession(c, auth.BrowserAudience(c.Context()))
}

// ClearLogoutSessions 销毁当前的会话 Cookie 及其账号端管理员相关组件
func ClearLogoutSessions(c fiber.Ctx) {
	audience := auth.BrowserAudience(c.Context())
	if audience == "account" {
		ClearAudienceSession(c, "admin")
	}
	ClearAudienceSession(c, audience)
}

// ClearAudienceSession 使一个指定的浏览器会话 Cookie 失效
func ClearAudienceSession(c fiber.Ctx, audience string) {
	c.Cookie(&fiber.Cookie{
		Name: auth.CookieName(audience), Value: "", Path: "/", HTTPOnly: true,
		Secure: !config.Get().Development, SameSite: "Lax", Expires: time.Unix(1, 0), MaxAge: -1,
	})
}
