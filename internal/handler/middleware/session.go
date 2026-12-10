// Package middleware 验证请求权限并附加审计上下文
package middleware

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"github.com/gofiber/fiber/v3"
)

// require 验证选定的会话受众和 CSRF 凭证的有效性
func require(c fiber.Ctx, admin bool) error {
	audience := auth.BrowserAudience(c.Context())

	if admin && audience != "admin" {
		return apperrors.ErrAdministratorAuthenticationRequired
	}

	s, u, err := auth.SessionFromRequest(c.Context(), c.Cookies(auth.CookieName(audience)), audience)

	if err != nil {
		return auth.SessionFailure(err, apperrors.ErrAuthenticationRequired, "middleware.require")
	}

	if admin {
		_, accountUser, accountErr := auth.SessionFromRequest(c.Context(), c.Cookies(auth.CookieName("account")), "account")

		if accountErr != nil {
			return auth.SessionFailure(accountErr, apperrors.ErrAccountAuthenticationRequired, "middleware.require")
		}

		if accountUser.ID != u.ID {
			return apperrors.ErrAccountAuthenticationRequired
		}
	}

	if admin && (!u.Admin || !s.Proof.HasMFA()) {
		return apperrors.ErrAdministratorAuthenticationRequired
	}

	// 写请求还需核对与当前会话绑定的 CSRF 令牌，通过后才进入业务处理器
	if c.Method() != "GET" && c.Method() != "HEAD" && !security.Equal(c.Get("X-CSRF-Token"), s.CSRF) {
		return apperrors.ErrCSRFInvalid
	}

	browsertransport.BindAuthority(c, s, u)
	return c.Next()
}

// RequireSession 需要实时账号或管理员会话
func RequireSession(c fiber.Ctx) error { return require(c, false) }

// RequireAccount 需要活跃的个人账号会话
func RequireAccount(c fiber.Ctx) error {
	if auth.BrowserAudience(c.Context()) != "account" {
		return apperrors.ErrAccountAudienceRequired
	}
	return require(c, false)
}

// RequireAdmin 需要提升的管理员会话和匹配的账号会话
func RequireAdmin(c fiber.Ctx) error { return require(c, true) }

// RequireRecent 需要最近一次身份验证的会话
func RequireRecent(c fiber.Ctx) error {
	s, _ := auth.CurrentBrowserAuthority(c.Context())
	if !auth.Recent(s) {
		return apperrors.ErrRecentAuthenticationRequired
	}
	return c.Next()
}

// RequireOriginal 需要一个没有临时支持凭据的账号会话来创建
func RequireOriginal(c fiber.Ctx) error {
	s, _ := auth.CurrentBrowserAuthority(c.Context())
	if s == nil || s.SupportStamp != "" {
		return apperrors.ErrOriginalAuthenticationRequired
	}
	return c.Next()
}
