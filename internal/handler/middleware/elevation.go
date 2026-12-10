package middleware

import (
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"github.com/gofiber/fiber/v3"
)

// RequireElevation 将升级操作绑定到活跃的管理员账号会话
func RequireElevation(c fiber.Ctx) error {
	if auth.BrowserAudience(c.Context()) != "admin" {
		return apperrors.ErrAdministratorAuthenticationRequired
	}

	// 提升管理员权限前读取普通账号会话，并用这份会话检查管理员身份及 CSRF 凭据
	s, u, err := auth.SessionFromRequest(c.Context(), c.Cookies(auth.CookieName("account")), "account")
	if err != nil {
		return auth.SessionFailure(err, apperrors.ErrAccountAuthenticationRequired, "middleware.require_elevation")
	}
	if !u.Admin {
		return apperrors.ErrAdministratorAccessRequired
	}
	if !security.Equal(c.Get("X-CSRF-Token"), s.CSRF) {
		return apperrors.ErrCSRFInvalid
	}
	browsertransport.BindAuthority(c, s, u)
	return c.Next()
}
