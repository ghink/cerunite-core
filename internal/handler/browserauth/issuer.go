package browserauth

import (
	"time"

	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/browserpage"

	"git.ghink.net/ghink/cerunite-core/internal/service/logout"
	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"github.com/gofiber/fiber/v3"
)

// Discovery 生成当前签发方的 OpenID 发现文档
func Discovery(c fiber.Ctx) error {
	info, err := oidc.Discover(c.Context(), database.ForContext(c.Context()), oidc.Provider, oidc.S, config.Get().URLs.API)
	if err != nil {
		return err
	}
	c.Set("Access-Control-Allow-Origin", "*")
	c.Append("Access-Control-Expose-Headers", "Age", "Date")
	return c.JSON(info)
}

// CompleteLogout 绑定回执并渲染依赖方通知页面
func CompleteLogout(c fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	if allowed, err := cache.Allow(c.Context(), "logout-page", c.IP(), 90, time.Minute); err != nil {
		return err
	} else if !allowed {
		return apperrors.ErrRequestRateLimited
	}

	if len(c.Queries()) != 1 || len(c.Request().URI().QueryArgs().PeekMulti("ticket")) != 1 {
		return apperrors.WithContext(apperrors.ErrLogoutReceiptExpired, "logout.complete.ticket")
	}
	page, err := logout.CompletePage(c.Context(), database.ForContext(c.Context()), c.Query("ticket"), browsertransport.Binding(c))
	if err != nil {
		return err
	}
	return browserpage.Render(c, fiber.StatusOK, page)
}
