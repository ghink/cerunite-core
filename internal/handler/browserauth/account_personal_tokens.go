package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"git.ghink.net/ghink/cerunite-core/internal/service/personal"
	"github.com/gofiber/fiber/v3"
)

// AccountPersonalTokens 为已登录的账号渲染一页个人凭据元数据
func AccountPersonalTokens(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	_, user := auth.CurrentBrowserAuthority(c.Context())
	items, total, err := personal.ListBrowserTokens(c.Context(), database.ForContext(c.Context()), user, page.Size, page.Offset())
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}
