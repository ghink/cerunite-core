package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"github.com/gofiber/fiber/v3"
)

// AccountIdentities 为已登录的账号提供一页平台身份信息
func AccountIdentities(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	_, user := auth.CurrentBrowserAuthority(c.Context())
	items, total, err := oidc.ListMiniIdentities(c.Context(), database.ForContext(c.Context()), user.ID, page.Size, page.Offset())
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// UnlinkAccountIdentity 绑定选定的身份并撤销其授权
func UnlinkAccountIdentity(c fiber.Ctx) error {
	s, u := auth.CurrentBrowserAuthority(c.Context())
	if err := oidc.UnlinkMiniIdentity(c.Context(), database.ForContext(c.Context()), s, u, c.Params("id"), c.IP()); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}
