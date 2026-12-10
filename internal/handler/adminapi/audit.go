package adminapi

import (
	"strconv"

	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"github.com/gofiber/fiber/v3"
)

// Audit 绑定审计事件的过滤器和请求页面
func Audit(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 50)
	if err != nil {
		return err
	}
	items, total, err := admin.ListAudit(c.Context(), database.ForContext(c.Context()), query(c), page)
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// AuditEvents 按组呈现本地化审计事件目录
func AuditEvents(c fiber.Ctx) error {
	return c.JSON(fiber.Map{"groups": admin.AuditEvents(c.Context())})
}

// AuditDetail 绑定审计记录标识符
func AuditDetail(c fiber.Ctx) error {
	id, err := strconv.ParseInt(c.Params("id"), 10, 64)
	if err != nil || id <= 0 {
		return apperrors.ErrResourceNotFound
	}
	item, err := admin.ReadAudit(c.Context(), database.ForContext(c.Context()), id)
	if err != nil {
		return err
	}
	return c.JSON(item)
}

// AuditExport 将过滤后的审计事件以私有 CSV 附件的形式呈现
func AuditExport(c fiber.Ctx) error {
	raw, err := admin.ExportAudit(c.Context(), database.ForContext(c.Context()), query(c))
	if err != nil {
		return err
	}
	c.Set("Content-Type", "text/csv; charset=utf-8")
	c.Set("Content-Disposition", `attachment; filename="cerunite-audit.csv"`)
	c.Set("Cache-Control", "no-store")
	return c.Send(raw)
}
