// Package pagehttp 绑定列表请求并渲染其分页字段
package pagehttp

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/gofiber/fiber/v3"
)

// Request 读取单页参数或选择第一页
func Request(c fiber.Ctx, size int) (model.Page, error) {
	values := c.Request().URI().QueryArgs().PeekMulti("page")
	switch len(values) {
	case 0:
		return model.ParsePage("", size)
	case 1:
		return model.ParsePage(string(values[0]), size)
	default:
		return model.Page{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "pagination.page")
	}
}

// Envelope 渲染列表响应的记录和分页元数据
func Envelope(page model.Page, items any, total int64) fiber.Map {
	return fiber.Map{"items": items, "total": total, "page": page.Number, "page_size": page.Size}
}
