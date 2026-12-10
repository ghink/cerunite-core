package adminapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// DynamicClients 返回一页发现的应用程序列表
func DynamicClients(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 50)
	if err != nil {
		return err
	}
	items, total, err := admin.ListDynamicClients(c.Context(), database.ForContext(c.Context()), page)
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// UpdateDynamicClient 将带有版本更新的更改绑定到发现可用性
func UpdateDynamicClient(c fiber.Ctx) error {
	var input struct {
		Version int64 `json:"version"`
		Blocked *bool `json:"blocked"`
	}
	if httprequest.JSONBody(c, &input) != nil || input.Blocked == nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.update_dynamic_client")
	}
	return ok(c, admin.UpdateDynamicClient(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"), input.Version, *input.Blocked))
}

// DeleteDynamicClient 绑定已失效的已发现应用的版本
func DeleteDynamicClient(c fiber.Ctx) error {
	var input struct {
		Version int64 `json:"version"`
	}
	if httprequest.JSONBody(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.delete_dynamic_client")
	}
	return ok(c, admin.DeleteDynamicClient(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"), input.Version))
}
