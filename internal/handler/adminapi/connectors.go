package adminapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Connectors 列出配置的通知、存储和安全服务
func Connectors(c fiber.Ctx) error { return connectors(c, false) }

// Platforms 列出配置好的第三方身份平台
func Platforms(c fiber.Ctx) error { return connectors(c, true) }

// connectors 绑定目录过滤器并渲染隐去凭据的元数据
func connectors(c fiber.Ctx, platforms bool) error {
	result, err := admin.ListConnectors(c.Context(), database.ForContext(c.Context()), query(c), platforms)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	body := pagehttp.Envelope(result.Page, result.Items, result.Total)
	body["drivers"] = result.Drivers
	body["capability_counts"] = result.CapabilityCounts
	return c.JSON(body)
}

// SaveConnector 绑定服务连接器创建或编辑
func SaveConnector(c fiber.Ctx) error { return saveConnector(c, false) }

// SavePlatform 绑定平台提供程序创建或编辑
func SavePlatform(c fiber.Ctx) error { return saveConnector(c, true) }

// saveConnector 绑定所选类别的配置和凭据更新
func saveConnector(c fiber.Ctx, platforms bool) error {
	var input admin.ConnectorInput
	if err := httprequest.JSONBody(c, &input); err != nil {
		return apperrors.WithContext(err, "admin.save_connector")
	}
	result, err := admin.StoreConnector(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"), platforms, input)
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// DeleteConnector 移除未使用的服务连接器
func DeleteConnector(c fiber.Ctx) error { return deleteConnector(c, false) }

// DeletePlatform 移除未使用的身份平台连接器
func DeletePlatform(c fiber.Ctx) error { return deleteConnector(c, true) }

// deleteConnector 绑定所选连接器的预期版本
func deleteConnector(c fiber.Ctx, platforms bool) error {
	var input struct {
		Revision int64 `json:"revision"`
	}
	if httprequest.JSONBody(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.delete_connector")
	}
	return ok(c, admin.RemoveConnector(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"), input.Revision, platforms))
}

// SaveDirectMini 绑定直接微型应用凭据
func SaveDirectMini(c fiber.Ctx) error {
	var input admin.DirectMiniInput
	if httprequest.JSONBody(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.save_direct_mini")
	}
	result, err := admin.StoreDirectMini(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"), input)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(result)
}
