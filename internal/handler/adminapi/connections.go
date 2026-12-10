package adminapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Connections 列出实例的小程序连接目录
func Connections(c fiber.Ctx) error { return connections(c, "") }

// ClientMiniPrograms 列出单个应用的迷你程序连接
func ClientMiniPrograms(c fiber.Ctx) error { return connections(c, c.Params("id")) }

// connections 绑定通用连接目录控制并渲染一个页面
func connections(c fiber.Ctx, clientID string) error {
	values := query(c)
	options, err := admin.ParseCatalogueOptions(values, "platform")
	if err != nil {
		return err
	}
	page, err := admin.ListConnections(c.Context(), database.ForContext(c.Context()), options, clientID, values.Get("platform"))
	if err != nil {
		return err
	}
	result := pagehttp.Envelope(options.Page(), page.Items, page.Total)
	result["providers"] = page.Providers
	return c.JSON(result)
}

// CreateConnection 绑定并保存一个待处理的委托平台连接
func CreateConnection(c fiber.Ctx) error {
	var input admin.ConnectionInput
	if err := httprequest.JSONBody(c, &input); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformConnectionInputInvalid, err), "admin.save_connection")
	}
	result, err := admin.RegisterConnection(c.Context(), database.ForContext(c.Context()), authority(c), input)
	if err != nil {
		return failure(c, err)
	}
	return c.JSON(result)
}

// AuthoriseConnection 为经过认证的操作者启动委托平台授权
func AuthoriseConnection(c fiber.Ctx) error {
	result, err := admin.BeginConnectionAuthorisation(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"), config.Get().URLs.API)
	if err != nil {
		return failure(c, err)
	}
	return c.JSON(result)
}

// ActivateConnection 验证提供的授权版本并激活其连接
func ActivateConnection(c fiber.Ctx) error {
	var input admin.ConnectionActivation
	if httprequest.JSONBody(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.activate_connection")
	}
	return ok(c, admin.ActivatePlatformConnection(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id"), input))
}

// DisconnectConnection 撤销所选平台连接
func DisconnectConnection(c fiber.Ctx) error {
	return ok(c, admin.DisconnectPlatformConnection(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id")))
}

// DeletePendingConnection 移除未验证的平台注册
func DeletePendingConnection(c fiber.Ctx) error {
	return ok(c, admin.DeleteUnverifiedConnection(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("id")))
}
