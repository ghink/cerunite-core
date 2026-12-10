package admin

import (
	"net/url"

	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Connections 列出一页平台连接和提供方可用性信息
func Connections(c fiber.Ctx) error {
	return listConnections(c, "")
}

// listConnections 为隔离服务的连接目录控制项进行绑定测试数据
func listConnections(c fiber.Ctx, clientID string) error {
	options, err := readCatalogueOptions(c, "platform")
	if err != nil {
		return err
	}
	page, err := ListConnections(c.Context(), database.E, options, clientID, c.Query("platform"))
	if err != nil {
		return err
	}
	result := pagehttp.Envelope(options.Page(), page.Items, page.Total)
	result["providers"] = page.Providers
	return c.JSON(result)
}

// CreateConnection 为服务测试数据绑定一个委托的小程序注册
func CreateConnection(c fiber.Ctx) error {
	var input ConnectionInput
	if httprequest.BindJSON(c, &input) != nil {
		return apperrors.ErrPlatformConnectionInputInvalid
	}
	conn, err := RegisterConnection(c.Context(), database.E, connectionAuthority(c), input)
	if err != nil {
		return connectionFailure(c, err)
	}
	return c.JSON(conn)
}

// AuthoriseConnection 为隔离的服务启动委托授权
func AuthoriseConnection(c fiber.Ctx) error {
	result, err := BeginConnectionAuthorisation(c.Context(), database.E, connectionAuthority(c), c.Params("id"), config.Get().URLs.API)
	if err != nil {
		return connectionFailure(c, err)
	}
	return c.JSON(result)
}

// ActivateConnection 验证并激活服务测试数据中的委托连接
func ActivateConnection(c fiber.Ctx) error {
	var req ConnectionActivation
	if httprequest.BindJSON(c, &req) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.activate_connection")
	}
	if err := ActivatePlatformConnection(c.Context(), database.E, connectionAuthority(c), c.Params("id"), req); err != nil {
		return connectionFailure(c, err)
	}
	return c.JSON(fiber.Map{"ok": true})
}

// DisconnectConnection 撤销隔离服务测试数据的当前平台连接
func DisconnectConnection(c fiber.Ctx) error {
	if err := DisconnectPlatformConnection(c.Context(), database.E, connectionAuthority(c), c.Params("id")); err != nil {
		return connectionFailure(c, err)
	}
	return c.JSON(fiber.Map{"ok": true})
}

// DeletePendingConnection 删除从未为隔离服务授权过的连接
func DeletePendingConnection(c fiber.Ctx) error {
	if err := DeleteUnverifiedConnection(c.Context(), database.E, connectionAuthority(c), c.Params("id")); err != nil {
		return connectionFailure(c, err)
	}
	return c.JSON(fiber.Map{"ok": true})
}

// connectionAuthority 捕获隔离服务测试数据的请求元数据
func connectionAuthority(c fiber.Ctx) OperationAuthority {
	return OperationAuthority{Browser: browsertransport.AdministratorAuthority(c), Address: c.IP()}
}

// connectionFailure 在隔离的服务测试数据中保留管理质询
func connectionFailure(c fiber.Ctx, err error) error {
	if management.PrincipalFromContext(c.Context()) != nil {
		return managementapi.BearerFailure(c, err)
	}
	return err
}

// ClientMiniPrograms 列出某个应用的过滤后的小程序连接页面
func ClientMiniPrograms(c fiber.Ctx) error {
	return listConnections(c, c.Params("id"))
}

// SaveDirectMini 为平台测试数据绑定一个直接连接请求
func SaveDirectMini(c fiber.Ctx) error {
	var input DirectMiniInput
	if httprequest.LimitedJSON(c, &input, 64<<10) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.save_direct_mini")
	}
	result, err := StoreDirectMini(c.Context(), database.E, connectionAuthority(c), c.Params("id"), input)
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// readCatalogueOptions 验证常见的列表控件以及该目录的特定过滤器
func readCatalogueOptions(c fiber.Ctx, filters ...string) (CatalogueOptions, error) {
	values := url.Values{}
	for key, value := range c.Request().URI().QueryArgs().All() {
		values.Add(string(key), string(value))
	}
	return ParseCatalogueOptions(values, filters...)
}
