package adminapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Stats 返回管理员控制面板统计信息
func Stats(c fiber.Ctx) error {
	result, err := admin.DashboardStatistics(c.Context(), database.ForContext(c.Context()), c.Query("date"))
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// Users 列出账号摘要的选定页面
func Users(c fiber.Ctx) error {
	result, err := admin.ListUsers(c.Context(), database.ForContext(c.Context()), query(c))
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(result.Page, result.Items, result.Total))
}

// Clients 列出所选应用程序摘要的页面
func Clients(c fiber.Ctx) error {
	result, err := admin.ListClients(c.Context(), database.ForContext(c.Context()), query(c))
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(result.Page, result.Items, result.Total))
}

// ClientDetail 返回选定客户端的应用配置
func ClientDetail(c fiber.Ctx) error {
	result, err := admin.ReadClient(c.Context(), database.ForContext(c.Context()), c.Params("id"))
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// ClientLogoutDeliveries 列出隐去的注销和投递结果
func ClientLogoutDeliveries(c fiber.Ctx) error {
	if !httprequest.QueryKeys(c, "page") {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.application.logout_deliveries.query")
	}
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	items, total, err := admin.ListApplicationLogoutDeliveries(c.Context(), database.ForContext(c.Context()), c.Params("id"), page)
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}
