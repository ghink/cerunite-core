package adminapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// ImpersonationTickets 返回指定账号的支持工单页面
func ImpersonationTickets(c fiber.Ctx) error {
	if !httprequest.QueryKeys(c, "page") {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.impersonation.history.query")
	}
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	items, total, err := oidc.ListImpersonationTickets(c.Context(), database.ForContext(c.Context()), c.Params("uid"), page)
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// CreateImpersonationTicket 为管理员支持工单绑定应用、凭证以及支持原因
func CreateImpersonationTicket(c fiber.Ctx) error {
	var input struct {
		ClientID  string   `json:"client_id"`
		Scopes    []string `json:"scopes"`
		Challenge string   `json:"code_challenge"`
		Reason    string   `json:"reason"`
	}
	if err := httprequest.LimitedJSON(c, &input, 8192); err != nil {
		return apperrors.WithContext(err, "oidc.impersonation.request")
	}
	authority := browsertransport.AdministratorAuthority(c)
	result, err := oidc.IssueImpersonationTicket(c.Context(), database.ForContext(c.Context()), authority, c.Params("uid"), c.IP(), oidc.ImpersonationInput(input))
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// RevokeImpersonationTicket 绑定一个支持工单并撤销其已授予的权限
func RevokeImpersonationTicket(c fiber.Ctx) error {
	authority := browsertransport.AdministratorAuthority(c)
	if err := oidc.RevokeImpersonationTicket(c.Context(), database.ForContext(c.Context()), authority, c.Params("uid"), c.Params("id"), c.IP()); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"revoked": true})
}
