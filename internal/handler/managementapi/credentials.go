// Package managementapi 绑定浏览器凭据管理和机器 API 请求
package managementapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// ListCredentials 绑定管理凭据页面并渲染其公共元数据
func ListCredentials(c fiber.Ctx) error {
	if !httprequest.QueryKeys(c, "page") {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.management_credentials.query")
	}
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	items, total, err := management.ListCredentials(c.Context(), database.ForContext(c.Context()), page)
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// CreateCredential 绑定一个新的凭据，并一旦显示其秘密
func CreateCredential(c fiber.Ctx) error {
	var input struct {
		Name string `json:"name"`
		Days int    `json:"expires_in_days"`
	}
	if len(c.Request().URI().QueryString()) != 0 {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "management.strict_json")
	}
	if err := httprequest.StrictJSON(c, &input); err != nil {
		return apperrors.WithContext(err, "management.strict_json")
	}
	authority := browsertransport.AdministratorAuthority(c)
	item, secret, err := management.CreateCredential(c.Context(), database.ForContext(c.Context()), authority, input.Name, input.Days, c.IP())
	if err != nil {
		return err
	}
	return c.Status(201).JSON(fiber.Map{"credential": item, "client_secret": secret})
}

// RotateCredential 替换选定的凭据并生成其一次性密钥
func RotateCredential(c fiber.Ctx) error {
	authority := browsertransport.AdministratorAuthority(c)
	item, secret, err := management.RotateCredential(c.Context(), database.ForContext(c.Context()), authority, c.Params("id"), c.IP())
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"credential": item, "client_secret": secret})
}

// RevokeCredential 将凭据的标识符与撤销操作绑定
func RevokeCredential(c fiber.Ctx) error {
	authority := browsertransport.AdministratorAuthority(c)
	if err := management.RevokeCredential(c.Context(), database.ForContext(c.Context()), authority, c.Params("id"), c.IP()); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}
