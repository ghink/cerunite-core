package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"git.ghink.net/ghink/cerunite-core/internal/service/personal"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// CreateAccountPersonalToken 绑定一个账号凭据请求，并一次性显示该密钥
func CreateAccountPersonalToken(c fiber.Ctx) error {
	var req struct {
		Name string `json:"name"`
		Days int    `json:"expires_in_days"`
	}
	if err := httprequest.StrictJSON(c, &req); err != nil {
		return apperrors.WithContext(err, "personal.strict_json")
	}

	// 签发个人令牌前取得当前账号的凭据证明，服务端用它核对签发资格
	proof, err := auth.AccountCredentialProof(c.Context())
	if err != nil {
		return err
	}
	item, raw, err := personal.CreateBrowserToken(c.Context(), database.ForContext(c.Context()), proof, req.Name, req.Days, c.IP())
	if err != nil {
		return err
	}
	return c.Status(201).JSON(fiber.Map{"token": raw, "credential": item})
}

// RotateAccountPersonalToken 绑定一个凭据轮换，并显示替换密钥
func RotateAccountPersonalToken(c fiber.Ctx) error {
	proof, err := auth.AccountCredentialProof(c.Context())
	if err != nil {
		return err
	}
	item, raw, err := personal.RotateBrowserToken(c.Context(), database.ForContext(c.Context()), proof, c.Params("id"), c.IP())
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"token": raw, "credential": item})
}

// RevokeAccountPersonalToken 撤销所选的账号凭据
func RevokeAccountPersonalToken(c fiber.Ctx) error {
	proof, err := auth.AccountCredentialProof(c.Context())
	if err != nil {
		return err
	}
	if err := personal.RevokeBrowserToken(c.Context(), database.ForContext(c.Context()), proof, c.Params("id"), c.IP()); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}
