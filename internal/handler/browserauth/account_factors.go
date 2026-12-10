package browserauth

import (
	"encoding/json"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/account"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"github.com/gofiber/fiber/v3"
)

// AccountPasskeys 生成已注册的账号通行密钥
func AccountPasskeys(c fiber.Ctx) error {
	rows, err := account.ListPasskeys(c.Context(), database.ForContext(c.Context()), accountAuthority(c).User.ID)
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"passkeys": rows})
}

// DeleteAccountPasskey 绑定并删除选定的注册通行密钥
func DeleteAccountPasskey(c fiber.Ctx) error {
	if err := account.DeletePasskey(c.Context(), database.ForContext(c.Context()), accountAuthority(c), c.Params("id")); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}

// DisableAccountTOTP 在禁用 TOTP 后，绑定凭证并清除会话
func DisableAccountTOTP(c fiber.Ctx) error {
	a := accountAuthority(c)
	var input struct {
		Code string `json:"code"`
	}
	if err := bindAccountJSON(c, &input); err != nil {
		return err
	}
	if err := account.DisableTOTP(c.Context(), database.ForContext(c.Context()), a, input.Code); err != nil {
		return err
	}
	browsertransport.ClearSession(c)
	return c.JSON(fiber.Map{"ok": true})
}

// BeginAccountTOTP 为待处理的注册提供配置信息
func BeginAccountTOTP(c fiber.Ctx) error {
	secret, uri, err := account.BeginTOTP(c.Context(), accountAuthority(c))
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"secret": secret, "uri": uri})
}

// ConfirmAccountTOTP 绑定验证码并设置替换会话 Cookie
func ConfirmAccountTOTP(c fiber.Ctx) error {
	a := accountAuthority(c)
	var input struct {
		Code string `json:"code"`
	}
	if err := bindAccountJSON(c, &input); err != nil {
		return err
	}
	result, err := account.ConfirmTOTP(c.Context(), browsertransport.Authentication(c), a, input.Code)
	if err != nil {
		return err
	}
	browsertransport.SetSession(c, result.Session, result.Token)
	return c.JSON(fiber.Map{"recovery_codes": result.Recovery, "csrf_token": result.Session.CSRF, "user": result.User.Public()})
}

// BeginAccountPasskey 为待处理的通行密钥注册操作配置浏览器选项
func BeginAccountPasskey(c fiber.Ctx) error {
	options, id, err := account.StartPasskeyRegistration(c.Context(), browsertransport.Authentication(c), accountAuthority(c))
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"challenge_id": id, "publicKey": options})
}

// FinishAccountPasskey 绑定并验证浏览器的通行密钥注册响应
func FinishAccountPasskey(c fiber.Ctx) error {
	a := accountAuthority(c)
	var input struct {
		ChallengeID string          `json:"challenge_id"`
		Name        string          `json:"name"`
		Credential  json.RawMessage `json:"credential"`
	}
	if err := bindAccountJSON(c, &input); err != nil {
		return err
	}
	if err := account.FinishPasskeyRegistration(c.Context(), browsertransport.Authentication(c), a, auth.PasskeyRegistrationInput(input)); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}
