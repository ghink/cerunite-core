package adminapi

import (
	"encoding/json"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// Settings 返回实例设置和当前版本
func Settings(c fiber.Ctx) error {
	result, err := admin.ReadSettings(c.Context(), database.ForContext(c.Context()))
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// UpdateSettings 绑定设置补丁并返回已提交的版本
func UpdateSettings(c fiber.Ctx) error {
	var fields map[string]json.RawMessage
	if !utf8.Valid(c.Body()) || httprequest.LimitedJSON(c, &fields, httprequest.TemplateSettingsLimit) != nil || fields == nil {
		return apperrors.WithField(apperrors.ErrFieldJSON, "request")
	}
	patch, revision, err := admin.ParseSettingsPatch(fields)
	if err != nil {
		return err
	}
	result, err := admin.SaveSettings(c.Context(), database.ForContext(c.Context()), authority(c), patch, revision)
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// UnlockIdentifier 绑定账号标识符并解除锁定
func UnlockIdentifier(c fiber.Ctx) error {
	var input struct {
		Identifier string `json:"identifier"`
	}
	if httprequest.JSONBody(c, &input) != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.unlock_identifier")
	}
	return ok(c, admin.UnlockLogin(c.Context(), database.ForContext(c.Context()), authority(c), input.Identifier))
}

// UserLockout 为选定的账号返回锁定状态
func UserLockout(c fiber.Ctx) error {
	result, err := admin.ReadAccountLockout(c.Context(), database.ForContext(c.Context()), c.Params("uid"))
	if err != nil {
		return err
	}
	return c.JSON(result)
}
