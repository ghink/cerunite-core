package adminapi

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
)

// SetTemporaryPassword 绑定支持密码及其有效期
func SetTemporaryPassword(c fiber.Ctx) error { return temporaryAccess(c, true, true) }

// RevokeTemporaryPassword 撤销账号的临时支持密码
func RevokeTemporaryPassword(c fiber.Ctx) error { return temporaryAccess(c, true, false) }

// PauseUserTOTP 绑定账号 TOTP 暂停的时长
func PauseUserTOTP(c fiber.Ctx) error { return temporaryAccess(c, false, true) }

// ResumeUserTOTP 结束账号临时暂停 TOTP 验证的状态
func ResumeUserTOTP(c fiber.Ctx) error { return temporaryAccess(c, false, false) }

// temporaryAccess 绑定可选的凭据，并展示最终的到期时间
func temporaryAccess(c fiber.Ctx, password, enable bool) error {
	var input struct {
		Password        string `json:"password"`
		DurationMinutes int    `json:"duration_minutes"`
	}
	if enable {
		if err := httprequest.JSONBody(c, &input); err != nil {
			return apperrors.WithContext(err, "admin.temporary_access.bind")
		}
	}
	expires, err := admin.ChangeTemporaryAccess(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), admin.TemporaryAccessInput{
		Password: password, Enable: enable, Value: input.Password, DurationMinutes: input.DurationMinutes,
	})
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(fiber.Map{"expires_at": expires})
}
