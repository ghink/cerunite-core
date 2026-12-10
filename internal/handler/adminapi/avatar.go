package adminapi

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/admin"
	"github.com/gofiber/fiber/v3"
)

// UserAvatarUpload 绑定当前个人资料版本和上传的图像
func UserAvatarUpload(c fiber.Ctx) error {
	user, err := admin.ReadAccount(c.Context(), database.ForContext(c.Context()), c.Params("uid"))
	if err != nil {
		return err
	}
	expected, err := time.Parse(time.RFC3339Nano, c.Query("expected_updated_at"))
	if err != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.user_avatar_upload")
	}

	result, err := admin.StoreAccountAvatar(c.Context(), database.ForContext(c.Context()), authority(c), user, expected, config.Get().URLs.API, c.Body())
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// UserAvatarRemove 绑定头像版本以移除头像
func UserAvatarRemove(c fiber.Ctx) error {
	expected, err := time.Parse(time.RFC3339Nano, c.Query("expected_updated_at"))
	if err != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.user_avatar_remove")
	}
	updatedAt, err := admin.RemoveAccountAvatar(c.Context(), database.ForContext(c.Context()), authority(c), c.Params("uid"), expected)
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true, "updated_at": updatedAt})
}
