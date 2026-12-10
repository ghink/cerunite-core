package browserauth

import (
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/service/account"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"github.com/gofiber/fiber/v3"
	"xorm.io/xorm"
)

// AccountProfile 绑定请求的个人资料补丁并渲染更新后的公共账号
func AccountProfile(c fiber.Ctx) error {
	var input account.ProfileInput
	if err := bindAccountJSON(c, &input); err != nil {
		return err
	}
	user, loginRequired, err := account.UpdateProfile(c.Context(), database.ForContext(c.Context()), accountAuthority(c), input, config.Get().URLs.API)
	if err != nil {
		return err
	}
	if loginRequired {
		browsertransport.ClearSession(c)
	}
	return c.JSON(fiber.Map{"user": user.Public(), "login_required": loginRequired})
}

// RemoveAccountAvatar 清除个人资料头像
func RemoveAccountAvatar(c fiber.Ctx) error {
	if err := account.ClearAvatar(c.Context(), database.ForContext(c.Context()), accountAuthority(c)); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}

// AccountDeletionRequest 执行当前账号的最新删除请求
func AccountDeletionRequest(c fiber.Ctx) error {
	request, err := account.LatestDeletionRequest(c.Context(), database.ForContext(c.Context()), accountAuthority(c).User.ID)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(fiber.Map{"request": request})
}

// SubmitAccountDeletion 绑定账号确认并呈现待审核状态
func SubmitAccountDeletion(c fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	a := accountAuthority(c)
	var input struct {
		ConfirmUID string `json:"confirm_uid"`
	}
	if err := bindAccountJSON(c, &input); err != nil {
		return err
	}
	request, err := account.RequestDeletion(c.Context(), database.ForContext(c.Context()), a, input.ConfirmUID)
	if err != nil {
		return err
	}
	return c.JSON(fiber.Map{"request": request})
}

// WithdrawAccountDeletion 绑定并撤销选定的待审核内容
func WithdrawAccountDeletion(c fiber.Ctx) error {
	if err := account.WithdrawDeletion(c.Context(), database.ForContext(c.Context()), accountAuthority(c), c.Params("id")); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}

// AccountRecoveryCodes 验证请求，并生成替换代码
func AccountRecoveryCodes(c fiber.Ctx) error {
	a := accountAuthority(c)
	var input struct {
		Code string `json:"code"`
	}
	if err := bindAccountJSON(c, &input); err != nil {
		return err
	}
	codes, err := account.RegenerateRecovery(c.Context(), database.ForContext(c.Context()), a, input.Code)
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(fiber.Map{"recovery_codes": codes})
}

// UploadAccountAvatar 将上传的图像与原始的会话权限绑定
func UploadAccountAvatar(c fiber.Ctx) error {
	a := accountAuthority(c)
	result, err := media.CreateAvatar(c.Context(), database.ForContext(c.Context()), media.AvatarUpload{
		User: a.User, Actor: a.User.UID, Address: a.Address, Event: auditevent.AccountAvatarUploaded,
		Origin: config.Get().URLs.API, Body: c.Body(),
		Lock: func(tx *xorm.Session) error {
			// 在写入事务里重新核对账号和会话，防止使用请求开始时已过期的权限
			return auth.SessionFailure(auth.LockCurrent(tx, a.Session, a.User), apperrors.ErrVerificationExpired, "account.avatar.upload")
		},
	})
	if err != nil {
		return err
	}
	return c.JSON(result)
}
