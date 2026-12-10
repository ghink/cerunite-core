package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"xorm.io/xorm"
)

// StoreAccountAvatar 在当前账号修订下上传一个经过清理的图像
func StoreAccountAvatar(
	ctx context.Context, engine *xorm.Engine, source OperationAuthority, user *model.User, expected time.Time, origin string, body []byte,
) (media.AvatarResult, error) {
	bound := source.account(ctx, user.UID)
	if source.Browser.User == nil {
		return media.AvatarResult{}, apperrors.ErrAdministratorSessionExpired
	}
	result, err := media.CreateAvatar(ctx, engine, media.AvatarUpload{
		User: user, Actor: source.Browser.User.UID, Address: source.Address, Event: auditevent.AdminUserAvatarUploaded,
		Origin: origin, Body: body, Lock: avatarRevisionLock(bound, user.ID, expected),
	})
	return result, resourceFailure(err, "admin.user.avatar.upload", user.UID)
}

// avatarRevisionLock 验证上传事务中的目标和版本修订情况
func avatarRevisionLock(bound accountMutationAuthority, userID string, expected time.Time) func(*xorm.Session) error {
	return func(tx *xorm.Session) error {
		_, current, err := lockBrowserMutationAccounts(tx, bound)
		if err != nil {
			return err
		}
		if current == nil || current.ID != userID {
			return apperrors.ErrResourceNotFound
		}
		if !current.UpdatedAt.Equal(expected) {
			return apperrors.ErrUserProfileChanged
		}
		return nil
	}
}

// RemoveAccountAvatar 从匹配的用户账号修订版中移除个人资料图片
func RemoveAccountAvatar(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string, expected time.Time) (time.Time, error) {
	if _, err := ReadAccount(ctx, engine, uid); err != nil {
		return time.Time{}, err
	}

	// 在审计更新中检查并推进个人资料版本
	var updatedAt time.Time

	// 在账号变更事务中取得当前目标，后面的修改都针对锁定的账号记录
	err := mutateAccount(ctx, engine, source.account(ctx, uid), auditevent.AdminUserAvatarRemoved, ordinaryMutation,
		func(tx *xorm.Session, user, _ *model.User) error {
			if !user.UpdatedAt.Equal(expected) {
				return apperrors.ErrUserProfileChanged
			}
			if err := repository.RetireReplacedAvatar(tx, user.ID, ""); err != nil {
				return err
			}
			var stored struct{ UpdatedAt time.Time }
			found, err := tx.SQL("UPDATE users SET avatar_url='',updated_at=clock_timestamp() WHERE id=? RETURNING updated_at", user.ID).Get(&stored)
			if err != nil {
				return apperrors.WithContext(err, "admin.user.avatar.remove")
			}
			if !found {
				return apperrors.ErrUserNotFound
			}

			updatedAt = stored.UpdatedAt
			user.AvatarURL = ""
			user.UpdatedAt = updatedAt
			return nil
		})
	return updatedAt, err
}
