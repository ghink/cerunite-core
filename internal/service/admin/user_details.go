package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// userDetails 在账号共享锁下读取的认证数据被保留
type userDetails struct {
	passkeys     []repository.PasskeySummary
	recovery     int64
	sessionCount int64
	appCount     int64
}

// readUserDetails 为个人资料加载有限的验证因素和资源清单计数
func readUserDetails(tx *xorm.Session, userID string) (userDetails, error) {
	passkeys, err := repository.ReadPasskeySummaries(tx.Asc("created_at"), userID)
	if err != nil {
		return userDetails{}, err
	}

	details := userDetails{passkeys: passkeys}
	details.recovery, err = tx.Where("user_id = ?", userID).Count(new(model.RecoveryCode))
	if err != nil {
		return details, err
	}
	details.sessionCount, err = activeUserSessions(tx, userID).Count(new(model.Session))
	if err != nil {
		return details, err
	}
	details.appCount, err = repository.CountApplicationGrants(tx, userID)
	return details, err
}

// accountDetailView 描述管理员个人资料及相关各项资源数量
type accountDetailView struct {
	User                       UserSummary                 `json:"user"`
	CustomData                 map[string]any              `json:"custom_data"`
	HasPassword                bool                        `json:"has_password"`
	TemporaryPasswordExpiresAt *time.Time                  `json:"temporary_password_expires_at"`
	TOTPPausedUntil            *time.Time                  `json:"totp_paused_until"`
	Passkeys                   []repository.PasskeySummary `json:"passkeys"`
	RecoveryCodesRemaining     int64                       `json:"recovery_codes_remaining"`
	SessionCount               int64                       `json:"session_count"`
	AppCount                   int64                       `json:"app_count"`
}

// ReadAccountDetails 读取账号摘要、当前验证因素和各项资源数量
func ReadAccountDetails(ctx context.Context, engine *xorm.Engine, uid string) (accountDetailView, error) {
	var result accountDetailView
	err := readTargetUser(ctx, engine, uid, "admin.user.detail", func(tx *xorm.Session, user *model.User) error {
		details, err := readUserDetails(tx, user.ID)
		if err != nil {
			return resourceFailure(err, "admin.user.detail.read", uid)
		}
		result = accountDetailView{
			User: summary(*user), CustomData: user.CustomData, HasPassword: user.PasswordHash != "",
			TemporaryPasswordExpiresAt: user.TemporaryPasswordExpiresAt, TOTPPausedUntil: user.TOTPPausedUntil,
			Passkeys: details.passkeys, RecoveryCodesRemaining: details.recovery,
			SessionCount: details.sessionCount, AppCount: details.appCount,
		}
		return nil
	})
	return result, err
}

// readTargetUser 在读取个人资料或资源清单页面时，保持账号的共享锁定
func readTargetUser(ctx context.Context, engine *xorm.Engine, uid, operation string, read func(*xorm.Session, *model.User) error) error {
	account, err := ReadAccount(ctx, engine, uid)
	if err != nil {
		return apperrors.WithContext(err, data.StrConcat(operation, ".target"))
	}
	err = database.Transact(ctx, engine, func(tx *xorm.Session) error {
		var locked model.User
		found, err := tx.SQL("SELECT * FROM users WHERE id = ? FOR SHARE", account.ID).Get(&locked)
		if err != nil {
			return apperrors.WithContext(err, data.StrConcat(operation, ".lock"))
		}
		if !found {
			return apperrors.ErrResourceNotFound
		}
		return read(tx, &locked)
	})
	return resourceFailure(err, operation, uid)
}
