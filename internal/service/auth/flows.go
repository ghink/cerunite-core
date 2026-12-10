// Package auth 验证账号凭证并颁发浏览器身份验证会话
package auth

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	logoutsvc "git.ghink.net/ghink/cerunite-core/internal/service/logout"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// denied 返回被拒绝的认证质询结果
func denied() error { return apperrors.ErrAuthenticationVerification }

// RevokeBrowserSession 在 Cookie 投递之前，先执行浏览器撤销和依赖方注销操作
func RevokeBrowserSession(ctx context.Context, administratorToken string, request BrowserAuthentication) (string, error) {
	s, u := CurrentBrowserAuthority(ctx)
	if s == nil {
		return "", nil
	}
	logoutURL := ""
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		// 在当前事务中锁定账号并复核凭据版本，后续写入使用同一份账号状态
		if err := LockUser(tx, u); err != nil {
			return err
		}
		if _, err := RevokeDeviceSession(ctx, tx, s, u, s.ID, administratorToken); err != nil {
			return err
		}

		// 为账号会话设置依赖方注销队列
		if s.Audience == "account" {
			browser, err := request.challengeBinding()
			if err != nil {
				return err
			}
			logoutURL, err = logoutsvc.Queue(ctx, database.TransactionOf(tx), u.UID, s.ID, security.Digest(browser),
				i18n.Locale(ctx, "zh-CN"), data.StrConcat(config.Get().URLs.Account, "/login"), "")
			if err != nil {
				return err
			}
		}

		record := repository.AuditRecord(ctx, u.UID, u.UID, auditevent.AuthLogout, request.Address)
		return apperrors.WithContext(repository.WriteAudit(ctx, database.TransactionOf(tx), record), "auth.logout.audit")
	})
	if err != nil {
		return "", err
	}

	return logoutURL, nil
}

// RevokeDeviceSession 当前时，撤销选定的会话及其本地管理员伴侣
func RevokeDeviceSession(ctx context.Context, tx *xorm.Session, current *model.Session, user *model.User, id, administratorToken string) (bool, error) {
	affected, err := repository.RevokeSession(ctx, tx, user, id)
	if err != nil || id != current.ID || current.Audience != "account" || administratorToken == "" {
		return affected, err
	}

	// 用旧管理员令牌的摘要定位该账号的管理会话，删除范围限定在管理员受众
	_, err = tx.Where("token_hash = ? AND user_id = ? AND audience = ?", security.Digest(administratorToken), user.ID, "admin").
		Delete(new(model.Session))
	return affected, err
}
