package account

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/logout"
	"xorm.io/xorm"
)

// browserSession 描述一个没有凭据或存储的身份验证信息的会话
type browserSession struct {
	ID        string                `json:"id"`
	Audience  string                `json:"audience"`
	Method    string                `json:"method"`
	MFA       bool                  `json:"mfa"`
	CreatedAt time.Time             `json:"created_at"`
	ExpiresAt time.Time             `json:"expires_at"`
	IP        string                `json:"ip"`
	Location  *geolocation.Location `json:"location"`
	UserAgent string                `json:"user_agent"`
	Current   bool                  `json:"current"`
}

// BrowserSessions 返回一个稳定的页面，其中包含账号的活跃会话摘要
func BrowserSessions(
	ctx context.Context, engine *xorm.Engine, userID, currentID string, page model.Page,
	locate func(string) *geolocation.Location,
) ([]browserSession, int64, error) {
	sessions, total, err := repository.ActiveSessionPage(engine.Context(ctx), userID, page.Size, page.Offset())
	if err != nil {
		return nil, 0, apperrors.WithContext(err, "account.session.list")
	}

	views := make([]browserSession, 0, len(sessions))
	for _, item := range sessions {
		views = append(views, browserSession{
			ID: item.ID, Audience: item.Audience, Method: item.Proof.Method(), MFA: item.Proof.HasMFA(),
			CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt, IP: item.IP, Location: locate(item.IP),
			UserAgent: item.UserAgent, Current: item.ID == currentID,
		})
	}
	return views, total, nil
}

// SessionRevocation 携带已认证的账号和注销所需的浏览器信息
type SessionRevocation struct {
	// Session 提供当前账号会话权限
	Session *model.Session
	// User 标识已登录的账号
	User *model.User
	// AdministratorToken 标识由该浏览器呈现的管理员会话
	AdministratorToken string
	// Address 记录审计事件的请求来源
	Address string
	// Locale 选择用于依赖方注销的语言
	Locale string
	// ReturnURL 在注销后，会进入配置的登录页面
	ReturnURL string
	// BrowserBinding 如果注销需要继续，则提供浏览器凭证
	BrowserBinding func() string
}

// RevokeBrowserSession 撤销所选账号的会话，并为当前浏览器排队进行注销操作
func RevokeBrowserSession(ctx context.Context, engine *xorm.Engine, input SessionRevocation, id string) (string, error) {
	var continuation string
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		// 在写入事务里重新核对账号和会话，防止使用请求开始时已过期的权限
		if err := auth.LockCurrent(tx, input.Session, input.User); err != nil {
			return err
		}
		affected, err := auth.RevokeDeviceSession(ctx, tx, input.Session, input.User, id, input.AdministratorToken)
		if err != nil || !affected {
			return err
		}
		record := repository.AuditRecord(ctx, input.User.UID, input.User.UID, auditevent.AccountSessionRevoke, input.Address)
		if err := repository.WriteAudit(ctx, database.TransactionOf(tx), record); err != nil {
			return err
		}
		if id == input.Session.ID {
			continuation, err = input.queueLogout(ctx, tx)
		}
		return err
	})
	return continuation, apperrors.WithContext(err, "account.session.revoke")
}

// RevokeAllBrowserSessions 撤销账号的会话和前端通道注销队列
func RevokeAllBrowserSessions(ctx context.Context, engine *xorm.Engine, input SessionRevocation) (string, error) {
	var continuation string
	a := Authority{Session: input.Session, User: input.User}
	err := withAccountTx(ctx, engine, a, auth.LockCurrent, "account.session.logout_all", func(tx *xorm.Session) error {
		// 在这次账号变更的事务中一并撤销现有会话、应用授权和个人令牌
		if err := repository.RevokeUser(ctx, tx, input.User); err != nil {
			return err
		}
		var err error
		continuation, err = input.queueLogout(ctx, tx)
		if err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, input.User.UID, input.User.UID, auditevent.AccountLogoutAll, input.Address)

		// 全部会话撤销成功后才记下退出事件，审计失败也会回滚撤销
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
	return continuation, err
}

// queueLogout 将依赖方的延续绑定到当前会话和浏览器凭证
func (input SessionRevocation) queueLogout(ctx context.Context, tx *xorm.Session) (string, error) {
	return logout.Queue(ctx, database.TransactionOf(tx), input.User.UID, input.Session.ID,
		security.Digest(input.BrowserBinding()), input.Locale, input.ReturnURL, "")
}
