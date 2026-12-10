package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// ReadAccountSessions 读取账号活跃登录会话中选定页面
func ReadAccountSessions(
	ctx context.Context, engine *xorm.Engine, uid string, page model.Page, resolver *geolocation.Resolver,
) (any, int64, error) {
	return readUserInventory(ctx, engine, uid, "admin.user.sessions", page,
		func(tx *xorm.Session, userID string, page model.Page) (any, int64, error) {
			return readUserSessionPage(tx, userID, page, resolver)
		})
}

// ReadAccountApplications 读取账号应用授权中的选定页面
func ReadAccountApplications(ctx context.Context, engine *xorm.Engine, uid string, page model.Page) (any, int64, error) {
	return readUserInventory(ctx, engine, uid, "admin.user.apps", page, readUserApplicationsPage)
}

// ReadAccountIdentities 读取账号关联平台身份所选页面
func ReadAccountIdentities(ctx context.Context, engine *xorm.Engine, uid string, page model.Page) (any, int64, error) {
	return readUserInventory(ctx, engine, uid, "admin.user.identities", page, readUserIdentityPage)
}

// readUserInventory 在共享账号边界下加载一个投影
func readUserInventory(
	ctx context.Context, engine *xorm.Engine, uid, operation string, page model.Page,
	read func(*xorm.Session, string, model.Page) (any, int64, error),
) (any, int64, error) {
	var items any
	var total int64
	err := readTargetUser(ctx, engine, uid, operation, func(tx *xorm.Session, user *model.User) error {
		var err error
		items, total, err = read(tx, user.ID, page)
		return apperrors.WithContext(err, data.StrConcat(operation, ".read"))
	})
	return items, total, err
}

// activeUserSessions 匹配属于选定账号的实时会话
func activeUserSessions(tx *xorm.Session, userID string) *xorm.Session {
	return tx.Where("user_id = ? AND expires_at > clock_timestamp()", userID)
}

// sessionView 公开登录元数据和大致位置
type sessionView struct {
	ID        string                `json:"id"`
	Audience  string                `json:"audience"`
	Method    string                `json:"method"`
	MFA       bool                  `json:"mfa"`
	AuthTime  time.Time             `json:"auth_time"`
	ExpiresAt time.Time             `json:"expires_at"`
	CreatedAt time.Time             `json:"created_at"`
	IP        string                `json:"ip"`
	UserAgent string                `json:"user_agent"`
	Location  *geolocation.Location `json:"location"`
}

// readUserSessionPage 仅针对返回的会话元数据解析近似位置
func readUserSessionPage(tx *xorm.Session, userID string, page model.Page, resolver *geolocation.Resolver) (any, int64, error) {
	sessions, total, err := repository.ActiveSessionPage(tx, userID, page.Size, page.Offset())
	if err != nil {
		return nil, 0, err
	}

	views := make([]sessionView, 0, len(sessions))
	for _, session := range sessions {
		views = append(views, sessionView{
			ID: session.ID, Audience: session.Audience, Method: session.Method, MFA: session.MFA,
			AuthTime: session.AuthTime, ExpiresAt: session.ExpiresAt, CreatedAt: session.CreatedAt,
			IP: session.IP, UserAgent: session.UserAgent, Location: resolver.Lookup(session.IP),
		})
	}
	return views, total, nil
}

// readUserApplicationsPage 读取账号的授权同意信息以及它们的总和
func readUserApplicationsPage(tx *xorm.Session, userID string, page model.Page) (any, int64, error) {
	return repository.ApplicationGrantPage(tx, userID, page.Size, page.Offset())
}

// readUserIdentityPage 读取平台参考元数据，不包括身份哈希
func readUserIdentityPage(tx *xorm.Session, userID string, page model.Page) (any, int64, error) {
	return identity.ReadLinkedIdentityPage(tx, userID, page.Size, page.Offset())
}
