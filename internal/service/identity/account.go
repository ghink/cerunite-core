package identity

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"xorm.io/builder"
	"xorm.io/xorm"
)

// AccountIdentity 存储一个链接平台身份及其私有摘要
type AccountIdentity struct {
	// ID 标识链接的平台身份
	ID string `xorm:"pk 'id'" json:"id"`
	// UserID 在响应中不暴露拥有账号信息
	UserID string `xorm:"uuid 'user_id'" json:"-"`
	// Platform 标识已验证的身份提供方
	Platform string `json:"platform"`
	// AppID 将身份限制在其平台应用中
	AppID string `xorm:"'app_id'" json:"app_id"`
	// SubjectKind 标识平台主体格式
	SubjectKind string `json:"subject_kind"`
	// SubjectHash 存储经过验证的主体私有摘要
	SubjectHash string `json:"-"`
	// CreatedAt 当身份被链接时记录
	CreatedAt time.Time `xorm:"created timestampz" json:"created_at"`
}

// TableName 返回数据库表名
func (AccountIdentity) TableName() string { return "mini_identities" }

// LinkedIdentitySummary 公开链接平台身份的元数据
type LinkedIdentitySummary struct {
	// ID 标识链接的身份
	ID string `xorm:"'id'" json:"id"`
	// Platform 标识身份提供方
	Platform string `json:"platform"`
	// AppID 将身份的作用域限制在一个提供方的应用中
	AppID string `xorm:"'app_id'" json:"app_id"`
	// SubjectKind 标识平台主体格式
	SubjectKind string `json:"subject_kind"`
	// CreatedAt 记录当该账号关联此身份时的情况
	CreatedAt time.Time `json:"created_at"`
}

// ReadLinkedIdentityPage 读取一个针对某个账号的稳定平台元数据页面
func ReadLinkedIdentityPage(session *xorm.Session, userID string, size, offset int) ([]LinkedIdentitySummary, int64, error) {
	items := []LinkedIdentitySummary{}
	query := session.Table("mini_identities").Where("user_id=?", userID).Cols("id", "platform", "app_id", "subject_kind", "created_at")
	total, err := query.Desc("created_at", "id").Limit(size, offset).FindAndCount(&items)
	return items, total, err
}

// UnlinkAccountIdentity 解除平台身份的关联并撤销其相关的授权
func UnlinkAccountIdentity(ctx context.Context, tx *xorm.Session, u *model.User, id string) (string, error) {
	linked := new(AccountIdentity)
	found, e := tx.Where("id=? AND user_id=?", id, u.ID).Get(linked)

	if e != nil {
		return "", e
	}

	if !found {
		return "", apperrors.ErrResourceNotFound
	}

	if err := requireAccountRecovery(tx, u); err != nil {
		return "", err
	}

	// 在撤销关联的身份授权之前，先拒绝待决和已准备好的凭证
	connections := builder.Select("id").From("platform_connections").Where(builder.Eq{"platform": linked.Platform, "app_id": linked.AppID})
	if _, e = tx.Table("native_requests").Where("subject_hash=? AND subject_kind=?", linked.SubjectHash, linked.SubjectKind).
		In("connection_id", connections).In("status", "pending", "ready").Update(map[string]any{"status": "denied"}); e != nil {
		return "", e
	}

	if e = repository.EndRPSessions(ctx, database.TransactionOf(tx), repository.RPSessionScope{Subject: u.UID, IdentityID: linked.ID}); e != nil {
		return "", e
	}

	if e = repository.RevokeNativeIdentityGrants(ctx, tx, u.UID, linked.ID); e != nil {
		return "", e
	}

	sessions := builder.Select("session_id").From("native_sessions").Where(builder.Eq{"identity_id": linked.ID})
	if _, e = tx.In("id", sessions).Delete(new(model.Session)); e != nil {
		return "", e
	}

	if _, e = tx.ID(linked.ID).Delete(new(AccountIdentity)); e != nil {
		return "", e
	}

	return linked.ID, nil
}

// RequirePasskeyRemovable 验证在移除通行密钥后，账号是否仍保留一种可用的登录方式
func RequirePasskeyRemovable(tx *xorm.Session, u *model.User, credentialID string) error {
	usable, err := signsInWithoutPasskey(tx, u)

	if err != nil {
		return err
	}

	// 在解析平台权限之前，先检查剩余的通行密钥
	if !usable {
		usable, err = tx.Where("user_id=? AND id<>?", u.ID, credentialID).Exist(new(model.Credential))

		if err != nil {
			return err
		}
	}

	if !usable {
		usable, err = linkedSignInAvailable(tx, u)

		if err != nil {
			return err
		}
	}

	if !usable {
		return apperrors.ErrRecoveryMethodRequired
	}

	return nil
}

// linkedSignInAvailable 验证一个关联身份是否无需其他账号凭据即可登录
func linkedSignInAvailable(tx *xorm.Session, u *model.User) (bool, error) {
	// 先排除仍需第二因素或强制改密的账号，再核对其关联身份能否登录
	if u.TOTPSecret != "" || u.MustChangePassword {
		return false, nil
	}
	const query = `SELECT true FROM mini_identities i
		JOIN platform_connections c ON c.platform=i.platform AND c.app_id=i.app_id
		JOIN oidc_clients a ON a.id=c.client_id
		JOIN consents g ON g.user_id=i.user_id AND g.client_id=a.id
		WHERE i.user_id=? AND c.status='active' AND c.sealed_credentials<>''
		AND NOT a.disabled AND a.kind='public' AND NOT a.require_mfa
		AND jsonb_array_length(a.redirects)>0 AND a.allowed_scopes @> '["openid"]' AND g.scopes @> '["openid"]'
		AND (c.access_mode='direct' OR EXISTS (
			SELECT 1 FROM connectors p WHERE p.enabled AND p.capability=c.platform
			AND c.component_app_id=p.configuration->>(CASE c.platform WHEN 'wechat' THEN 'component_app_id' ELSE 'app_id' END)
			FOR SHARE OF p))
		LIMIT 1 FOR SHARE OF i,c,a,g`
	var usable bool
	_, err := tx.SQL(query, u.ID).Get(&usable)
	return usable, err
}

// signsInWithoutPasskey 报告密码或交付的登录代码是否用于登录账号
func signsInWithoutPasskey(tx *xorm.Session, u *model.User) (bool, error) {
	usable := u.PasswordHash != ""

	if !usable {
		routes, err := repository.ReadMessageRoutes(tx, "")
		if err != nil {
			return false, err
		}
		_, err = tx.SQL(`SELECT EXISTS(SELECT 1 FROM connectors WHERE enabled
			AND ((? AND capability='email' AND id=?) OR (?
			AND capability='sms' AND id=?)))`,
			u.Email != nil, routes.Instance.Connector(routes.Application, "email", "login"),
			u.Phone != nil, routes.Instance.Connector(routes.Application, "sms", "login")).Get(&usable)

		if err != nil {
			return false, err
		}
	}

	return usable, nil
}

// requireAccountRecovery 在解除关联之前，验证账号是否仍保留一种可用的登录方式
func requireAccountRecovery(tx *xorm.Session, u *model.User) error {
	usable, e := signsInWithoutPasskey(tx, u)

	if e != nil {
		return e
	}

	if !usable {
		usable, e = tx.Where("user_id=?", u.ID).Exist(new(model.Credential))

		if e != nil {
			return e
		}
	}

	if !usable {
		return apperrors.ErrRecoveryMethodRequired
	}
	return nil
}
