// Package personal 实现一种用途限定的个人访问令牌，这种令牌既不是 OIDC 令牌也不是浏览器会话
package personal

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// activeToken 在账号当前凭据版本下仍可使用的凭据进行选择
const activeToken = "auth_stamp=? AND revoked_at IS NULL AND expires_at>statement_timestamp()"

// tokenMetadata 选择返回给拥有该账号的字段
const tokenMetadata = "id,name,created_at,expires_at,last_used_at,rotated_at,revoked_at"

type token struct {
	ID         string `xorm:"pk 'id'"`
	UserID     string `xorm:"uuid 'user_id'" json:"-"`
	Name       string
	TokenHash  string     `xorm:"'token_hash'" json:"-"`
	AuthStamp  string     `xorm:"'auth_stamp'" json:"-"`
	CreatedAt  time.Time  `xorm:"'created_at'"`
	ExpiresAt  time.Time  `xorm:"'expires_at'"`
	LastUsedAt *time.Time `xorm:"'last_used_at'"`
	RotatedAt  *time.Time `xorm:"'rotated_at'"`
	RevokedAt  *time.Time `xorm:"'revoked_at'"`
}

// TableName 返回数据库表名
func (token) TableName() string { return "personal_tokens" }

// tokenView 暴露了未存储凭证的元数据
type tokenView struct {
	Usable     bool       `json:"usable"`
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RotatedAt  *time.Time `json:"rotated_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

// view 将存储的凭据转换为浏览器表示形式
func (item token) view(usable bool) tokenView {
	return tokenView{
		Usable: usable, ID: item.ID, Name: item.Name, CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt,
		LastUsedAt: item.LastUsedAt, RotatedAt: item.RotatedAt, RevokedAt: item.RevokedAt,
	}
}

// browserWrite 在更换凭据之前保留最近的互动权限
func browserWrite(ctx context.Context, engine *xorm.Engine, proof *auth.CredentialProof, action func(*xorm.Session, *model.User) error) error {
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		u, err := proof.Lock(tx)
		if err != nil {
			return err
		}
		return action(tx, u)
	})
}

// audit 记录个人凭据和所有受影响的资源
func audit(ctx context.Context, tx *xorm.Session, u *model.User, id, event, address, resource string) error {
	record := repository.AuditRecord(ctx, u.UID, u.UID, event, address)
	record.Details = map[string]any{"credential_id": id, "credential_type": "personal"}
	if resource != "" {
		record.Details["resource_id"] = resource
	}
	return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
}

const personalTokenSource = " FROM personal_tokens WHERE user_id=?"

var personalTokenPageSQL = data.StrConcat(
	"SELECT page.*, tally.total FROM (SELECT count(*) AS total", personalTokenSource, ") tally",
	" LEFT JOIN LATERAL (SELECT ", tokenMetadata, ", (? AND ", activeToken, ") AS active", personalTokenSource,
	" ORDER BY active DESC,created_at DESC,id LIMIT ? OFFSET ?) page ON TRUE",
	" ORDER BY page.active DESC,page.created_at DESC,page.id",
)

// ListBrowserTokens 返回账号个人访问令牌的元数据，共一页
func ListBrowserTokens(ctx context.Context, engine *xorm.Engine, u *model.User, size, offset int) ([]tokenView, int64, error) {
	type pageRow struct {
		Item   token `xorm:"extends"`
		Active bool
		Total  int64
	}

	session := engine.NewSession().Context(ctx)
	defer session.Close()
	var rows []pageRow
	if err := session.SQL(personalTokenPageSQL, u.ID, !u.Disabled && !u.MustChangePassword, auth.CredentialStamp(u), u.ID, size, offset).Find(&rows); err != nil {
		return nil, 0, database.QueryFailure(err, "personal.list")
	}

	// 保留总页数，仅显示返回的凭据
	views := make([]tokenView, 0, len(rows))
	var total int64
	for _, row := range rows {
		total = row.Total
		if row.Item.ID != "" {
			views = append(views, row.Item.view(row.Active))
		}
	}
	return views, total, nil
}

var activePersonalTokenFilter = data.StrConcat("user_id=? AND ", activeToken)

// CreateBrowserToken 验证请求的名称和生命周期，并发出一个个人凭据
func CreateBrowserToken(
	ctx context.Context, engine *xorm.Engine, proof *auth.CredentialProof, name string, days int, address string,
) (tokenView, string, error) {
	name = strings.TrimSpace(name)
	if days < 1 || days > 90 || len([]rune(name)) < 1 || len([]rune(name)) > 80 || strings.ContainsAny(name, "\r\n\x00") {
		return tokenView{}, "", apperrors.WithContext(apperrors.ErrRequestInvalid, "personal.create")
	}
	// 在账号的活动令牌限制未超过之前，发出凭据
	raw := data.StrConcat(security.PersonalTokenPrefix, security.Token())
	var item token
	err := browserWrite(ctx, engine, proof, func(tx *xorm.Session, u *model.User) error {
		stamp := auth.CredentialStamp(u)
		count, e := tx.Where(activePersonalTokenFilter, u.ID, stamp).Count(new(token))

		if e != nil {
			return e
		}

		if count >= 20 {
			return apperrors.ErrPersonalTokenLimit
		}

		now, e := database.WallClock(tx)
		if e != nil {
			return apperrors.WithContext(e, "personal.create.clock")
		}
		item = token{
			ID:        security.Token(),
			UserID:    u.ID,
			Name:      name,
			TokenHash: security.Digest(raw),
			AuthStamp: stamp,
			CreatedAt: now,
			ExpiresAt: now.Add(time.Duration(days) * 24 * time.Hour),
		}

		if _, e = tx.Insert(&item); e != nil {
			return e
		}

		return audit(ctx, tx, u, item.ID, auditevent.AccountPersonalTokenCreated, address, "")
	})

	if err != nil {
		return tokenView{}, "", apperrors.WithContext(err, "personal.create")
	}
	return item.view(true), raw, nil
}

var rotatePersonalTokenSQL = data.StrConcat(
	"UPDATE personal_tokens SET token_hash=?,rotated_at=statement_timestamp()",
	" WHERE id=? AND user_id=? AND ", activeToken, " RETURNING ", tokenMetadata,
)

// RotateBrowserToken 替换活跃个人凭据的密钥
func RotateBrowserToken(ctx context.Context, engine *xorm.Engine, proof *auth.CredentialProof, id, address string) (tokenView, string, error) {
	raw := data.StrConcat(security.PersonalTokenPrefix, security.Token())
	var item token
	err := browserWrite(ctx, engine, proof, func(tx *xorm.Session, u *model.User) error {
		// 用新令牌摘要轮换指定账号的记录，账号凭据状态已经改变时不能沿用旧证明
		found, e := tx.SQL(rotatePersonalTokenSQL, security.Digest(raw), id, u.ID, auth.CredentialStamp(u)).Get(&item)
		if e != nil {
			return e
		}
		if !found {
			return apperrors.ErrResourceNotFound
		}

		return audit(ctx, tx, u, item.ID, auditevent.AccountPersonalTokenRotated, address, "")
	})

	if err != nil {
		return tokenView{}, "", apperrors.WithContext(err, "personal.rotate")
	}
	return item.view(true), raw, nil
}

// RevokeBrowserToken 撤销该账号拥有的个人访问令牌
func RevokeBrowserToken(ctx context.Context, engine *xorm.Engine, proof *auth.CredentialProof, id, address string) error {
	err := browserWrite(ctx, engine, proof, func(tx *xorm.Session, u *model.User) error {
		affected, e := tx.Table("personal_tokens").Where("id=? AND user_id=? AND revoked_at IS NULL", id, u.ID).
			SetExpr("revoked_at", "clock_timestamp()").Update(map[string]any{})

		if e != nil {
			return e
		}

		// 只为本次实际撤销的个人令牌写入审计，重复撤销保持幂等
		if affected == 0 {
			return nil
		}

		return audit(ctx, tx, u, id, auditevent.AccountPersonalTokenRevoked, address, "")
	})

	return apperrors.WithContext(err, "personal.revoke")
}
