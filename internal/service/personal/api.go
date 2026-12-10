package personal

import (
	"context"
	"net/url"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"xorm.io/xorm"
)

// Request 携带个人 API 令牌和验证过的客户端地址
type Request struct {
	// Bearer 该不透明的个人访问令牌
	Bearer string
	// Address 这是用于审计的受信任客户端地址
	Address string
}

// Result 包含操作响应和隐去的凭据归属信息
type Result struct {
	// Data 该操作的公开响应体
	Data any
	// Credential 描述用于故障归因的已认证令牌
	Credential repository.AuditCredential
}

// action 执行一个账号操作并识别受影响的资源
type action func(context.Context, *xorm.Session, *model.User) (any, string, error)

// withToken 验证个人凭证并原子性执行其操作
func withToken(ctx context.Context, engine *xorm.Engine, req Request, event string, requireResource bool, run action) (Result, error) {
	// 先核验此用途对应的令牌前缀、编码和长度
	if !security.ValidPurposeToken(req.Bearer, security.PersonalTokenPrefix) {
		return Result{}, apperrors.ErrAuthenticationRequired
	}
	hash := security.Digest(req.Bearer)
	var hint token
	found, err := engine.Context(ctx).Where("token_hash=?", hash).Get(&hint)
	if err != nil {
		return Result{}, apperrors.WithContext(err, "personal.authority.read")
	}
	if !found {
		return Result{}, apperrors.ErrAuthenticationRequired
	}
	if allowed, err := cache.Allow(ctx, "personal-token", hint.ID, 120, time.Minute); err != nil {
		return Result{}, err
	} else if !allowed {
		return Result{}, apperrors.ErrRequestRateLimited
	}

	var result Result
	err = database.Transact(ctx, engine, func(tx *xorm.Session) error {
		var err error
		result, err = applyTokenAction(ctx, tx, req.Address, hint, hash, event, requireResource, run)
		return err
	})
	return result, apperrors.WithContext(err, event)
}

// applyTokenAction 重新验证持有者的权限并记录账号锁定下的使用情况
func applyTokenAction(
	ctx context.Context, tx *xorm.Session, address string, hint token, hash, event string, requireResource bool, run action,
) (Result, error) {
	u, item, err := lockTokenAuthority(tx, hint, hash)
	if err != nil {
		return Result{}, err
	}
	out := Result{Credential: repository.AuditCredential{ID: item.ID, Actor: u.UID, Kind: repository.AuditPersonalCredential}}
	ctx = repository.WithAuditCredential(ctx, out.Credential)
	value, resource, err := run(ctx, tx, u)
	if err != nil {
		return out, err
	}

	// 在账号操作之后重新检查已锁定的令牌有效期
	now, err := database.WallClock(tx)
	if err != nil {
		return out, apperrors.WithContext(err, "personal.activity.clock")
	}
	if !item.ExpiresAt.After(now) {
		return out, apperrors.ErrAuthenticationRequired
	}
	if _, err := tx.Table("personal_tokens").Where("id=?", item.ID).
		Update(map[string]any{"last_used_at": now}); err != nil {
		return out, err
	}
	if !requireResource || resource != "" {
		if err := audit(ctx, tx, u, item.ID, event, address, resource); err != nil {
			return out, err
		}
	}
	out.Data = value
	return out, nil
}

// ReadProfile 返回个人令牌账号的公共个人资料字段
func ReadProfile(ctx context.Context, engine *xorm.Engine, req Request) (Result, error) {
	return withToken(ctx, engine, req, auditevent.PersonalProfileRead, false, func(_ context.Context, _ *xorm.Session, u *model.User) (any, string, error) {
		return map[string]any{
			"uid": u.UID, "username": u.Username, "email": u.Email, "phone": u.Phone,
			"display_name": u.DisplayName, "avatar_url": u.AvatarURL, "profile": u.Profile, "created_at": u.CreatedAt,
		}, "", nil
	})
}

// ReadSessions 列出个人令牌账号的登录会话页面
func ReadSessions(ctx context.Context, engine *xorm.Engine, req Request, page model.Page, locate func(string) *geolocation.Location) (Result, error) {
	return withToken(ctx, engine, req, auditevent.PersonalSessionsRead, false, func(_ context.Context, tx *xorm.Session, u *model.User) (any, string, error) {
		items, total, err := repository.ActiveSessionPage(tx, u.ID, page.Size, page.Offset())
		if err != nil {
			return nil, "", err
		}
		views := make([]map[string]any, 0, len(items))
		for _, s := range items {
			views = append(views, map[string]any{
				"id": s.ID, "audience": s.Audience, "method": s.Proof.Method(), "mfa": s.Proof.HasMFA(),
				"created_at": s.CreatedAt, "expires_at": s.ExpiresAt, "ip": s.IP, "location": locate(s.IP), "user_agent": s.UserAgent,
			})
		}
		return model.PageResult{Page: page, Items: views, Total: total}, "", nil
	})
}

// EndSession 撤销个人令牌账号所拥有的会话
func EndSession(ctx context.Context, engine *xorm.Engine, req Request, id string) (Result, error) {
	return withToken(ctx, engine, req, auditevent.PersonalSessionRevoked, true, func(ctx context.Context, tx *xorm.Session, u *model.User) (any, string, error) {
		affected, err := repository.RevokeSession(ctx, tx, u, id)
		return mutationResult(affected, id, err)
	})
}

// ListApps 列出个人令牌账号的应用授权同意页面
func ListApps(ctx context.Context, engine *xorm.Engine, req Request, page model.Page) (Result, error) {
	return withToken(ctx, engine, req, auditevent.PersonalAppsRead, false, func(_ context.Context, tx *xorm.Session, u *model.User) (any, string, error) {
		value, err := personalApps(tx, u.ID, page)
		return value, "", err
	})
}

// personalApps 返回一页已保存的 OIDC 授权同意记录
func personalApps(tx *xorm.Session, userID string, page model.Page) (any, error) {
	rows, total, err := repository.ApplicationGrantPage(tx, userID, page.Size, page.Offset())
	if err != nil {
		return nil, err
	}

	views := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		views = append(views, map[string]any{"client_id": r.ClientID, "name": r.Name, "scopes": r.Scopes, "created_at": r.CreatedAt, "protocol": r.Protocol})
	}
	return model.PageResult{Page: page, Items: views, Total: total}, nil
}

// EndAppConsent 撤销该个人令牌账号所拥有的应用授权同意
func EndAppConsent(ctx context.Context, engine *xorm.Engine, req Request, pathID string) (Result, error) {
	return withToken(ctx, engine, req, auditevent.PersonalAppRevoked, true, func(ctx context.Context, tx *xorm.Session, u *model.User) (any, string, error) {
		id, err := url.PathUnescape(pathID)
		if err != nil {
			return nil, "", apperrors.WithContext(apperrors.ErrRequestInvalid, "personal.revoke_app")
		}
		affected, err := repository.RevokeConsent(ctx, tx, u, id)
		return mutationResult(affected, id, err)
	})
}

// mutationResult 报告一个幂等性更改，且资源确实发生了更改
func mutationResult(affected bool, id string, err error) (any, string, error) {
	if !affected {
		id = ""
	}
	return map[string]bool{"ok": true}, id, err
}
