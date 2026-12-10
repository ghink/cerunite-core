package identity

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"xorm.io/builder"
)

// componentTokenMargin 在剩余的令牌生命周期内尝试刷新
const componentTokenMargin = 2 * time.Minute

// componentTokenFloor 刷新过程中返回的令牌的最短剩余生命周期
const componentTokenFloor = 20 * time.Second

// componentRefreshPoll 当另一个所有者刷新时，检查未解锁的读取之间的间隔
var componentRefreshPoll = 150 * time.Millisecond

// componentSnapshot 持有存储的组件凭据的一个未锁定的读取权限
type componentSnapshot struct {
	secrets    *componentSecrets
	backingOff bool
}

// usable 报告令牌是否超过了请求的剩余有效期
func (s *componentSecrets) usable(remaining time.Duration) bool {
	return s.Token != "" && time.Until(s.Expires) > remaining
}

// componentFailure 保留平台中的存储错误以及任何请求取消操作
func componentFailure(ctx context.Context, err error, operation string) error {
	if interrupted := ctx.Err(); interrupted != nil && !errors.Is(err, interrupted) {
		err = errors.Join(err, interrupted)
	}
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, err), operation)
}

// StoredComponentToken 返回存储的微信组件令牌，并在任何事务之外对其进行刷新
func (c *WechatComponent) StoredComponentToken(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	for {
		snapshot, err := c.readComponent(ctx)

		if err != nil {
			return "", err
		}

		if snapshot.secrets.usable(componentTokenMargin) {
			return snapshot.secrets.Token, nil
		}

		token, settled, err := c.attemptComponentRefresh(ctx, snapshot)

		if settled {
			return token, err
		}

		// 等待当前租约所有者，无需保持数据库连接
		select {
		case <-ctx.Done():
			return "", componentFailure(ctx, ctx.Err(), "platform.component.wait")
		case <-time.After(componentRefreshPoll):
		}
	}
}

// readComponent 读取存储的组件凭据，无需获取行锁
func (c *WechatComponent) readComponent(ctx context.Context) (*componentSnapshot, error) {
	var sealed string
	snapshot := &componentSnapshot{}
	err := database.ForContext(ctx).DB().DB.QueryRowContext(ctx, `SELECT sealed_credentials,refresh_failed_at>clock_timestamp()-interval '30 seconds'
 FROM platform_components WHERE platform='wechat' AND component_app_id=$1`, c.appID).Scan(&sealed, &snapshot.backingOff)

	if errors.Is(err, sql.ErrNoRows) {
		return nil, apperrors.WithContext(apperrors.ErrPlatformUnavailable, "platform.component.ticket")
	}

	if err != nil {
		return nil, componentFailure(ctx, err, "platform.component.read")
	}

	snapshot.secrets, err = openComponentSecrets(c.appID, sealed)
	return snapshot, err
}

// attemptComponentRefresh 作为租约所有者更新令牌，或从快照中结算调用者
func (c *WechatComponent) attemptComponentRefresh(ctx context.Context, snapshot *componentSnapshot) (string, bool, error) {
	if snapshot.secrets.Ticket == "" {
		return "", true, apperrors.WithContext(apperrors.ErrPlatformUnavailable, "platform.component.ticket")
	}

	if !snapshot.backingOff {
		owner, claimed, err := c.claimComponentRefresh(ctx)

		if err != nil {
			return "", true, err
		}

		if owner != "" {
			token, err := c.renewComponentToken(ctx, owner, claimed)
			return token, true, err
		}
	}

	if snapshot.secrets.usable(componentTokenFloor) {
		return snapshot.secrets.Token, true, nil
	}

	if snapshot.backingOff {
		return "", true, apperrors.WithContext(apperrors.ErrPlatformUnavailable, "platform.component.backoff")
	}

	return "", false, nil
}

// claimComponentRefresh 在租约空闲且没有最近发生故障时，获取有界刷新租约
func (c *WechatComponent) claimComponentRefresh(ctx context.Context) (string, *componentSecrets, error) {
	// 为这次刷新生成独立的租约标识，使并发进程能够区分谁可以发布结果
	owner := security.Token()
	var sealed string
	err := database.ForContext(ctx).DB().DB.QueryRowContext(ctx, `UPDATE platform_components
 SET refresh_owner=$2,refresh_expires_at=clock_timestamp()+interval '20 seconds'
 WHERE platform='wechat' AND component_app_id=$1 AND refresh_expires_at<=clock_timestamp()
 AND refresh_failed_at<=clock_timestamp()-interval '30 seconds'
 RETURNING sealed_credentials`, c.appID, owner).Scan(&sealed)

	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}

	if err != nil {
		return "", nil, componentFailure(ctx, err, "platform.component.lease")
	}

	secrets, err := openComponentSecrets(c.appID, sealed)

	if err != nil {
		return "", nil, c.endComponentRefresh(ctx, owner, err, false)
	}

	return owner, secrets, nil
}

// renewComponentToken 在没有事务开启的情况下请求一个令牌，并将其存储在每个实例中
func (c *WechatComponent) renewComponentToken(ctx context.Context, owner string, current *componentSecrets) (string, error) {
	if current.usable(componentTokenMargin) {
		if err := c.endComponentRefresh(ctx, owner, nil, false); err != nil {
			return "", err
		}

		return current.Token, nil
	}

	if current.Ticket == "" {
		return "", c.endComponentRefresh(ctx, owner, apperrors.WithContext(apperrors.ErrPlatformUnavailable, "platform.component.ticket"), false)
	}

	access, err := c.ComponentToken(ctx, current.Ticket)

	if err != nil {
		return "", c.endComponentRefresh(ctx, owner, err, ctx.Err() == nil)
	}

	token, err := c.storeComponentToken(ctx, owner, access)

	if err != nil {
		return "", c.endComponentRefresh(ctx, owner, err, false)
	}

	return token, nil
}

// storeComponentToken 在简短的事务中写入更新的令牌，并释放租约
func (c *WechatComponent) storeComponentToken(ctx context.Context, owner string, access *WechatAccessToken) (string, error) {
	var token string

	// 回调中的数据库步骤共用同一事务，返回错误时整笔操作回滚
	err := database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		var err error
		token, err = c.writeComponentToken(ctx, tx, owner, access)
		return err
	})
	if err != nil {
		if errors.Is(err, apperrors.ErrPlatformUnavailable) {
			return "", err
		}
		return "", componentFailure(ctx, err, "platform.component.store")
	}
	return token, nil
}

// writeComponentToken 合并更新的令牌并清除其所有者的租约，在组件锁下执行
func (c *WechatComponent) writeComponentToken(ctx context.Context, tx database.Transaction, owner string, access *WechatAccessToken) (string, error) {
	row, err := lockWechatComponent(ctx, tx, c.appID)
	if err != nil {
		return "", err
	}

	value, err := openComponentSecrets(c.appID, row.sealed)

	if err != nil {
		return "", err
	}

	// 保留最新存储的票据以及由其他所有者生成的任何后续令牌
	if access.ExpiresAt.After(value.Expires) {
		value.Token, value.Expires = access.Token, access.ExpiresAt
	}

	sealed, err := sealPlatformSecrets(value)
	if err != nil {
		return "", err
	}

	fields := builder.Eq{"sealed_credentials": sealed, "updated_at": builder.Expr("now()")}
	if row.refreshOwner == owner {
		fields["refresh_owner"] = ""
		fields["refresh_expires_at"] = "epoch"
	}
	update := builder.Postgres().Update(fields).From("platform_components").Where(builder.Eq{"platform": "wechat", "component_app_id": c.appID})
	if _, err := database.ExecBuilder(ctx, tx, update); err != nil {
		return "", err
	}

	return value.Token, nil
}

// endComponentRefresh 在尝试未成功后释放租约，并保留两种失败原因
func (c *WechatComponent) endComponentRefresh(ctx context.Context, owner string, cause error, failed bool) error {
	if err := c.releaseComponentRefresh(ctx, owner, failed); err != nil {
		return componentFailure(ctx, errors.Join(cause, err), "platform.component.release")
	}

	return cause
}

// releaseComponentRefresh 仅清除调用者的租约，并可选记录失败的尝试
func (c *WechatComponent) releaseComponentRefresh(ctx context.Context, owner string, failed bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	lease := database.ForContext(ctx).Context(ctx).Table("platform_components").
		Where("platform='wechat' AND component_app_id=? AND refresh_owner=?", c.appID, owner)
	if failed {
		lease.SetExpr("refresh_failed_at", "clock_timestamp()")
	}
	_, err := lease.Update(map[string]any{"refresh_owner": "", "refresh_expires_at": "epoch"})
	return err
}
