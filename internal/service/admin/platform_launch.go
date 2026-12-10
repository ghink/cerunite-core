package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"xorm.io/xorm"
)

// PrepareWechatLaunch 验证委托权限并请求新的微信授权 URL
func (delegation PlatformDelegation) PrepareWechatLaunch(ctx context.Context, state, returnURL string) (identity.WechatDelegationLaunch, error) {
	var provider platformOperator
	var launch identity.WechatDelegationLaunch
	err := delegation.withPlatformIntent(ctx, "wechat", state, false, func(
		tx *xorm.Session, intent *platformAuthorisation, conn *identity.Connection, user *model.User,
	) error {
		var err error
		launch.Subject = delegationSubject(conn, platformIntentActor(intent, user))
		provider, err = connectionOperator(tx, conn)
		return err
	})
	if err != nil {
		launch.Rejection = apperrors.WithContext(err, "admin.platform.launch.authority")
		return launch, nil
	}

	// 以本次授权意图为单位限制启动次数，之后才生成平台授权地址
	allowed, err := cache.Allow(ctx, "platform-launch-intent", security.Digest(state), 10, 15*time.Minute)
	if err != nil {
		return launch, err
	}
	if !allowed {
		return launch, apperrors.ErrRequestRateLimited
	}
	launch.URL, err = provider.AuthorisationURL(ctx, returnURL, state)
	if err != nil {
		return launch, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformAuthorisationUnavailable, err), "platform.launch")
	}
	return launch, nil
}
