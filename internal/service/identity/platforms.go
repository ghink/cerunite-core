package identity

import (
	"context"
	"errors"
	"sync"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"

	"go.gh.ink/toolbox/xfmt"
	"xorm.io/xorm"
)

// Platforms 持有经过验证的微信和支付宝提供方
type Platforms struct {
	// Wechat 在可用时包含配置的微信组件
	Wechat *WechatComponent
	// Alipay 在可用时包含配置的支付宝平台
	Alipay *AlipayPlatform
}

// platformEntry 将构建的提供方绑定到其构建时的连接器状态
type platformEntry struct {
	fingerprint string
	value       *Platforms
}

var platformMu sync.Mutex
var platformCache = map[string]platformEntry{}

// CurrentPlatform 为当前连接器版本加载经过验证的某平台提供方
func CurrentPlatform(ctx context.Context, platform string) (*Platforms, error) {
	return CurrentPlatformWithEngine(ctx, database.ForContext(ctx), platform)
}

// CurrentPlatformWithEngine 使用调用者的数据库选择当前提供方
func CurrentPlatformWithEngine(ctx context.Context, engine *xorm.Engine, platform string) (*Platforms, error) {
	if platform != "wechat" && platform != "alipay" {
		return nil, apperrors.ErrPlatformInput
	}

	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	record, err := connector.ActiveWithEngine(ctx, engine, platform)

	if errors.Is(err, apperrors.ErrConnectorNotConfigured) {
		return &Platforms{}, nil
	}

	if err != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, err), "platform.configuration.read")
	}

	return cachedPlatform(record, platform)
}

// cachedPlatform 复用由不变的连接器构建的提供方，或构建其替代版本
func cachedPlatform(record connector.Record, platform string) (*Platforms, error) {
	fingerprint := xfmt.Sprintf("%s:%d:%s", record.ID, record.Revision, record.SealedSecrets)
	platformMu.Lock()
	defer platformMu.Unlock()

	// 连接配置指纹一致时复用已解析的平台实例，配置发生变化则重新构造
	if cached := platformCache[platform]; cached.fingerprint == fingerprint {
		value := *cached.value
		return &value, nil
	}

	next, err := configuredPlatform(record, platform)

	if err != nil {
		delete(platformCache, platform)
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPlatformUnavailable, err), "platform.configuration.decode")
	}

	platformCache[platform] = platformEntry{fingerprint: fingerprint, value: next}
	value := *next
	return &value, nil
}

// configuredPlatform 解密连接器设置并构建选定的委托提供方
func configuredPlatform(r connector.Record, kind string) (*Platforms, error) {
	s, e := r.Secrets()
	next := &Platforms{}

	if e == nil {
		if kind == "wechat" {
			next.Wechat, e = NewWechatComponent(connector.String(r.Configuration, "component_app_id"), s["component_secret"], s["callback_token"], s["encoding_aes_key"])
		} else {
			next.Alipay, e = NewAlipayPlatform(
				connector.String(r.Configuration, "app_id"),
				[]byte(s["private_key"]),
				[]byte(connector.String(r.Configuration, "public_key")),
			)
		}
	}

	return next, e
}
