package identity

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// ExchangeMiniProgramCode 选择可信连接并交换其平台凭证
func ExchangeMiniProgramCode(ctx context.Context, c *Connection, code string) (*MiniProgramIdentity, error) {
	if c.AccessMode == "direct" {
		return ExchangeDirectCode(ctx, c, code)
	}

	// 托管接入先读取平台配置，然后按小程序所属平台兑换登录凭据
	p, e := CurrentPlatform(ctx, c.Platform)
	if e != nil {
		return nil, e
	}
	switch c.Platform {
	case "wechat":
		if p.Wechat == nil || p.Wechat.AppID() != c.ComponentAppID {
			break
		}
		token, e := p.Wechat.StoredComponentToken(ctx)
		if e != nil {
			return nil, e
		}
		return p.Wechat.ExchangeMiniCode(ctx, token, c.AppID, code)

	case "alipay":
		if p.Alipay == nil || p.Alipay.AppID() != c.ComponentAppID {
			break
		}
		grant, e := OpenConnectionGrant(c)
		if e != nil {
			return nil, e
		}
		if grant.Alipay == nil {
			return nil, apperrors.ErrPlatformUnavailable
		}
		return p.Alipay.ExchangeMiniCode(ctx, c.AppID, grant.Alipay.Token, code)
	}
	return nil, apperrors.ErrPlatformUnavailable
}
