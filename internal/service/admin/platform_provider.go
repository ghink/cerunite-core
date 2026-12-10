package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"xorm.io/xorm"
)

type platformOperator interface {
	// AppID 返回配置的平台应用标识符
	AppID() string
	// AuthorisationURL 构建委托平台授权地址
	AuthorisationURL(context.Context, string, string) (string, error)
	// Exchange 获取与平台授权代码关联的授权信息
	Exchange(context.Context, string) (*identity.CustomerGrant, error)
	// Validate 验证并刷新之前获得的平台授权信息
	Validate(context.Context, *identity.CustomerGrant) (*identity.CustomerGrant, error)
}

// 此处选择平台实现，集成测试可替换为隔离的实现
// 管理操作仍通过真实事务执行
var platformFor = configuredPlatform

// loadPlatform 在写事务之外打开请求专用的数据库会话，以查询提供方
func loadPlatform(ctx context.Context, engine *xorm.Engine, platform string) (platformOperator, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx := engine.NewSession().Context(ctx)
	defer tx.Close()
	return platformFor(tx, platform)
}

// configuredPlatform 加载配置好的委托平台提供程序
func configuredPlatform(tx *xorm.Session, platform string) (platformOperator, error) {
	p, err := identity.PlatformIn(tx, platform)
	if err != nil {
		return nil, err
	}
	if platform == "wechat" && p.Wechat != nil {
		return wechatOperator{p.Wechat}, nil
	}
	if platform == "alipay" && p.Alipay != nil {
		return alipayOperator{p.Alipay}, nil
	}
	return nil, nil
}

type wechatOperator struct{ c *identity.WechatComponent }

// AppID 返回平台应用标识符
func (p wechatOperator) AppID() string { return p.c.AppID() }

// AuthorisationURL 构建平台授权地址
func (p wechatOperator) AuthorisationURL(ctx context.Context, callback, state string) (string, error) {
	token, err := p.c.StoredComponentToken(ctx)
	if err != nil {
		return "", err
	}
	return p.c.AuthorisationURL(ctx, token, callback, state)
}

// Exchange 交换平台授权代码以进行授权授予
func (p wechatOperator) Exchange(ctx context.Context, code string) (*identity.CustomerGrant, error) {
	token, err := p.c.StoredComponentToken(ctx)
	if err != nil {
		return nil, err
	}
	g, err := p.c.ExchangeAuthorisationCode(ctx, token, code)
	if err != nil {
		return nil, err
	}
	return &identity.CustomerGrant{AppID: g.AppID, Wechat: g}, nil
}

// Validate 验证所选的平台授权或配置
func (p wechatOperator) Validate(ctx context.Context, old *identity.CustomerGrant) (*identity.CustomerGrant, error) {
	if old.Wechat == nil {
		return nil, apperrors.ErrPlatformRejected
	}
	token, err := p.c.StoredComponentToken(ctx)
	if err != nil {
		return nil, err
	}
	g, err := p.c.RefreshDelegatedAuthorisation(ctx, token, old.AppID, old.Wechat.RefreshToken)
	if err != nil {
		return nil, err
	}
	return &identity.CustomerGrant{AppID: g.AppID, Wechat: g}, nil
}

type alipayOperator struct{ p *identity.AlipayPlatform }

// AppID 返回平台应用标识符
func (p alipayOperator) AppID() string { return p.p.AppID() }

// AuthorisationURL 构建平台授权地址
func (p alipayOperator) AuthorisationURL(_ context.Context, callback, state string) (string, error) {
	return p.p.AuthorisationURL(callback, state)
}

// Exchange 交换平台授权代码以进行授权授予
func (p alipayOperator) Exchange(ctx context.Context, code string) (*identity.CustomerGrant, error) {
	g, err := p.p.ExchangeAuthorisationCode(ctx, code)
	if err != nil {
		return nil, err
	}
	return &identity.CustomerGrant{AppID: g.AppID, Alipay: g}, nil
}

// Validate 验证所选的平台授权或配置
func (p alipayOperator) Validate(ctx context.Context, old *identity.CustomerGrant) (*identity.CustomerGrant, error) {
	if old.Alipay == nil {
		return nil, apperrors.ErrPlatformRejected
	}
	status, err := p.p.CheckDelegatedAuthorisation(ctx, old.Alipay.Token)
	if err != nil {
		return nil, err
	}
	if !status.Valid || status.AppID != old.AppID {
		return nil, apperrors.ErrPlatformRejected
	}
	return old, nil
}
