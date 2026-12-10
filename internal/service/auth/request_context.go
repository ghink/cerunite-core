package auth

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// browserAudience 选择浏览器路由接受的权限
type browserAudience string

const (
	// accountAudience 这是账号路由的默认浏览器权限
	accountAudience browserAudience = "account"
	// administratorAudience 标识需要管理员权限的路由
	administratorAudience browserAudience = "admin"
)

// browserRequestKey 标识与请求关联的浏览器权限
type browserRequestKey struct{}

// browserRequest 保留当前请求的声明受众和验证过的权限
type browserRequest struct {
	audience browserAudience
	session  *model.Session
	user     *model.User
	source   SourceApplication
}

// browserRequestFor 返回验证后的浏览器状态或默认账号受众
func browserRequestFor(ctx context.Context) browserRequest {
	state, _ := ctx.Value(browserRequestKey{}).(browserRequest)
	if state.audience == "" {
		state.audience = accountAudience
	}
	return state
}

// WithAdministratorAudience 声明该请求的管理员受众
func WithAdministratorAudience(ctx context.Context) context.Context {
	state := browserRequestFor(ctx)
	state.audience = administratorAudience
	return context.WithValue(ctx, browserRequestKey{}, state)
}

// BrowserAudience 返回请求边界所声明的身份验证受众
func BrowserAudience(ctx context.Context) string { return string(browserRequestFor(ctx).audience) }

// CurrentBrowserAuthority 返回为请求验证过的账号和会话信息
func CurrentBrowserAuthority(ctx context.Context) (*model.Session, *model.User) {
	state := browserRequestFor(ctx)
	return state.session, state.user
}

// WithBrowserAuthority 将验证过的账号和会话附加到新的请求上下文中
func WithBrowserAuthority(ctx context.Context, session *model.Session, user *model.User) context.Context {
	state := browserRequestFor(ctx)
	state.session, state.user = session, user
	return context.WithValue(ctx, browserRequestKey{}, state)
}
