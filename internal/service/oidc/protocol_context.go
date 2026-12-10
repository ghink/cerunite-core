package oidc

import (
	"context"
	"net"
	"net/http"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"
)

// protocolRequestKey 标识签发方请求的类型化上下文
type protocolRequestKey struct{}

// protocolRequestState 携带可选的签发方权限、元数据和响应状态
type protocolRequestState struct {
	address       string
	browser       browserContext
	client        *clientAuthentication
	lifetime      *grantLifetime
	logout        *logoutBrowserState
	metadata      *dynamic.Snapshot
	failure       *protocolFailureState
	requestURI    bool
	tokenEndpoint bool
	ownsLogging   bool
}

// protocolState 返回签发方上下文或其默认值
func protocolState(ctx context.Context) protocolRequestState {
	state, _ := ctx.Value(protocolRequestKey{}).(protocolRequestState)
	return state
}

// withProtocolState 为请求上下文附加一个已类型化的签发方状态
func withProtocolState(ctx context.Context, state protocolRequestState) context.Context {
	return context.WithValue(ctx, protocolRequestKey{}, state)
}

// WithClientAddress 将验证后的客户端地址附加到协议上下文中
func WithClientAddress(ctx context.Context, address string) context.Context {
	state := protocolState(ctx)
	state.address = address
	return withProtocolState(ctx, state)
}

// clientAddress 返回经过验证的客户端地址或直接对等地址
func clientAddress(r *http.Request) string {
	if address := protocolState(r.Context()).address; address != "" {
		return address
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// WithBrowser 将浏览器绑定数据附加到协议上下文
func WithBrowser(ctx context.Context, session *model.Session, user *model.User, binding string) context.Context {
	state := protocolState(ctx)
	hashed := ""
	if binding != "" {
		hashed = security.Digest(binding)
	}
	state.browser = browserContext{session, user, hashed}
	return withProtocolState(ctx, state)
}

// browser 读取浏览器协议上下文
func browser(ctx context.Context) browserContext {
	return protocolState(ctx).browser
}
