package oidc

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// protocolFailureState 为响应边界保留服务失败和 bearer 拒绝的证据
type protocolFailureState struct {
	failure         error
	invalidToken    bool
	bearerPresented bool
}

// retainProtocolFailure 为包含的请求边界保留自定义的授权失败处理
func retainProtocolFailure(w http.ResponseWriter, err error, operation string) {
	if response, ok := w.(*protocolResponse); ok && response.failure == nil && err != nil {
		response.failure = apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), operation)
	}
}

// contextualProtocolFailure 映射存储失败，但保留基础设施分类
func contextualProtocolFailure(ctx context.Context, err error, operation string) error {
	mapped := protocolFailure(err, operation)
	var failure *protocol.Error
	if !errors.As(mapped, &failure) {
		return mapped
	}

	// 令牌端点将需要重新登录的情况映射成无效授权，交由调用方重新发起授权流程
	if protocolState(ctx).tokenEndpoint && failure.ErrorType == protocol.LoginRequired {
		failure.ErrorType = protocol.InvalidGrant
		failure.Parent = apperrors.WithContext(protocolCause(string(failure.ErrorType), err), operation)
	}
	if state := protocolState(ctx).failure; state != nil {
		if failure.ErrorType == protocol.ServerError {
			state.failure = mapped
		}
		if failure.ErrorType == "invalid_token" {
			state.invalidToken = true
		}
	}
	return mapped
}

// protocolFailure 保留稳定协议响应背后的失败原因
func protocolFailure(err error, operation string) error {
	if err == nil {
		return nil
	}
	mapped := protocol.ErrServerError()
	if errors.Is(err, apperrors.ErrOIDCAccessTokenInvalid) {
		mapped = &protocol.Error{ErrorType: "invalid_token"}
	} else if original, ok := errors.AsType[*protocol.Error](err); ok {
		copy := *original
		mapped = &copy
	} else if errors.Is(err, op.ErrInvalidRefreshToken) {
		mapped = protocol.ErrInvalidGrant()
	}
	mapped.Description = publicProtocolDescription(mapped)
	if mapped.ErrorType == protocol.ServerError {
		mapped.Description = apperrors.ErrInternal.Error()
	}
	mapped.WithReturnParentToClient(false)
	mapped.Parent = apperrors.WithContext(protocolCause(string(mapped.ErrorType), err), operation)
	return mapped
}

// publicProtocolDescription 仅保留签发方提供的固定请求指导
func publicProtocolDescription(failure *protocol.Error) string {
	if failure.ErrorType != protocol.InvalidRequest {
		return ""
	}
	switch failure.Description {
	case "browser binding required", "unsupported response mode", "S256 PKCE is required for this client",
		"active matching browser session required", "post logout redirect is no longer registered":
		return failure.Description
	}
	return ""
}

// protocolLogHandler 将请求日志记录留给共享的 HTTP 边界
type protocolLogHandler struct{ next slog.Handler }

// Enabled 抑制由共享 HTTP 边界所拥有的请求的提供方日志
func (h *protocolLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if protocolState(ctx).ownsLogging {
		return false
	}
	return h.next.Enabled(ctx, level)
}

// Handle 将日志数据转发到协议请求边界之外
func (h *protocolLogHandler) Handle(ctx context.Context, record slog.Record) error {
	if protocolState(ctx).ownsLogging {
		return nil
	}
	return h.next.Handle(ctx, record)
}

// WithAttrs 在添加日志属性时保留上下文过滤功能
func (h *protocolLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &protocolLogHandler{next: h.next.WithAttrs(attrs)}
}

// WithGroup 在添加日志组时保留上下文过滤功能
func (h *protocolLogHandler) WithGroup(name string) slog.Handler {
	return &protocolLogHandler{next: h.next.WithGroup(name)}
}

// configureProtocolLogging 安装请求级提供程序日志过滤功能
func configureProtocolLogging() {
	if _, ok := slog.Default().Handler().(*protocolLogHandler); !ok {
		slog.SetDefault(slog.New(&protocolLogHandler{next: slog.Default().Handler()}))
	}
}
