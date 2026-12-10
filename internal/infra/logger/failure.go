package logger

import (
	"context"
	"encoding/json"
	"io"
	"sync"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"go.uber.org/zap"
)

// FailureFields 将清理后的错误链转换为一致的边界字段
func FailureFields(err error) []zap.Field {
	detail := apperrors.Describe(err)
	fields := []zap.Field{zap.String("error", detail.Message)}

	if detail.Code != "" {
		fields = append(fields, zap.String("error_code", detail.Code))
	}

	if len(detail.Operations) > 0 {
		fields = append(fields, zap.String("operation", detail.Operations[0]), zap.Strings("operations", detail.Operations))
	}
	if len(detail.ResourceIDs) > 0 {
		fields = append(fields, zap.String("resource_id", detail.ResourceIDs[0]), zap.Strings("resource_ids", detail.ResourceIDs))
	}
	if len(detail.Causes) > 0 {
		fields = append(fields, zap.Any("causes", detail.Causes))
	}
	return fields
}

// WriteFailure 即使配置的日志记录器不存在，也会报告命令失败
func WriteFailure(out io.Writer, err error) {
	if json.NewEncoder(out).Encode(apperrors.Describe(err)) != nil {
		_, _ = io.WriteString(out, "Cerunite command failed\n")
	}
}

// requestFailureKey 标识请求所拥有的诊断累加器
type requestFailureKey struct{}

// RequestFailure 为所属的 HTTP 日志边界保留一个协议故障记录
type RequestFailure struct {
	mu  sync.Mutex
	err error
}

// WithRequestFailure 在当前请求上下文中添加一个新的累加器
func WithRequestFailure(ctx context.Context) (context.Context, *RequestFailure) {
	state := new(RequestFailure)
	return context.WithValue(ctx, requestFailureKey{}, state), state
}

// RetainFailure 记录首次失败，不添加其他日志条目
func RetainFailure(ctx context.Context, err error) {
	if state, ok := ctx.Value(requestFailureKey{}).(*RequestFailure); ok && err != nil {
		state.mu.Lock()
		defer state.mu.Unlock()
		if state.err == nil {
			state.err = err
		}
	}
}

// Retained 在协议处理程序完成之后，返回保留的失败信息
func (s *RequestFailure) Retained() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}
