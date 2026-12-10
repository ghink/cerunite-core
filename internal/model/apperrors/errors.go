// Package apperrors 定义稳定的应用错误和结构化错误上下文
package apperrors

import (
	"crypto/sha256"
	"net/url"

	"go.gh.ink/toolbox/data"
)

// ErrPlatformInput 表示平台请求无效
var ErrPlatformInput = newFault("platform_input", KindInvalid, "invalid platform request")

// ErrPlatformRejected 表示平台拒绝了本次交互
var ErrPlatformRejected = newFault("platform_rejected", KindInvalid, "platform rejected the request")

// ErrPlatformUnavailable 表示平台服务暂时不可用
var ErrPlatformUnavailable = newFault("platform_unavailable", KindUnavailable, "platform temporarily unavailable")

// ErrPlatformSignature 表示平台签名无效
var ErrPlatformSignature = newFault("platform_signature", KindInvalid, "invalid platform signature")

// ContextError 保存限制长度的操作标识和资源标识
type ContextError struct {
	cause error
	// Operation 标识出错的操作
	Operation string
	// ResourceID 标识该操作涉及的资源
	ResourceID string
}

// Error 返回原始错误的稳定消息
func (e *ContextError) Error() string { return e.cause.Error() }

// Unwrap 返回原始错误
func (e *ContextError) Unwrap() error { return e.cause }

// WithContext 为错误链附加操作标识
func WithContext(err error, operation string) error {
	if err == nil {
		return nil
	}
	return &ContextError{cause: err, Operation: identifier(operation)}
}

// WithResourceID 为错误链附加资源标识
func WithResourceID(err error, resourceID string) error {
	if err == nil {
		return nil
	}
	return &ContextError{cause: err, ResourceID: resourceIdentifier(resourceID)}
}

// resourceIdentifier 保留简单标识，并为 URL 形式的应用标识生成指纹
func resourceIdentifier(value string) string {
	if simple := identifier(value); simple != "" {
		return simple
	}
	if len(value) > 4096 {
		return ""
	}
	u, err := url.Parse(value)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return data.StrConcat("url_", data.HexString(sha256.Sum256([]byte(value))))
}

// identifier 保留格式合法且长度受限的结构化标识
func identifier(value string) string {
	if len(value) > 128 {
		return ""
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return ""
		}
	}
	return value
}

// CauseError 将上游原因保留在稳定的应用错误之后
type CauseError struct {
	fault *Fault
	cause error
}

// Error 返回稳定的应用错误消息
func (e *CauseError) Error() string { return e.fault.Error() }

// Unwrap 展开应用错误类别和上游原因
func (e *CauseError) Unwrap() []error { return []error{e.fault, e.cause} }

// WithCause 为上游错误分类，同时隐藏原始错误消息
func WithCause(fault *Fault, cause error) error {
	if cause == nil {
		return nil
	}
	if fault == nil {
		fault = ErrInternal
	}
	return &CauseError{fault: fault, cause: cause}
}
