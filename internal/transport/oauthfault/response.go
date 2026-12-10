// Package oauthfault 将应用失败转换为 OAuth 协议错误响应
package oauthfault

import (
	"errors"
	"net/http"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
	"go.gh.ink/json"
)

// wireFault 将错误与 OAuth 错误代码关联起来，该错误代码在协议中有所体现
type wireFault struct {
	fault *apperrors.Fault
	code  string
}

// wireFaults 列出带有自身 OAuth 错误代码的错误，按最具体的情况优先排列
var wireFaults = []wireFault{
	{apperrors.ErrOAuthInvalidGrant, "invalid_grant"},
	{apperrors.ErrOAuthInvalidScope, "invalid_scope"},
	{apperrors.ErrOAuthAccessDenied, "access_denied"},
	{apperrors.ErrOAuthExpiredToken, "expired_token"},
	{apperrors.ErrOAuthAuthorisationPending, "authorization_pending"},
	{apperrors.ErrOAuthSlowDown, "slow_down"},
	{apperrors.ErrOAuthUnauthorisedClient, "unauthorized_client"},
	{apperrors.ErrOAuthUnsupportedGrantType, "unsupported_grant_type"},
	{apperrors.ErrOAuthInvalidClient, "invalid_client"},
	{apperrors.ErrOAuthClientRejected, "invalid_client"},
	{apperrors.ErrOAuthMethodNotAllowed, "invalid_request"},
	{apperrors.ErrOAuthRequestURIUnsupported, "request_uri_not_supported"},
	{apperrors.ErrOAuthInvalidRequest, "invalid_request"},
	{apperrors.ErrOAuthTemporarilyUnavailable, "temporarily_unavailable"},
	{apperrors.ErrOAuthServiceUnavailable, "temporarily_unavailable"},
	{apperrors.ErrOIDCAccessTokenInvalid, "invalid_token"},
}

// Response 描述 OAuth 协议错误响应
type Response struct {
	// Code 包含 OAuth 错误代码
	Code string
	// Status 包含 HTTP 状态
	Status int
}

// Describe 选择代表错误链的 OAuth 错误代码和 HTTP 状态码
func Describe(err error) Response {
	for _, wire := range wireFaults {
		if errors.Is(err, wire.fault) {
			return Response{wire.code, httpfault.Status(wire.fault.Kind())}
		}
	}

	fault, known := apperrors.Resolve(err)

	if !known {
		return ForStatus(http.StatusInternalServerError)
	}

	return ForStatus(httpfault.Status(fault.Kind()))
}

// ForStatus 仅选择已知通过其 HTTP 状态识别的 OAuth 错误代码
func ForStatus(status int) Response {
	switch {
	case status == http.StatusUnauthorized:
		return Response{"invalid_client", status}
	case status == http.StatusTooManyRequests:
		return Response{"temporarily_unavailable", status}
	case status >= http.StatusInternalServerError:
		return Response{"server_error", status}
	default:
		return Response{"invalid_request", status}
	}
}

// Body 返回响应的 JSON 文档
func (response Response) Body() []byte {
	body, _ := json.Marshal(map[string]string{"error": response.Code})
	return body
}

// Write 发送错误链中的 OAuth 错误响应，但不允许缓存存储该响应
func Write(w http.ResponseWriter, err error) Response {
	response := Describe(err)
	if delay := httpfault.RetryAfter(err, response.Status); delay != "" {
		w.Header().Set("Retry-After", delay)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(response.Status)
	_, _ = w.Write(append(response.Body(), '\n'))
	return response
}
