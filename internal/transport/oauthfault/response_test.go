package oauthfault

import (
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// protocolFaultCase 将 OAuth 错误与其协议代码和状态关联起来
type protocolFaultCase struct {
	fault  *apperrors.Fault
	code   string
	status int
}

// protocolFaultCases 列出所有带有自身 OAuth 错误代码的错误
func protocolFaultCases() []protocolFaultCase {
	return []protocolFaultCase{
		{apperrors.ErrOAuthInvalidRequest, "invalid_request", 400},
		{apperrors.ErrOAuthMethodNotAllowed, "invalid_request", 405},
		{apperrors.ErrOAuthInvalidClient, "invalid_client", 401},
		{apperrors.ErrOAuthClientRejected, "invalid_client", 400},
		{apperrors.ErrOAuthUnauthorisedClient, "unauthorized_client", 400},
		{apperrors.ErrOAuthUnsupportedGrantType, "unsupported_grant_type", 400},
		{apperrors.ErrOAuthInvalidGrant, "invalid_grant", 400},
		{apperrors.ErrOAuthInvalidScope, "invalid_scope", 400},
		{apperrors.ErrOAuthAccessDenied, "access_denied", 400},
		{apperrors.ErrOAuthExpiredToken, "expired_token", 400},
		{apperrors.ErrOAuthAuthorisationPending, "authorization_pending", 400},
		{apperrors.ErrOAuthSlowDown, "slow_down", 400},
		{apperrors.ErrOAuthTemporarilyUnavailable, "temporarily_unavailable", 429},
		{apperrors.ErrOAuthServiceUnavailable, "temporarily_unavailable", 503},
		{apperrors.ErrOIDCAccessTokenInvalid, "invalid_token", 401},
	}
}

// TestProtocolFaultsRenderTheirOwnCodes 验证每个 OAuth 错误，通过包装保留其协议代码和状态
func TestProtocolFaultsRenderTheirOwnCodes(t *testing.T) {
	for _, tc := range protocolFaultCases() {
		wrapped := apperrors.WithContext(apperrors.WithCause(tc.fault, io.ErrUnexpectedEOF), "test.protocol")

		if response := Describe(wrapped); response.Code != tc.code || response.Status != tc.status {
			t.Fatalf("fault %s rendered %s with status %d", tc.fault.Code(), response.Code, response.Status)
		}
	}
}

// TestOtherFailuresRenderByKind 验证应用中的错误，无需使用协议代码，并且将外部错误安全地进行分类
func TestOtherFailuresRenderByKind(t *testing.T) {
	for _, tc := range []struct {
		err    error
		code   string
		status int
	}{
		{apperrors.ErrAuthenticationRequired, "invalid_client", 401},
		{apperrors.ErrRequestRateLimited, "temporarily_unavailable", 429},
		{apperrors.ErrRequestInvalid, "invalid_request", 400},
		{apperrors.ErrAccessForbidden, "invalid_request", 403},
		{apperrors.ErrServiceUnavailable, "server_error", 503},
		{apperrors.ErrInternal, "server_error", 500},
		{errors.New("private driver detail"), "server_error", 500},
	} {
		if response := Describe(tc.err); response.Code != tc.code || response.Status != tc.status {
			t.Fatalf("failure rendered %s with status %d, want %s %d", response.Code, response.Status, tc.code, tc.status)
		}
	}

	if response := ForStatus(404); response.Code != "invalid_request" || response.Status != 404 {
		t.Fatal("status-only failure lost its status")
	}
}

// TestWriteSendsOnlyTheErrorCode 验证响应体、标头以及是否存在诊断文本
func TestWriteSendsOnlyTheErrorCode(t *testing.T) {
	recorder := httptest.NewRecorder()
	failure := apperrors.WithCause(apperrors.ErrOAuthInvalidGrant, errors.New("private upstream credential"))
	response := Write(recorder, failure)
	var body map[string]string

	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil || len(body) != 1 || body["error"] != "invalid_grant" {
		t.Fatalf("protocol failure body %q", recorder.Body.String())
	}

	if recorder.Code != 400 || response.Status != 400 || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("protocol failure lost its status or cache directive")
	}

	if recorder.Header().Get("Content-Type") != "application/json" {
		t.Fatal("protocol failure lost its content type")
	}
}
