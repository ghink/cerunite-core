package oidc

import (
	"net/http"
	"net/url"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// singleTokenParameters 验证已识别的单值授权和客户端字段的基数
func singleTokenParameters(form url.Values) bool {
	for _, name := range []string{
		"grant_type", "code", "redirect_uri", "code_verifier", "refresh_token", "scope",
		"client_id", "client_secret", "client_assertion", "client_assertion_type", "assertion",
		"device_code", "subject_token", "subject_token_type", "requested_token_type", "actor_token", "actor_token_type",
	} {
		if len(form[name]) > 1 {
			return false
		}
	}
	return true
}

// tokenClientID 解析相同的格式，并解码由提供方使用的基本身份信息，避免产生歧义
func tokenClientID(r *http.Request) (string, error) {
	if len(r.Form["client_id"]) > 1 {
		return "", apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.token.client_id")
	}
	id := r.Form.Get("client_id")

	// 同时提供表单标识和 Basic 凭据时，两处的客户端标识必须相同
	basic, _, ok := r.BasicAuth()
	if !ok {
		return id, nil
	}
	decoded, err := url.QueryUnescape(basic)
	if err != nil {
		return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrRequestInvalid, err), "oidc.token.basic_client")
	}
	if id != "" && id != decoded {
		return "", apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.token.client_conflict")
	}
	return decoded, nil
}

// tokenQueryAllowed 将所有令牌授权参数排除在 URL 查询字符串之外
func tokenQueryAllowed(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.RawQuery == "" && !r.URL.ForceQuery {
		return true
	}
	rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
	return false
}
