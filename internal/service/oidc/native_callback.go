package oidc

import (
	"net/http"
	"net/url"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"
)

// authorisationParameters 解析有界请求，并在客户端解析之前排除模糊的受支持字段
func authorisationParameters(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if r.URL.Path != "/authorize" {
		return r.URL.Query(), true
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	}
	if err := r.ParseForm(); err != nil {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return nil, false
	}

	// 逐一检查授权参数的出现次数，避免在重复值之间选择不同的解释
	for _, name := range []string{
		"client_id", "redirect_uri", "response_type", "response_mode", "scope", "state", "nonce", "display",
		"prompt", "max_age", "ui_locales", "id_token_hint", "login_hint", "acr_values", "claims", "claims_locales",
		"code_challenge", "code_challenge_method", "request", "request_uri", "registration",
	} {
		if len(r.Form[name]) > 1 {
			rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
			return nil, false
		}
	}
	return r.Form, true
}

// validateRequestedCallback 在提供方重定向之前，会先检查固定的查询参数和本地目标
func validateRequestedCallback(w http.ResponseWriter, r *http.Request, parameters url.Values) bool {
	if r.URL.Path != "/authorize" {
		return true
	}
	uri := parameters.Get("redirect_uri")
	if !redirect.ValidResponseQuery(uri) {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return false
	}

	value, err := S.GetClientByClientID(r.Context(), parameters.Get("client_id"))

	if err != nil {
		return true
	}

	client := value.(*Client)

	if client.Model.Dynamic || client.Model.ApplicationType != "native" {
		return true
	}

	callback, _ := url.Parse(uri)

	// 先按应用的回调规则匹配地址，使用表单返回时还须能接收 HTTP 表单
	if !registeredRedirect(client, uri) || parameters.Get("response_mode") == "form_post" &&
		(callback == nil || callback.Scheme != "http" && callback.Scheme != "https") {
		rejectProtocol(w, apperrors.ErrOAuthInvalidRequest)
		return false
	}

	return true
}
