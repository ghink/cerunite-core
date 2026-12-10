package oidc

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/transport/oauthfault"
)

// protocolResponse 调整提供方响应并保留其有限的审计结果
type protocolResponse struct {
	http.ResponseWriter
	failure         error
	protocolError   string
	suppressAudit   bool
	status          int
	wroteHeader     bool
	inspectForm     bool
	formPrefix      []byte
	replaced        bool
	providerFailure *protocolFailureState
	userinfo        bool
	logout          *logoutBrowserState
	formPost        *protocolFormPost
	issuerCallback  *url.URL
}

// protocolFormPost 负责保存经过验证的目标信息和展示形式，以便表单响应使用
type protocolFormPost struct {
	callback *url.URL
	locale   string
	issuer   string
}

// WriteHeader 在提交最终状态之前，先对提供方的响应进行适配
func (w *protocolResponse) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.clearLogoutCookies()
	if w.writeProviderFailure(status) {
		return
	}
	if status == http.StatusFound || status == http.StatusSeeOther {
		if w.redirectResponse() {
			return
		}
	}
	w.commitHeader(status)
}

// Write 记录一个有界形式前缀，并转发已接受的主体
func (w *protocolResponse) Write(body []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.replaced {
		return len(body), nil
	}
	w.captureForm(body)
	return w.ResponseWriter.Write(body)
}

// commitHeader 记录并发送最终响应状态
func (w *protocolResponse) commitHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// captureForm 保留最多用于分类授权结果的前几个字节
func (w *protocolResponse) captureForm(body []byte) {
	const limit = 32768
	if w.inspectForm && len(w.formPrefix) < limit {
		w.formPrefix = append(w.formPrefix, body[:min(len(body), limit-len(w.formPrefix))]...)
	}
}

// writeProviderFailure 为保留的提供方故障恢复预期的状态和质询
func (w *protocolResponse) writeProviderFailure(status int) bool {
	state := w.providerFailure
	if state == nil {
		return false
	}
	if state.failure != nil {
		if errors.Is(state.failure, apperrors.ErrOAuthServiceUnavailable) {
			failure := oauthfault.Describe(state.failure)
			w.replaceFailure(failure.Status, failure.Code, string(failure.Body()))
			return true
		}
		w.replaceFailure(http.StatusInternalServerError, "server_error", `{"error":"server_error","error_description":"internal server error"}`)
		return true
	}

	// 用户资料端点对失效令牌使用专门的响应，调用方据此识别凭据问题
	if w.userinfo && (state.invalidToken || status == http.StatusUnauthorized && state.bearerPresented) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		w.replaceFailure(http.StatusUnauthorized, "invalid_token", `{"error":"invalid_token"}`)
		return true
	}
	if w.userinfo && status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
		w.replaceFailure(http.StatusUnauthorized, "", `{}`)
		return true
	}
	return false
}

// replaceFailure 写入安全的协议体并抑制上游体
func (w *protocolResponse) replaceFailure(status int, code, body string) {
	w.protocolError = code
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.replace(status, []byte(body))
}

// redirectResponse 对验证过的回调位置应用展示和签发方绑定
func (w *protocolResponse) redirectResponse() bool {
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		return false
	}
	query := location.Query()
	if w.formPost != nil && query.Get("error") != "" && matchesProtocolCallback(w.formPost.callback, location) {
		w.replaceFormPost(query)
		return true
	}
	if (query.Get("code") != "" || query.Get("error") != "") && matchesProtocolCallback(w.issuerCallback, location) {
		query.Set("iss", config.Get().URLs.API)
		location.RawQuery = query.Encode()
		w.Header().Set("Location", location.String())
		w.Header().Set("Cache-Control", "no-store")
	}
	return false
}

// replaceFormPost 将验证后的授权错误以浏览器表单的形式呈现
func (w *protocolResponse) replaceFormPost(query url.Values) {
	parameters := url.Values{"error": {query.Get("error")}}
	for _, name := range []string{"error_description", "error_uri", "state"} {
		if value := query.Get(name); value != "" {
			parameters.Set(name, value)
		}
	}
	if w.formPost.issuer != "" {
		parameters.Set("iss", w.formPost.issuer)
	}
	document, err := encodeFormPost(w.formPost.callback.String(), w.formPost.locale, parameters)
	if err != nil {
		w.failure = apperrors.WithContext(err, "oidc.form_post")
		w.replaceFailure(http.StatusInternalServerError, "server_error", `{"error":"server_error"}`)
		return
	}
	document.setHeaders(w.Header().Set)
	w.captureForm(document.body)
	w.replace(http.StatusOK, document.body)
}

// replace 在发送替换主体之前，丢弃上游重定向标头
func (w *protocolResponse) replace(status int, body []byte) {
	w.replaced = true
	w.Header().Del("Location")
	w.Header().Del("Content-Length")
	w.commitHeader(status)
	_, _ = w.ResponseWriter.Write(body)
}

// clearLogoutCookies 在注销操作后，浏览器凭据将失效
func (w *protocolResponse) clearLogoutCookies() {
	if w.logout == nil || !w.logout.committed {
		return
	}
	for _, audience := range []string{"account", "admin"} {
		http.SetCookie(w.ResponseWriter, &http.Cookie{
			Name: auth.CookieName(audience), Path: "/", HttpOnly: true,
			Secure: !config.Get().Development, SameSite: http.SameSiteLaxMode,
			MaxAge: -1, Expires: time.Unix(1, 0),
		})
	}
}
