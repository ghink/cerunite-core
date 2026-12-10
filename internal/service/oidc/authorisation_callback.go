package oidc

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// AuthorisationResponseIssuer 在回调中返回客户端标识符所需的签发方信息
func AuthorisationResponseIssuer(clientID string) string {
	if strings.HasPrefix(strings.ToLower(clientID), "https://") {
		return config.Get().URLs.API
	}
	return ""
}

// callbackRequestID 只从 URL 中读取唯一的请求标识符，忽略合并后的表单参数
func callbackRequestID(r *http.Request) (string, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrAuthorisationCallbackInvalid, err), "oidc.callback.query")
	}
	if len(values["id"]) != 1 || values.Get("id") == "" {
		return "", apperrors.WithContext(apperrors.ErrAuthorisationCallbackInvalid, "oidc.callback.query")
	}
	return values.Get("id"), nil
}

// boundToBrowser 独立于传输层参数解析，完成浏览器权限验证
func (r *Request) boundToBrowser(b browserContext) bool {
	return r != nil && r.NativeConnectionID == "" && r.Done() && b.Binding != "" &&
		security.Equal(r.Binding, b.Binding) && b.User != nil && r.Subject == b.User.UID
}

// authorisationCallback 仅发起经过验证的、具有相应浏览器绑定和当前回调的请求
func authorisationCallback(w *protocolResponse, r *http.Request, b browserContext, locale string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	id, err := callbackRequestID(r)
	if err != nil {
		writeCallbackFailure(w, apperrors.ErrAuthorisationCallbackInvalid, err)
		return
	}
	request, err := S.Request(r.Context(), id)
	if err != nil || !request.boundToBrowser(b) {
		writeCallbackFailure(w, apperrors.ErrAuthorisationCallbackInvalid, err)
		return
	}
	client, err := S.GetClientByClientID(r.Context(), request.Auth.ClientID)

	// 使用客户端登记的回调规则核对请求地址，通过后才允许继续授权
	if err != nil || !registeredRedirect(client.(*Client), request.Auth.RedirectURI) {
		writeCallbackFailure(w, apperrors.ErrApplicationCallbackRemoved, err)
		return
	}
	protocolState(r.Context()).client.ID = request.Auth.ClientID

	if preferred := i18n.PreferredLocales(request.Auth.UILocales.String()); preferred != "" {
		locale = preferred
	}
	writeAuthorisationCodeResponse(w, r, request, locale)
}

// writeAuthorisationCodeResponse 向已验证的依赖方返回一个代码或分类的 OAuth 失败信息
func writeAuthorisationCodeResponse(w *protocolResponse, r *http.Request, request *Request, locale string) {
	ctx := op.ContextWithIssuer(r.Context(), config.Get().URLs.API)
	response, err := op.BuildAuthResponseCodeResponsePayload(ctx, request, Provider)
	parameters := url.Values{}
	if request.Auth.State != "" {
		parameters.Set("state", request.Auth.State)
	}
	if issuer := AuthorisationResponseIssuer(request.Auth.ClientID); issuer != "" {
		parameters.Set("iss", issuer)
	}

	// 返回已颁发的代码或依赖方可以采取的操作
	if err != nil {
		w.protocolError = callbackCodeError(w, err)
		parameters.Set("error", w.protocolError)
		if w.protocolError == string(protocol.InteractionRequired) {
			parameters.Set("error_description", "start a new authorisation request")
		}
	} else {
		parameters.Set("code", response.Code)
		if response.SessionState != "" {
			parameters.Set("session_state", response.SessionState)
		}
	}
	writeRegisteredCallback(w, r, request, locale, parameters)
}

// callbackCodeError 选择公共回调错误并保留基础设施诊断信息
func callbackCodeError(w *protocolResponse, err error) string {
	if errors.Is(err, apperrors.ErrInteractionConsumed) {
		return string(protocol.InteractionRequired)
	}
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, apperrors.ErrInteractionIncomplete) || errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
		return string(protocol.InvalidRequest)
	}
	retainProtocolFailure(w, err, "oidc.callback.code")
	return string(protocol.ServerError)
}

// writeRegisteredCallback 在选定的浏览器模式下发送响应参数
func writeRegisteredCallback(w *protocolResponse, r *http.Request, request *Request, locale string, parameters url.Values) {
	if request.Auth.ResponseMode == protocol.ResponseModeFormPost {
		body, err := RenderFormPost(request.Auth.RedirectURI, locale, parameters, w.Header().Set)
		if err != nil {
			retainProtocolFailure(w, err, "oidc.form_post")
			rejectProtocol(w, apperrors.ErrInternal)
			return
		}
		_, _ = w.Write(body)
		return
	}

	location, err := redirect.ResponseLocation(request.Auth.RedirectURI, parameters)
	if err != nil {
		writeCallbackFailure(w, apperrors.ErrApplicationCallbackRemoved, err)
		return
	}
	http.Redirect(w, r, location, http.StatusFound)
}

// writeCallbackFailure 在保持存储中断和安全诊断原因的同时，对回调 API 失败进行结构化处理
func writeCallbackFailure(w http.ResponseWriter, fault *apperrors.Fault, cause error) {
	terminal := cause == nil || errors.Is(cause, sql.ErrNoRows) || errors.Is(cause, fault) ||
		errors.Is(cause, apperrors.ErrDynamicClientUnavailable)
	var protocolError *protocol.Error
	if errors.As(cause, &protocolError) && protocolError.ErrorType == protocol.InvalidClient {
		terminal = true
	}
	if !terminal {
		fault = apperrors.ErrServiceUnavailable
	}

	var failure error = fault
	if cause != nil {
		failure = apperrors.WithCause(fault, cause)
	}
	failure = apperrors.WithContext(failure, "oidc.callback.response")
	if capture, ok := w.(*protocolResponse); ok && capture.failure == nil {
		capture.failure = failure
	}
	rejectProtocol(w, failure)
}
