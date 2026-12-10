package oidc

import (
	"bytes"
	"net/http"
	"net/url"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"golang.org/x/net/html"
)

// safeProtocolError 提取允许的公共协议错误类别
func safeProtocolError(value string) string {
	switch value {
	case "authorization_pending", "slow_down", "expired_token", "invalid_request",
		"unauthorized_client", "access_denied", "unsupported_response_type", "invalid_scope",
		"server_error", "temporarily_unavailable", "interaction_required", "login_required",
		"account_selection_required", "consent_required", "invalid_request_uri", "invalid_request_object",
		"request_not_supported", "request_uri_not_supported", "registration_not_supported", "invalid_grant",
		"invalid_client", "invalid_token", "unsupported_grant_type":
		return value
	default:
		return "protocol_error"
	}
}

// failureReason 为审计目的对失败的协议响应进行分类
func (w *protocolResponse) failureReason() string {
	if w.protocolError != "" {
		return safeProtocolError(w.protocolError)
	}
	if location, e := url.Parse(w.Header().Get("Location")); e == nil {
		if code := location.Query().Get("error"); code != "" {
			return safeProtocolError(code)
		}
		if fragment, e := url.ParseQuery(location.Fragment); e == nil && fragment.Get("error") != "" {
			return safeProtocolError(fragment.Get("error"))
		}
	}

	// 仅检查有界授权表单中隐藏的错误字段
	if w.inspectForm {
		z := html.NewTokenizer(bytes.NewReader(w.formPrefix))
		for {
			kind := z.Next()
			if kind == html.ErrorToken {
				break
			}
			if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
				continue
			}
			tag := z.Token()
			if tag.Data != "input" {
				continue
			}

			name, value, inputType := "", "", ""
			for _, attr := range tag.Attr {
				switch attr.Key {
				case "name":
					name = attr.Val
				case "value":
					value = attr.Val
				case "type":
					inputType = attr.Val
				}
			}
			if name == "error" && strings.EqualFold(inputType, "hidden") && value != "" {
				return safeProtocolError(value)
			}
		}
	}

	if w.status >= 400 {
		return "http_error"
	}
	return ""
}

// auditProtocol 记录没有凭据的协议请求结果
func (s *Storage) auditProtocol(r *http.Request, w *protocolResponse) {
	reason := w.failureReason()
	clear(w.formPrefix)
	w.formPrefix = nil
	if reason == "" || w.suppressAudit {
		return
	}
	if !auditProtocolEndpoint(r.URL.Path) || w.status == http.StatusNotFound || w.status == http.StatusMethodNotAllowed {
		return
	}

	// 将拒绝审计与已验证的客户端和浏览器权限绑定
	clientID := ""
	if snapshot := protocolState(r.Context()).client; snapshot != nil {
		clientID = snapshot.ID
	}
	if clientID == "" && r.URL.Path == "/authorize" {
		id := r.URL.Query().Get("client_id")
		if id == "" {
			id = r.Form.Get("client_id")
		}
		if client, e := s.GetClientByClientID(r.Context(), id); e == nil {
			clientID = client.GetID()
		}
	}

	actor := ""
	if b := browser(r.Context()); b.User != nil {
		actor = b.User.UID
	}
	if actor == "" && clientID == "" {
		return
	}
	record := repository.AuditRecord(r.Context(), actor, "", auditevent.OIDCRejected, clientAddress(r))
	record.ClientID = clientID
	record.Outcome = "failure"
	record.Details = map[string]any{"error": reason, "http_status": w.status, "endpoint": r.URL.Path}
	if w.status == http.StatusTooManyRequests {
		record.Event = auditevent.SecurityRateLimited
	}
	repository.AuditFailure(r.Context(), record, r.URL.Path)
}

// auditProtocolEndpoint 识别符合拒绝审计记录的协议操作
func auditProtocolEndpoint(path string) bool {
	switch path {
	case "/device_authorization", "/authorize", "/authorize/callback", "/oauth/token", "/userinfo", "/oauth/introspect", "/revoke", "/end_session":
		return true
	}
	return false
}
