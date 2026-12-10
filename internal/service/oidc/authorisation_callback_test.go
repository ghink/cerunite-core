package oidc

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// TestCallbackIdentifierUsesOnlyQuery 忽略表单状态，并拒绝模糊或格式错误的查询标识符
func TestCallbackIdentifierUsesOnlyQuery(t *testing.T) {
	for _, tc := range []struct{ name, query, want string }{
		{"valid", "id=checked", "checked"},
		{"encoded", "id=checked%2D", "checked-"},
		{"unrelated_field", "id=checked&state=ignored", "checked"},
		{"duplicate", "id=checked&id=substitute", ""},
		{"missing", "state=ignored", ""},
		{"empty", "id=", ""},
		{"invalid_escape", "id=checked&other=%ZZ", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest("GET", data.StrConcat("https://issuer.example/authorize/callback?", tc.query), strings.NewReader("id=body-substitute"))
			request.Form = url.Values{"id": {"form-substitute"}}
			request.PostForm = url.Values{"id": {"body-substitute"}}
			id, err := callbackRequestID(request)

			if id != tc.want || (tc.want == "") != (err != nil) || err != nil && !errors.Is(err, apperrors.ErrAuthorisationCallbackInvalid) {
				t.Fatal("callback identifier did not follow the URL query contract", id, err)
			}

			if request.Form.Get("id") != "form-substitute" || request.PostForm.Get("id") != "body-substitute" {
				t.Fatal("callback validation mutated merged form state")
			}
		})
	}
}

// TestCallbackRejectionWithoutCause 保留无效回调的客户端状态
func TestCallbackRejectionWithoutCause(t *testing.T) {
	response := httptest.NewRecorder()
	capture := &protocolResponse{ResponseWriter: response}
	writeCallbackFailure(capture, apperrors.ErrAuthorisationCallbackInvalid, nil)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), `"error":"invalid_request"`) {
		t.Fatal("callback rejection did not produce an invalid request response", response.Code)
	}
	if !errors.Is(capture.failure, apperrors.ErrAuthorisationCallbackInvalid) {
		t.Fatal("callback rejection lost its application fault")
	}
}

// TestAuthorisationParameters 检查查询和表单输入中的单值字段
func TestAuthorisationParameters(t *testing.T) {
	for _, tc := range []struct {
		query, body string
		valid       bool
	}{
		{"state=one", "nonce=two", true},
		{"state=one&state=two", "", false},
		{"nonce=one", "nonce=two", false},
		{"scope=openid", "scope=profile", false},
		{"resource=one&resource=two", "", true},
	} {
		method := http.MethodGet
		if tc.body != "" {
			method = http.MethodPost
		}

		req := httptest.NewRequest(method, data.StrConcat("/authorize?", tc.query), strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		params, ok := authorisationParameters(w, req)
		if ok != tc.valid || ok != (params != nil) {
			t.Fatal("unexpected authorisation parameter result", ok)
		}

		if !ok && (w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_request")) {
			t.Fatal("ambiguous authorisation parameters lost their protocol classification")
		}
	}
}
