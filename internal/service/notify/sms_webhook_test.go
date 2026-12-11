package notify

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// TestLogtoSMSWebhook 按网关实际读取的字段检查短信和认证头
func TestLogtoSMSWebhook(t *testing.T) {
	loadMailConfig(t, true)
	const number = "+12025550142"
	settings := policy.Defaults()
	settings.SMSTemplates["en"]["login"] = model.SMSTemplate{Parameters: map[string]string{"provider_pin": "code"}}
	msg, err := NewSMS(settings, "sender", "en", "login", number, map[string]string{"code": "082419"})
	if err != nil {
		t.Fatal(err)
	}
	msg.IP = "192.0.2.1"

	// 网关只读取标准字段，云服务商的参数别名不能影响验证码
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data struct {
			To, Type, IP string
			Payload      struct{ Code string }
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&data); err != nil || data.To != number || data.Type != "SignIn" ||
			data.Payload.Code != "082419" || data.IP != msg.IP || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Error("gateway could not read verification message", err)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"code":200,"msg":"success","data":null}`)
	}))
	defer server.Close()
	status, err := sendWebhookSMS(t.Context(), connector.SMSConfig{Endpoint: server.URL, WebhookFormat: "logto", AuthenticationHeader: "Bearer fixture"}, msg)
	if status != http.StatusOK || err != nil {
		t.Fatal(status, err)
	}

	for purpose, expected := range map[string]string{"register": "Register", "reset": "ForgotPassword", "contact": "Generic"} {
		msg.Purpose = purpose
		raw, err := webhookSMSBody("logto", msg)
		var wire struct{ Type string }
		if err != nil || json.Unmarshal(raw, &wire) != nil || wire.Type != expected {
			t.Fatal(purpose, err)
		}
	}
	msg.Purpose = "security"
	if _, err := webhookSMSBody("logto", msg); !errors.Is(err, apperrors.ErrSMSNotRetryable) {
		t.Fatal("code-only gateway accepted a security notice")
	}
}

// TestSMSWebhookResponse 检查网关的业务拒绝以及只约定 HTTP 状态的服务
func TestSMSWebhookResponse(t *testing.T) {
	for _, tc := range []struct {
		format, body       string
		rejected, terminal bool
	}{
		{"logto", `{"code":1001,"msg":"permission denied","data":null}`, true, true},
		{"logto", `{"code":7001,"msg":"upstream unavailable","data":null}`, true, false},
		{"logto", `{"ok":true}`, false, false},
		{"cerunite", `{"code":1001,"msg":"custom protocol","data":null}`, false, false},
	} {
		reply := httptest.NewRecorder()
		reply.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(reply, tc.body)
		resp := reply.Result()
		status, err := webhookSMSResult(resp, tc.format)
		resp.Body.Close()
		if status != http.StatusOK || errors.Is(err, apperrors.ErrSMSRejected) != tc.rejected ||
			errors.Is(err, apperrors.ErrSMSNotRetryable) != tc.terminal {
			t.Fatalf("wrong %s gateway outcome: %d, %v", tc.format, status, err)
		}
	}
}
