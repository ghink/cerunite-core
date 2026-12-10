package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// failureEnvelope 捕获渲染失败时的公共字段
type failureEnvelope struct {
	Code      int    `json:"code"`
	Message   string `json:"msg"`
	ErrorCode string `json:"error_code"`
	ErrorKey  string `json:"error_key"`
}

// renderedFailure 发送一个请求，该请求的处理程序失败，并返回状态和解码后的信封
func renderedFailure(t *testing.T, path, locale string, failure error) (int, failureEnvelope, string) {
	t.Helper()
	app := fiber.New(fiber.Config{ErrorHandler: renderError})
	app.Use(negotiateLocale)

	if failure != nil {
		app.Post(path, func(fiber.Ctx) error { return failure })
	}

	request := httptest.NewRequest("POST", path, nil)
	request.Header.Set("Accept-Language", locale)
	response, err := app.Test(request)

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)

	if err != nil {
		t.Fatal(err)
	}

	var body failureEnvelope
	_ = json.Unmarshal(raw, &body)
	return response.StatusCode, body, string(raw)
}

// TestInterfaceRecoveryKeys 通过包装的失败来验证稳定的恢复提示
func TestInterfaceRecoveryKeys(t *testing.T) {
	for _, tc := range []struct {
		fault *apperrors.Fault
		key   string
	}{
		{apperrors.ErrRecentAuthenticationRequired, "reauthentication_required"},
		{apperrors.ErrRecentMFARequired, "reauthentication_required"},
		{apperrors.ErrUsernameAuthenticationRequired, "reauthentication_required"},
		{apperrors.ErrPasskeyReauthenticationRequired, "passkey_reauthentication_required"},
		{apperrors.ErrContactReauthenticationRequired, "contact_reauthentication_required"},
		{apperrors.ErrSettingsChanged, "settings_changed"},
		{apperrors.ErrAuthenticationRequired, "authentication_required"},
		{apperrors.ErrAccountSessionExpired, "authentication_required"},
		{apperrors.ErrAdministratorSessionExpired, "authentication_required"},
		{apperrors.ErrAuthenticationDenied, ""},
		{apperrors.ErrAccessForbidden, ""},
	} {
		_, body, _ := renderedFailure(t, "/api/v1/example", "en", apperrors.WithContext(tc.fault, "test.recovery"))

		if body.ErrorKey != tc.key || body.ErrorCode != tc.fault.Code() {
			t.Fatalf("fault %s rendered key %q and code %q", tc.fault.Code(), body.ErrorKey, body.ErrorCode)
		}
	}
}

// TestFailureBoundary 验证状态保留情况以及上游消息的脱敏处理
func TestFailureBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fault  *apperrors.Fault
		status int
		path   string
		text   string
	}{
		{"authentication", apperrors.ErrAuthenticationDenied, 401, "/api/v1/example", "身份验证失败"},
		{"csrf", apperrors.ErrCSRFInvalid, 403, "/api/v1/example", "请求验证已失效"},
		{"missing", apperrors.ErrUserNotFound, 404, "/api/v1/example", "用户不存在"},
		{"internal", apperrors.ErrConfigurationEncryption, 500, "/api/v1/example", "服务内部错误"},
		{"unavailable", apperrors.ErrConnectorCredentialsUnavailable, 503, "/api/v1/example", "连接器"},
		{"management", apperrors.ErrAuthenticationDenied, 401, "/management/token", "invalid_client"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failure := apperrors.WithCause(tc.fault, errors.New("private upstream credential"))
			status, _, raw := renderedFailure(t, tc.path, "zh-CN", failure)

			if status != tc.status || !strings.Contains(raw, tc.text) || strings.Contains(raw, "private") {
				t.Fatalf("failure boundary: status=%d body=%s", status, raw)
			}
		})
	}
}

// TestEveryFaultRendersItsStableCode 验证每个已声明错误的状态、代码和转换
func TestEveryFaultRendersItsStableCode(t *testing.T) {
	for _, fault := range apperrors.Faults() {
		for _, locale := range []string{"en", "zh-CN"} {
			status, body, raw := renderedFailure(t, "/api/v1/example", locale, apperrors.WithContext(fault, "test.render"))
			code, key := fault.Code(), fault.Code()

			if !fault.Public() {
				code, key = internalFailureCode, internalFailureCode
			}

			if status != httpfault.Status(fault.Kind()) || body.Code != status || body.ErrorCode != code {
				t.Fatalf("fault %s rendered status %d with %s", fault.Code(), status, raw)
			}

			if text, found := i18n.Translation(locale, key); !found || body.Message != text || body.Message == fault.Error() {
				t.Fatalf("fault %s rendered an untranslated %s message %q", fault.Code(), locale, body.Message)
			}

			if !fault.Public() && strings.Contains(raw, data.StrConcat(`"`, fault.Code(), `"`)) {
				t.Fatalf("internal fault %s was disclosed", fault.Code())
			}
		}
	}
}

// TestUnclassifiedFailuresRenderGenericCodes 验证框架和外部错误，从不暴露其文本信息
func TestUnclassifiedFailuresRenderGenericCodes(t *testing.T) {
	status, body, raw := renderedFailure(t, "/api/v1/example", "en", errors.New("private driver detail"))

	if status != 500 || body.ErrorCode != internalFailureCode || strings.Contains(raw, "private") {
		t.Fatalf("foreign failure rendered status %d with %s", status, raw)
	}

	status, body, _ = renderedFailure(t, "/api/v1/absent", "en", nil)

	if status != 404 || body.ErrorCode != "http_404" || body.Message != i18n.Error("en", "http_404") {
		t.Fatalf("unmatched route rendered status %d code %q message %q", status, body.ErrorCode, body.Message)
	}

	status, body, _ = renderedFailure(t, "/api/v1/example", "zh-CN", fiber.NewError(418, "teapot"))

	if status != 418 || body.ErrorCode != "http_418" || body.Message != "teapot" {
		t.Fatalf("untranslated protocol status rendered %d code %q message %q", status, body.ErrorCode, body.Message)
	}
}
