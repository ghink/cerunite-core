package handler

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// nativeFailureCase 将公共恢复密钥与其应用错误和 HTTP 状态关联起来
type nativeFailureCase struct {
	fault  *apperrors.Fault
	key    string
	status int
}

// nativeFailureCases 独立于生产查找，列出恢复契约
func nativeFailureCases() []nativeFailureCase {
	return []nativeFailureCase{
		{apperrors.ErrNativeLoginExpired, "native_login_expired", 400},
		{apperrors.ErrNativePlatformLoginRejected, "native_platform_login_rejected", 400},
		{apperrors.ErrNativeInteractionChanged, "native_interaction_changed", 409},
		{apperrors.ErrRequestInvalid, "request_invalid", 400},
		{apperrors.ErrAccessForbidden, "access_forbidden", 403},
		{apperrors.ErrRequestRateLimited, "rate_limited", 429},
		{apperrors.ErrPlatformUnavailable, "platform_unavailable", 503},
		{apperrors.ErrServiceUnavailable, "service_unavailable", 503},
		{apperrors.ErrContactIdentifierInvalid, "contact_identifier_invalid", 400},
		{apperrors.ErrAuthenticationVerification, "authentication_verification", 400},
		{apperrors.ErrVerificationDeliveryLimited, "verification_delivery_limited", 429},
		{apperrors.ErrAccountSecuritySetupRequired, "account_security_setup_required", 403},
		{apperrors.ErrApplicationRegistrationUnavailable, "application_registration_unavailable", 403},
		{apperrors.ErrAssociationAccountChanged, "association_account_changed", 409},
		{apperrors.ErrAssociationAccountExists, "association_account_exists", 409},
		{apperrors.ErrContactRegistrationUnavailable, "contact_registration_unavailable", 403},
		{apperrors.ErrPlatformIdentityLinked, "platform_identity_linked", 409},
	}
}

// TestNativeFailureBoundary 在不泄露封装的诊断信息的情况下，保留安全的恢复密钥
func TestNativeFailureBoundary(t *testing.T) {
	cases := append(nativeFailureCases(), nativeFailureCase{apperrors.ErrConfigurationEncryption, "", 500},
		nativeFailureCase{apperrors.ErrDatabaseUnavailable, "service_unavailable", 503})

	for _, tc := range cases {
		t.Run(tc.fault.Error(), func(t *testing.T) {
			app := fiber.New(fiber.Config{ErrorHandler: renderError})
			app.Post("/native/v1/result", func(c fiber.Ctx) error {
				return apperrors.WithContext(apperrors.WithCause(tc.fault, errors.New("PRIVATE cause")), "native.result")
			})
			response, err := app.Test(httptest.NewRequest("POST", "/native/v1/result", nil))

			if err != nil {
				t.Fatal(err)
			}

			defer response.Body.Close()
			raw, err := io.ReadAll(response.Body)

			if err != nil {
				t.Fatal(err)
			}

			var body struct {
				Code     int    `json:"code"`
				ErrorKey string `json:"error_key"`
			}

			if json.Unmarshal(raw, &body) != nil || response.StatusCode != tc.status || body.Code != tc.status || body.ErrorKey != tc.key {
				t.Fatal("native recovery envelope did not preserve the known category")
			}

			if strings.Contains(string(raw), "PRIVATE") {
				t.Fatal("native envelope exposed a diagnostic cause")
			}
		})
	}
}

// nativeFailureApp 将生产失败边界暴露给独立的公共软件开发工具包流程
func nativeFailureApp() *fiber.App {
	app := fiber.New(fiber.Config{ErrorHandler: renderError})
	app.Post("/native/v1/login", func(c fiber.Ctx) error {
		var input struct {
			PlatformCode string `json:"platform_code"`
		}

		if json.Unmarshal(c.Body(), &input) != nil {
			return apperrors.ErrRequestInvalid
		}

		for _, tc := range nativeFailureCases() {
			if input.PlatformCode == tc.key {
				if tc.status == 429 {
					c.Set("Retry-After", "9")
				}

				return apperrors.WithCause(tc.fault, errors.New("PRIVATE issuer cause"))
			}
		}

		return apperrors.ErrRequestInvalid
	})
	return app
}

// TestNativeFailureSDKConformance 通过公共的 Go SDK 传输层，验证每一个本地的恢复密钥
func TestNativeFailureSDKConformance(t *testing.T) {
	server := browserSDKBridge(t, nativeFailureApp())
	sdk, err := filepath.Abs("../../../cerunite-sdk-go")

	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "test", "-race", "-count=1", "-v", "./tests", "-run", "^TestNativeFailureConformance$")
	command.Dir = sdk
	command.Env = append(os.Environ(), data.StrConcat("CERUNITE_TEST_NATIVE_ERROR_BASE_URL=", server.URL))
	output, err := command.CombinedOutput()
	t.Logf("%s", output)

	if err != nil {
		t.Fatal("public native failure conformance failed", err)
	}
}
