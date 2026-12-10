package handler

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/xfmt"
)

// TestVerifiedContactOutcomes 仅在有效的联系凭证后揭示可操作的账号结果
func TestVerifiedContactOutcomes(t *testing.T) {
	fixture := newBoundaryFixture(t)
	codes := newCodeGateway(t)

	// 在联系凭证成功之前，暂不提供账号信息
	for index, purpose := range []string{"login", "reset"} {
		t.Run(data.StrConcat("missing ", purpose), func(t *testing.T) {
			browser := newCodeBrowser(t, fixture.app)
			phone := xfmt.Sprintf("+1415555268%d", index)
			proof := deliveredCode(t, browser, codes, phone, purpose)
			saved := proof["code"]
			proof["code"] = "invalid"
			path := data.StrConcat("/auth/", purpose)

			if purpose == "login" {
				path = "/auth/code/login"
			}

			rejected := verificationRequest(t, browser, "en", path, proof, 400)

			if rejected.ErrorKey != "" {
				t.Fatal("invalid contact proof exposed account information")
			}

			proof["code"] = saved
			proof["password"] = "Replacement-contact-secret-2026!"
			missing := verificationRequest(t, browser, "en", path, proof, 404)

			if missing.ErrorKey != "verified_contact_missing" || !strings.Contains(missing.Message, "Create an account") {
				t.Fatal("verified missing contact lost its recovery action")
			}
		})
	}

	t.Run("existing registration", func(t *testing.T) {
		user := codeRecoveryUser(t, "+14155552682", false)
		browser := newCodeBrowser(t, fixture.app)
		proof := deliveredCode(t, browser, codes, *user.Phone, "register")
		proof["password"] = "Registration-secret-2026!"
		result := verificationRequest(t, browser, "en", "/auth/register", proof, 409)

		if result.ErrorKey != "verified_contact_exists" || !strings.Contains(result.Message, "Sign in") {
			t.Fatal("verified existing contact lost its sign-in action")
		}
	})
	t.Run("disabled account", func(t *testing.T) {
		user := codeRecoveryUser(t, "+14155552683", false)

		if _, err := database.E.Exec("UPDATE users SET disabled=true WHERE id=?", user.ID); err != nil {
			t.Fatal(err)
		}

		browser := newCodeBrowser(t, fixture.app)
		proof := deliveredCode(t, browser, codes, *user.Phone, "login")
		result := verificationRequest(t, browser, "zh-CN", "/auth/code/login", proof, 403)

		if result.ErrorKey != "verified_account_disabled" || !strings.Contains(result.Message, "联系管理员") {
			t.Fatal("verified disabled account lost its assistance action")
		}
	})
	t.Run("repeated password correction", func(t *testing.T) { testRepeatedCodePasswordCorrection(t, fixture.app) })
	t.Run("delivery failure categories", func(t *testing.T) { testCodeDeliveryCategories(t, fixture.app) })
}

// testRepeatedCodePasswordCorrection 在多次失败的密码提交中，保留有效的联系证据
func testRepeatedCodePasswordCorrection(t *testing.T, app *fiber.App) {
	browser := newCodeBrowser(t, app)
	proof := auditCode(t, browser, nil, data.StrConcat(security.UID(), "@example.test"), "register")
	proof["password"] = "short"
	proof["display_name"] = "Registration test"

	for range 8 {
		verificationRequest(t, browser, "en", "/auth/register", proof, 400)
	}

	proof["password"] = "Registration-secret-2026!"
	verificationRequest(t, browser, "en", "/auth/register", proof, 200)
}

// testCodeDeliveryCategories 在 HTTP 边界处区分公共策略、配额和提供方失败
func testCodeDeliveryCategories(t *testing.T, app *fiber.App) {
	browser := newCodeBrowser(t, app)

	if _, err := database.E.Exec(
		`UPDATE instance_settings SET value=value||'{"allowed_email_domains":["allowed.test"]}'::jsonb WHERE key='identity'`,
	); err != nil {
		t.Fatal(err)
	}

	blocked := verificationRequest(t, browser, "en", "/auth/code", map[string]any{"identifier": "person@blocked.test", "purpose": "register"}, 400)

	if !strings.Contains(strings.ToLower(blocked.Message), "domain") {
		t.Fatal("email policy rejection became a delivery failure")
	}

	if _, err := database.E.Exec("UPDATE instance_settings SET value=value-'allowed_email_domains' WHERE key='identity'"); err != nil {
		t.Fatal(err)
	}

	verificationRequest(t, browser, "en", "/auth/code", map[string]any{"identifier": "person@example.test", "purpose": "login"}, 503)
	phone := "+14155552684"
	key := testutil.Must(cache.Key("limit:code-destination", security.Digest(phone)))

	if err := cache.R.Set(context.Background(), key, "1", 90*time.Second).Err(); err != nil {
		t.Fatal(err)
	}

	limited := verificationRequest(t, browser, "en", "/auth/code", map[string]any{"identifier": phone, "purpose": "login"}, 429)
	seconds, err := strconv.Atoi(limited.RetryAfter)

	if err != nil || seconds < 1 || seconds > 90 || !strings.Contains(strings.ToLower(limited.ExposeHeaders), "retry-after") {
		t.Fatal("browser quota response lost its readable retry delay", seconds, err)
	}
}
