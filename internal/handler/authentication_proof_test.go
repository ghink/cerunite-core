package handler

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
)

// TestAuthenticationProofAuthority 通过真实的浏览器边界验证存储的验证因素和继承的支持
func TestAuthenticationProofAuthority(t *testing.T) {
	fixture := newBoundaryFixture(t)

	for _, scenario := range []string{"display cannot grant MFA", "display cannot withdraw MFA", "legacy proof", "support inheritance"} {
		t.Run(scenario, func(t *testing.T) { verifyProofAuthority(t, fixture.app, scenario) })
	}

	t.Run("legacy challenges", func(t *testing.T) { verifyLegacyChallenges(t, fixture.app) })
}

// verifyProofAuthority 区分显示覆盖与验证因素和支持权限
func verifyProofAuthority(t *testing.T, app *fiber.App, scenario string) {
	t.Helper()
	user, source, browser := reauthenticationBrowser(t, app)
	source.AuthTime = time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Microsecond)
	// 选择独立于存储显示字段的权威凭证
	want := 200

	switch scenario {
	case "display cannot grant MFA":
		source.Proof = model.NewAuthenticationProof(model.FactorPassword)
		source.Method, source.MFA, want = "passkey+totp", true, 403
	case "display cannot withdraw MFA":
		source.Method, source.MFA = "temporary-password+totp-paused", false
	case "legacy proof":
		source.Proof, want = model.AuthenticationProof{}, 401
	case "support inheritance":
		deadline := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Microsecond)
		user.TemporaryPasswordHash, user.TemporaryPasswordExpiresAt = "support-fixture", &deadline
		if _, err := database.E.ID(user.ID).Cols("temporary_password_hash", "temporary_password_expires_at").Update(user); err != nil {
			t.Fatal(err)
		}
		source.SupportStamp, source.ExpiresAt = auth.SupportStamp(user), deadline
	}

	if _, err := database.E.ID(source.ID).Cols("authentication", "method", "mfa", "auth_time", "support_stamp", "expires_at").Update(source); err != nil {
		t.Fatal(err)
	}

	result := browser.request("/admin-auth/elevate", map[string]any{}, want)

	if want != 200 {
		return
	}

	var issued model.Session
	view := result["session"].(map[string]any)

	if found, err := database.E.ID(view["id"]).Get(&issued); err != nil || !found {
		t.Fatal("elevated session missing", err)
	}

	if issued.Proof != source.Proof || !issued.AuthTime.Equal(source.AuthTime) || issued.SupportStamp != source.SupportStamp {
		t.Fatal("recent elevation replaced the original factor or support snapshot")
	}

	if source.SupportStamp != "" && issued.ExpiresAt.After(source.ExpiresAt) {
		t.Fatal("elevation extended the support deadline")
	}

	if scenario == "display cannot withdraw MFA" {
		verifyFreshPasskeyRequired(t, user, source)
	}
}

// verifyFreshPasskeyRequired 防止新的主凭证借用继承的验证
func verifyFreshPasskeyRequired(t *testing.T, user *model.User, source *model.Session) {
	t.Helper()
	app := testutil.App()
	app.Post("/elevate", browsertransport.AdminAudience, func(c fiber.Ctx) error {
		browsertransport.BindAuthority(c, source, user)
		_, _, _, err := auth.ReplaceBrowserSession(c.Context(), browsertransport.Authentication(c), user, auth.AuthenticationEvidence{Proof: source.Proof}, nil)
		return auth.SessionFailure(err, apperrors.ErrAuthenticationRequired, "handler.verify_fresh_passkey_required")
	})
	response, err := app.Test(httptest.NewRequest("POST", "/elevate", nil))

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()

	if response.StatusCode != 401 {
		t.Fatal("fresh passkey issuance borrowed earlier verification", response.StatusCode)
	}
}

// verifyLegacyChallenges 在消耗一个验证因素或更换密码之前，会拒绝缓存的仅显示状态
func verifyLegacyChallenges(t *testing.T, app *fiber.App) {
	t.Helper()
	user, _, browser := reauthenticationBrowser(t, app)

	for _, pending := range []struct{ namespace, path string }{{"mfa", "/auth/mfa"}, {"password-change", "/auth/password/complete"}} {
		id := security.Token()
		legacy := map[string]any{"UserID": user.ID, "Audience": "account", "Method": "password+totp", "MFA": true, "Stamp": auth.AuthStamp(user)}

		if err := cache.Put(context.Background(), pending.namespace, id, legacy, time.Minute); err != nil {
			t.Fatal(err)
		}

		browser.request(pending.path, map[string]any{"challenge_id": id, "code": "invalid", "password": "Replacement-password-2026!"}, 400)
	}
}
