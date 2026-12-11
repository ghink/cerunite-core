package handler

import (
	"context"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
)

// TestContactRecoveryDuringPasswordLock 在真实密码尝试失败之后，保持代码登录和重置功能可用
func TestContactRecoveryDuringPasswordLock(t *testing.T) {
	fixture := newBoundaryFixture(t)
	codes := newCodeGateway(t)

	// 清除测试网关的显式路由，通过渠道优先级完成真实的短信登录和密码恢复
	testutil.ChangeIdentitySettings(t, database.E, func(p *policy.Settings) {
		p.LockoutAttempts, p.LockoutMinutes = 3, 15
		p.MessagePriority.SMS = []string{p.MessageRoutes.SMS["default"]}
		p.MessageRoutes.SMS = nil
	})

	t.Run("phone only", func(t *testing.T) { testCodeRecovery(t, fixture.app, codes, "+14155552674", false) })
	t.Run("all identifiers", func(t *testing.T) { testCodeRecovery(t, fixture.app, codes, "+14155552675", true) })
	t.Run("email link resets all identifiers", func(t *testing.T) { testLinkRecoveryIdentifiers(t, fixture.app) })
}

// testCodeRecovery 通过登录和更换密码来验证传递的短信凭证
func testCodeRecovery(t *testing.T, app *fiber.App, codes <-chan string, phone string, aliases bool) {
	user := codeRecoveryUser(t, phone, aliases)
	browser := newCodeBrowser(t, app)

	for _, identifier := range []*string{user.Phone, user.Email, user.Username} {
		if identifier == nil {
			continue
		}

		for range 3 {
			verificationRequest(t, browser, "en", "/auth/login", map[string]any{"identifier": *identifier, "password": "incorrect-password"}, 400)
		}
	}

	assertCodePasswordLocks(t, user, true)
	verificationRequest(t, browser, "en", "/auth/login", map[string]any{"identifier": phone, "password": "Original-password-2026!"}, 429)
	proof := deliveredCode(t, browser, codes, phone, "login")
	verificationRequest(t, browser, "en", "/auth/code/login", proof, 200)
	assertCodePasswordLocks(t, user, true)
	clearDeliveryCooldown(t, phone)
	proof = deliveredCode(t, browser, codes, phone, "reset")
	proof["password"] = "Original-password-2026!"
	verificationRequest(t, browser, "en", "/auth/reset", proof, 400)
	proof["password"] = "Replacement-contact-secret-2026!"
	verificationRequest(t, browser, "en", "/auth/reset", proof, 200)
	assertCodePasswordLocks(t, user, false)
	var sessions int

	if err := database.E.DB().QueryRow("SELECT count(*) FROM sessions WHERE user_id=$1", user.ID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatal("contact recovery retained earlier sessions", sessions, err)
	}

	for _, identifier := range []*string{user.Phone, user.Email, user.Username} {
		if identifier != nil {
			verificationRequest(t, browser, "en", "/auth/login", map[string]any{"identifier": *identifier, "password": "Replacement-contact-secret-2026!"}, 200)
		}
	}
}

// testLinkRecoveryIdentifiers 验证等同于的电子邮件链接路径，清除所有当前的密码标识符
func testLinkRecoveryIdentifiers(t *testing.T, app *fiber.App) {
	user := codeRecoveryUser(t, "+14155552676", true)

	for _, identifier := range []*string{user.Phone, user.Email, user.Username} {
		for range 3 {
			if err := policy.Failure(context.Background(), *identifier); err != nil {
				t.Fatal(err)
			}
		}
	}

	assertCodePasswordLocks(t, user, true)
	raw := security.Token()
	link := &auth.OneTimeLink{
		Hash:      security.Digest(raw),
		Purpose:   "reset",
		Email:     *user.Email,
		UserID:    &user.ID,
		Stamp:     auth.AuthStamp(user),
		ExpiresAt: time.Now().Add(time.Minute),
		CreatedAt: time.Now(),
	}

	if _, err := database.E.Insert(link); err != nil {
		t.Fatal(err)
	}

	completion := map[string]any{"token": raw, "password": "Original-password-2026!"}
	verificationRequest(t, newCodeBrowser(t, app), "en", "/auth/link/complete", completion, 400)
	completion["password"] = "Replacement-contact-secret-2026!"
	result := verificationRequest(t, newCodeBrowser(t, app), "en", "/auth/link/complete", completion, 200)

	// 重置链接会报告替换后的密码，并且不会建立会话
	if len(result.Data) != 1 || result.Data["password_reset"] != true {
		t.Fatal("reset link completion returned an unexpected result", len(result.Data))
	}

	assertCodePasswordLocks(t, user, false)
}
