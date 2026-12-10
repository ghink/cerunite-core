package handler

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// passwordlessCode 匹配传递消息中的六位代码
var passwordlessCode = regexp.MustCompile(`\b\d{6}\b`)

// passwordlessUser 创建一个没有密码的账号，并创建一个超出最近窗口的账号会话
func passwordlessUser(t *testing.T, app *fiber.App) (*model.User, *model.Session, *credentialBrowser) {
	t.Helper()
	email := data.StrConcat(security.UID(), "@example.test")
	user := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email}
	raw := security.Token()
	session := &model.Session{
		ID: security.Token(), UserID: user.ID, TokenHash: security.Digest(raw), CSRF: security.Token(), Audience: "account",
		Method: "email_code", Proof: model.NewAuthenticationProof(model.FactorEmailCode),
		AuthTime: time.Now().Add(-time.Hour), ExpiresAt: time.Now().Add(time.Hour),
	}

	for _, item := range []any{user, session} {
		if _, err := database.E.Insert(item); err != nil {
			t.Fatal(err)
		}
	}

	t.Cleanup(func() { database.E.ID(user.ID).Delete(new(model.User)) })
	cookies := map[string]*http.Cookie{
		auth.CookieName("account"): {Name: auth.CookieName("account"), Value: raw},
		auth.CookieName("browser"): {Name: auth.CookieName("browser"), Value: security.Token()},
	}
	return user, session, &credentialBrowser{t: t, app: app, csrf: session.CSRF, cookies: cookies}
}

// storedSession 读取当前测试数据会话的状态
func storedSession(t *testing.T, id string) model.Session {
	t.Helper()
	var stored model.Session

	if found, err := database.E.ID(id).Get(&stored); err != nil || !found {
		t.Fatal("fixture session is missing", err)
	}

	return stored
}

// TestPasswordlessAccountConfirmsContactAndSetsPassword 验证交付代码的续订和首次密码设置
func TestPasswordlessAccountConfirmsContactAndSetsPassword(t *testing.T) {
	base := newBoundaryFixture(t)
	_, inbox := factorNoticeSMTP(t)
	user, session, browser := passwordlessUser(t, base.app)

	// 公共账号视图会报告丢失的密码，受保护的更改需要最近的权限
	view := verificationRequest(t, browser, "en", "/auth/reauth", map[string]any{"password": "anything"}, 403)

	if view.Message != i18n.Error("en", apperrors.ErrContactReauthenticationRequired.Code()) {
		t.Fatal("password renewal did not direct the account to contact confirmation")
	}

	blocked := verificationRequest(t, browser, "en", "/account/password", map[string]any{"password": "First-password-2026!"}, 403)

	if blocked.ErrorKey != "reauthentication_required" {
		t.Fatal("first password was accepted without recent authentication")
	}

	// 提供的代码会重新建立与联系人的会话，并会被持续使用
	issued := verificationRequest(t, browser, "en", "/auth/reauth/code", map[string]any{}, 200)
	code := passwordlessCode.FindString(receiveMail(t, inbox))
	proof := map[string]any{"challenge_id": issued.Data["challenge_id"], "contact_code": code}

	if issued.Data["channel"] != "email" || code == "" {
		t.Fatal("confirmation code was not delivered to the account email")
	}

	verificationRequest(t, browser, "en", "/auth/reauth", proof, 200)
	renewed := storedSession(t, session.ID)

	if !auth.Recent(&renewed) || renewed.Proof.Primary != model.FactorEmailCode || renewed.Proof.HasMFA() {
		t.Fatal("contact confirmation did not renew the session with its own evidence")
	}

	verificationRequest(t, browser, "en", "/auth/reauth", proof, 400)

	// 第一个密码不需要当前密码，并且撤销了之前的权限
	verificationRequest(t, browser, "en", "/account/password", map[string]any{"password": "First-password-2026!"}, 200)
	var stored model.User

	if found, err := database.E.ID(user.ID).Get(&stored); err != nil || !found || !security.VerifyPassword(stored.PasswordHash, "First-password-2026!") {
		t.Fatal("first password was not stored", err)
	}

	if !stored.Public().HasPassword || user.Public().HasPassword {
		t.Fatal("public account view misreports the password state")
	}

	if count, err := database.E.Where("user_id = ?", user.ID).Count(new(model.Session)); err != nil || count != 0 {
		t.Fatal("first password retained earlier sessions", err)
	}
}

// receiveMail 等待由本地投递测试数据捕获的一条消息
func receiveMail(t *testing.T, inbox <-chan string) string {
	t.Helper()

	select {
	case message := <-inbox:
		return message
	case <-time.After(5 * time.Second):
		t.Fatal("confirmation message was not delivered")
		return ""
	}
}

// TestContactConfirmationRejectsForeignEvidence 验证只有账号当前联系人才会续订权限
func TestContactConfirmationRejectsForeignEvidence(t *testing.T) {
	base := newBoundaryFixture(t)
	user, session, browser := passwordlessUser(t, base.app)
	before := storedSession(t, session.ID)

	// 针对另一个地址、另一个目的或另一个账号的质询无法续签会话
	foreign := auditCode(t, browser, user, data.StrConcat(security.UID(), "@example.test"), "reauth")
	purpose := auditCode(t, browser, user, *user.Email, "login")
	stranger := auditCode(t, browser, nil, *user.Email, "reauth")

	for name, issued := range map[string]map[string]any{"foreign contact": foreign, "sign-in purpose": purpose, "unbound account": stranger} {
		payload := map[string]any{"challenge_id": issued["challenge_id"], "contact_code": issued["code"]}
		verificationRequest(t, browser, "en", "/auth/reauth", payload, 400)

		if after := storedSession(t, session.ID); !after.AuthTime.Equal(before.AuthTime) || after.Proof != before.Proof {
			t.Fatal("rejected evidence renewed the session:", name)
		}
	}

	// 错误的代码会保留质询，直到有正确的尝试
	valid := auditCode(t, browser, user, *user.Email, "reauth")
	id := valid["challenge_id"].(string)
	verificationRequest(t, browser, "en", "/auth/reauth", map[string]any{"challenge_id": id, "contact_code": "654321"}, 400)
	verificationRequest(t, browser, "en", "/auth/reauth", map[string]any{"challenge_id": id, "contact_code": valid["code"]}, 200)
	var consumed auth.CodeChallenge

	if err := cache.Get(context.Background(), "code", id, &consumed); !errors.Is(err, apperrors.ErrRecordNotFound) {
		t.Fatal("successful confirmation retained its evidence", err)
	}
}

// TestContactConfirmationRequiresPasswordlessAccount 验证具有密码的账号是否定期更新密码
func TestContactConfirmationRequiresPasswordlessAccount(t *testing.T) {
	base := newBoundaryFixture(t)
	user, browser := auditSignedInUser(t, base.app)
	rejected := verificationRequest(t, browser, "zh-CN", "/auth/reauth/code", map[string]any{}, 400)

	if rejected.Message != i18n.Error("zh-CN", apperrors.ErrContactReauthenticationUnavailable.Code()) {
		t.Fatal("password account received an untranslated or different refusal")
	}

	issued := auditCode(t, browser, user, *user.Email, "reauth")
	payload := map[string]any{"challenge_id": issued["challenge_id"], "contact_code": issued["code"]}
	verificationRequest(t, browser, "en", "/auth/reauth", payload, 400)

	// 已设置密码的账号必须输入当前密码
	verificationRequest(t, browser, "en", "/account/password", map[string]any{"password": "Replacement-password-2026!"}, 400)
}

// TestPasswordlessAccountWithSecondFactorNeedsBoth 验证确认联系信息不会替代已注册的因素验证
func TestPasswordlessAccountWithSecondFactorNeedsBoth(t *testing.T) {
	base := newBoundaryFixture(t)
	user, session, browser := passwordlessUser(t, base.app)
	sealed, err := security.Seal("JBSWY3DPEHPK3PXP")

	if err != nil {
		t.Fatal(err)
	}

	if _, err = database.E.Table(new(model.User)).ID(user.ID).Update(map[string]any{"totp_secret": sealed}); err != nil {
		t.Fatal(err)
	}

	issued := auditCode(t, browser, user, *user.Email, "reauth")
	payload := map[string]any{"challenge_id": issued["challenge_id"], "contact_code": issued["code"]}
	verificationRequest(t, browser, "en", "/auth/reauth", payload, 400)

	if after := storedSession(t, session.ID); auth.Recent(&after) {
		t.Fatal("contact confirmation alone renewed an account with a second factor")
	}
}
