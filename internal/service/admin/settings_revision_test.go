package admin

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// settingsFixture 创建独立的策略存储和经过认证的管理员
func settingsFixture(t *testing.T) (*fiber.App, *xorm.Engine) {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")

	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES for settings concurrency tests")
	}

	db, err := sql.Open("postgres", dsn)

	if err != nil {
		t.Fatal(err)
	}

	// 创建一个用于修订和授权检查的一次性数据库模式
	schema := data.StrConcat("settings_", security.UID())

	if _, err := db.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { db.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE")); db.Close() })
	separator := "?"

	if strings.Contains(dsn, "?") {
		separator = "&"
	}

	engine, err := database.Open(data.StrConcat(dsn, separator, "search_path=", schema, "&timezone=UTC"))

	if err != nil {
		t.Fatal(err)
	}

	engine.SetTZDatabase(time.UTC)
	engine.SetTZLocation(time.UTC)
	old := database.E
	database.E = engine
	t.Cleanup(func() { database.E = old; engine.Close() })

	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}

	actors := map[string]*model.User{}
	sessions := map[string]*model.Session{}

	for _, name := range []string{"first", "second"} {
		email := data.StrConcat(name, "@example.test")
		actor := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Admin: true}
		session := &model.Session{
			Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
			ID:        security.Token(),
			UserID:    actor.ID,
			TokenHash: security.Digest(security.Token()),
			CSRF:      security.Token(),
			Audience:  "admin",
			MFA:       true,
			AuthTime:  time.Now().UTC(),
			ExpiresAt: time.Now().UTC().Add(time.Hour),
		}

		account := *session
		account.ID = security.Token()
		account.Audience = "account"
		account.TokenHash = security.Digest(settingsAccountToken(name))

		for _, value := range []any{actor, session, &account} {
			if _, err := engine.Insert(value); err != nil {
				t.Fatal(err)
			}
		}

		actors[name], sessions[name] = actor, session
	}

	app := testutil.App()
	app.Use(func(c fiber.Ctx) error {
		name := c.Get("X-Test-Actor", "first")
		browsertransport.BindAuthority(c, sessions[name], actors[name])
		return c.Next()
	})
	app.Get("/settings", func(c fiber.Ctx) error {
		result, err := ReadSettings(c.Context(), engine)
		if err != nil {
			return err
		}
		return c.JSON(result)
	})
	app.Patch("/settings", func(c fiber.Ctx) error { return patchSettingsFixture(c, engine) })
	return app, engine
}

// patchSettingsFixture 通过测试数据请求调用修订用例
func patchSettingsFixture(c fiber.Ctx, engine *xorm.Engine) error {
	var fields map[string]json.RawMessage
	if err := httprequest.LimitedJSON(c, &fields, 64<<10); err != nil {
		return err
	}
	patch, revision, err := ParseSettingsPatch(fields)
	if err != nil {
		return err
	}
	source := OperationAuthority{Browser: browsertransport.AdministratorAuthority(c), Address: c.IP()}
	result, err := SaveSettings(c.Context(), engine, source, patch, revision)
	if err != nil {
		return err
	}
	return c.JSON(result)
}

// settingsAccountToken 在测试数据内提供一个确定的配套账号令牌
func settingsAccountToken(actor string) string {
	return data.StrConcat("settings-fixture-account-", actor)
}

type settingsResponse struct {
	status int
	view   settingsView
	err    error
}

// requestSettings 向实际的服务处理程序发送可编辑的策略补丁
func requestSettings(app *fiber.App, method string, body string, actor ...string) settingsResponse {
	request := httptest.NewRequest(method, "/settings", bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	name := "first"
	if len(actor) > 0 {
		name = actor[0]
	}
	request.Header.Set("X-Test-Actor", name)
	request.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: settingsAccountToken(name)})
	response, err := app.Test(request)
	if err != nil {
		return settingsResponse{err: err}
	}
	defer response.Body.Close()
	result := settingsResponse{status: response.StatusCode}
	if result.status == 200 {
		result.err = json.NewDecoder(response.Body).Decode(&result.view)
	}
	return result
}

// TestSettingsRejectsStaleAndConcurrentPatches 保护安全策略免受不常更新的编辑者影响
func TestSettingsRejectsStaleAndConcurrentPatches(t *testing.T) {
	app, engine := settingsFixture(t)
	initial := requestSettings(app, "GET", "")

	if initial.err != nil || initial.status != 200 || initial.view.Revision != 0 {
		t.Fatal("initial policy unavailable", initial)
	}

	for _, body := range []string{`{"registration":false}`, `{"expected_revision":null}`, `{"expected_revision":-1}`, `{"expected_revision":0,"revision":5}`} {
		result := requestSettings(app, "PATCH", body)

		if result.err != nil || result.status != 400 {
			t.Fatal("invalid revision accepted", result)
		}
	}

	results := make(chan settingsResponse, 2)

	for _, actor := range []string{"first", "second"} {
		go func() {
			results <- requestSettings(app, "PATCH", `{"expected_revision":0,"registration":false}`, actor)
		}()
	}

	counts := map[int]int{}

	for range 2 {
		result := <-results

		if result.err != nil {
			t.Fatal(result.err)
		}

		counts[result.status]++
	}

	if counts[200] != 1 || counts[409] != 1 {
		t.Fatal("concurrent writes were not excluded", counts)
	}

	stale := requestSettings(app, "PATCH", `{"expected_revision":0,"registration":true,"brand_name":"Stale editor"}`)

	if stale.err != nil || stale.status != 409 {
		t.Fatal("stale editor accepted", stale)
	}

	sender := security.UID()

	for _, fixture := range []struct{ id, kind, capability string }{{security.UID(), "hibp", "breach"}, {sender, "smtp", "email"}} {
		if _, err := engine.Exec(data.StrConcat(
			"INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets,enabled) ",
			"VALUES(?,?,?,'Fixture','{}'::jsonb,'fixture',true)",
		), fixture.id, fixture.kind, fixture.capability); err != nil {
			t.Fatal(err)
		}
	}
	// 用单连接验证校验过程会复用当前数据库会话
	engine.SetMaxOpenConns(1)
	updated := requestSettings(
		app,
		"PATCH",
		fmt.Sprintf(`{"expected_revision":1,"brand_name":"Current editor","breach_check":true,"message_routes":{"email":{"default":%q}}}`, sender),
	)

	if updated.err != nil || updated.status != 200 || updated.view.Registration || updated.view.BrandName != "Current editor" || updated.view.Revision != 2 {
		t.Fatal("partial update replaced another policy field", updated)
	}

	var audits int

	if _, err := engine.SQL("SELECT count(*) FROM audits WHERE event='admin.settings_updated'").Get(&audits); err != nil || audits != 2 {
		t.Fatal("rejected writes changed audit history", audits, err)
	}
}

// TestSettingsClearsExplicitCollections 区分省略的设置与空替换值
func TestSettingsClearsExplicitCollections(t *testing.T) {
	app, _ := settingsFixture(t)
	populated := requestSettings(app, "PATCH",
		data.StrConcat(
			"{\"expected_revision\":0,\"allowed_email_domains\":[\"example.test\"],\"blocked_email_domains\":[\"blocked.test\"],",
			"\"block_words\":[\"predictable\"],\"brand_name_i18n\":{\"en\":\"Sample\"}}",
		))

	if populated.err != nil || populated.status != 200 {
		t.Fatal("settings fixture failed", populated)
	}

	omitted := requestSettings(app, "PATCH", `{"expected_revision":1,"registration":false}`)

	if omitted.err != nil || omitted.status != 200 || len(omitted.view.AllowedEmailDomains) != 1 || len(omitted.view.BlockedEmailDomains) != 1 ||
		len(omitted.view.BlockWords) != 1 || omitted.view.BrandNameI18n["en"] != "Sample" {
		t.Fatal("omitted collections changed", omitted)
	}

	cleared := requestSettings(app, "PATCH", `{"expected_revision":2,"allowed_email_domains":[],"blocked_email_domains":[],"block_words":[],"brand_name_i18n":{}}`)

	if cleared.err != nil || cleared.status != 200 {
		t.Fatal("empty collections rejected", cleared)
	}

	current := requestSettings(app, "GET", "")

	if current.err != nil || current.status != 200 || len(current.view.AllowedEmailDomains) != 0 || len(current.view.BlockedEmailDomains) != 0 ||
		len(current.view.BlockWords) != 0 || len(current.view.BrandNameI18n) != 0 {
		t.Fatal("empty collections did not replace persisted settings", current)
	}
}

// TestSignInPreferenceAndSenderPriority 验证登录偏好和邮件、短信排序的持久化、路由及修订号
func TestSignInPreferenceAndSenderPriority(t *testing.T) {
	app, engine := settingsFixture(t)
	first, second, sms := security.UID(), security.UID(), security.UID()
	// 先创建两个邮件连接器和一个短信连接器，不分配任何用途
	const insert = `INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets,enabled)
 VALUES(?,?,?,'Sender','{}','',true)`
	for _, entry := range [][3]string{{first, "smtp", "email"}, {second, "smtp", "email"}, {sms, "sms", "sms"}} {
		if _, err := engine.Exec(insert, entry[0], entry[1], entry[2]); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ channel, purpose, expected string }{{"email", "login", first}, {"email", "contact", first}, {"sms", "contact", sms}} {
		id, err := connector.DeliveryIDWithEngine(t.Context(), engine, tc.channel, tc.purpose, "")
		if err != nil || id != tc.expected {
			t.Fatal("incorrect automatic sender", tc.channel, tc.purpose, id, err)
		}
	}

	for _, body := range []string{
		`{"expected_revision":0,"login_preference":"both"}`,
		fmt.Sprintf(`{"expected_revision":0,"message_priority":{"email":[%q,%q]}}`, first, first),
		fmt.Sprintf(`{"expected_revision":0,"message_priority":{"sms":[%q]}}`, first),
	} {
		result := requestSettings(app, "PATCH", body)
		if result.err != nil || result.status < 400 || result.status >= 500 {
			t.Fatal("invalid preference or priority accepted", result)
		}
	}

	initial := requestSettings(app, "GET", "")
	if initial.view.LoginPreference != "password" {
		t.Fatal("unexpected initial sign-in method", initial)
	}

	body := fmt.Sprintf(`{"expected_revision":0,"login_preference":"code","security_notifications":true,
  "message_priority":{"email":[%q,%q],"sms":[%q]}}`, second, first, sms)
	saved := requestSettings(app, "PATCH", body)
	if saved.err != nil || saved.status != 200 {
		t.Fatal("priority update failed", saved)
	}
	read := requestSettings(app, "GET", "")
	if read.view.LoginPreference != "code" || read.view.Revision != 1 ||
		!slices.Equal(read.view.MessagePriority.Email, []string{second, first}) {
		t.Fatal("preference or priority was not persisted", read)
	}

	verify := func(channel, want string) {
		t.Helper()
		for _, purpose := range []string{"login", "contact", "reset", "security"} {
			id, err := connector.DeliveryIDWithEngine(t.Context(), engine, channel, purpose, "")
			if id != want || err != nil {
				t.Fatal("sender did not follow channel priority", channel, purpose, id, err)
			}
		}
	}

	verify("email", second)
	verify("sms", sms)
	if _, err := engine.Table("connectors").Where("id=?", second).Update(map[string]any{"enabled": false}); err != nil {
		t.Fatal(err)
	}
	verify("email", first)
	verify("sms", sms)
	assertRankedSenderProtection(t, engine, first, second)

	// 只调整邮件顺序时应保留短信列表和登录偏好
	reordered := requestSettings(app, "PATCH", fmt.Sprintf(`{"expected_revision":1,"message_priority":{"email":[%q,%q]}}`, first, second))
	if reordered.err != nil || reordered.status != 200 || reordered.view.LoginPreference != "code" ||
		!slices.Equal(reordered.view.MessagePriority.SMS, []string{sms}) || !slices.Equal(reordered.view.MessagePriority.Email, []string{first, second}) {
		t.Fatal("channel update changed unrelated settings", reordered)
	}
}

// assertRankedSenderProtection 验证停用最后一个安全通知发送方和删除列表成员均会被阻止
func assertRankedSenderProtection(t *testing.T, engine *xorm.Engine, active, disabled string) {
	t.Helper()
	for _, tc := range []struct {
		id       string
		deleting bool
		want     error
	}{
		{active, false, apperrors.ErrSecurityEmailConnectorRequired},
		{disabled, true, apperrors.ErrMessageConnectorReferenced},
	} {
		err := database.Transact(t.Context(), engine, func(tx *xorm.Session) error {
			return checkPriorityRemoval(tx, connector.Record{ID: tc.id, Capability: "email"}, tc.deleting)
		})
		if !errors.Is(err, tc.want) {
			t.Fatal("protected sender mutation was not rejected", err)
		}
	}
}
