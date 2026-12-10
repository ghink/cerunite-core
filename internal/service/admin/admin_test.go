package admin

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// TestCreateClientHonoursDisabled 验证创建客户端是否遵守禁用规则
func TestCreateClientHonoursDisabled(t *testing.T) {
	f := newClientAdminFixture(t)
	stored := f.createDisabled(t)
	f.verifyLogoutUpdates(t, stored)
	f.verifyDynamicReadOnly(t)
}

// clientAdminFixture 持有管理员请求和持久化上下文
type clientAdminFixture struct {
	engine       *xorm.Engine
	app          *fiber.App
	actor        *model.User
	adminSession *model.Session
	accountRaw   string
}

// clientAdminDatabase 为管理请求准备一个独立的迁移后的数据库
func clientAdminDatabase(t *testing.T) *xorm.Engine {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")
	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES for PostgreSQL integration tests")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })

	// 创建一个临时模式并保留清理顺序
	schema := data.StrConcat("cerunite_admin_", security.UID())
	if _, err := admin.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE")); err != nil {
			t.Error(err)
		}
	})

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
	t.Cleanup(func() { engine.Close() })
	database.E = engine
	t.Cleanup(func() { database.E = nil })
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	return engine
}

// newClientAdminFixture 创建操作者和经过身份验证的客户端管理路由
func newClientAdminFixture(t *testing.T) *clientAdminFixture {
	t.Helper()
	engine := clientAdminDatabase(t)
	email := "client-admin@example.test"
	actor := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Admin: true}
	accountRaw := security.Token()
	adminSession := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID: security.Token(), UserID: actor.ID, TokenHash: security.Digest(security.Token()), CSRF: security.Token(),
		Audience: "admin", MFA: true, AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}
	accountSession := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID: security.Token(), UserID: actor.ID, TokenHash: security.Digest(accountRaw), CSRF: security.Token(),
		Audience: "account", MFA: true, AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}

	for _, v := range []any{actor, adminSession, accountSession} {
		if _, e := engine.Insert(v); e != nil {
			t.Fatal(e)
		}
	}

	app := testutil.App()
	app.Post("/clients", func(c fiber.Ctx) error {
		browsertransport.BindAuthority(c, adminSession, actor)
		return fixtureCreateClient(c)
	})
	return &clientAdminFixture{engine: engine, app: app, actor: actor, adminSession: adminSession, accountRaw: accountRaw}
}

// createDisabled 验证禁用应用创建和初始注销元数据
func (f *clientAdminFixture) createDisabled(t *testing.T) model.Client {
	t.Helper()
	body := data.StrConcat(
		`{"name":"Disabled app","kind":"public","redirect_uris":["https://app.example.com/callback"],`,
		`"post_logout_redirect_uris":[],"disabled":true,"backchannel_logout_uri":"https://app.example.com/logout",`,
		`"backchannel_logout_session_required":true,"frontchannel_logout_uri":"https://app.example.com/front",`,
		`"frontchannel_logout_session_required":true}`,
	)
	req := httptest.NewRequest("POST", "/clients", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: f.accountRaw})
	resp, err := f.app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("create status %d", resp.StatusCode)
	}

	var response model.Client
	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if !response.Disabled {
		t.Fatal("create response enabled a disabled application")
	}
	var stored model.Client
	ok, err := f.engine.ID(response.ID).Get(&stored)
	if err != nil || !ok || !stored.Disabled {
		t.Fatal("disabled application was not persisted", err)
	}
	if stored.BackchannelLogoutURI != "https://app.example.com/logout" || !stored.BackchannelLogoutSessionRequired || stored.LogoutVersion != 1 {
		t.Fatal("logout metadata not persisted")
	}
	if stored.FrontchannelLogoutURI != "https://app.example.com/front" || !stored.FrontchannelLogoutSessionRequired || stored.FrontchannelLogoutVersion != 1 {
		t.Fatal("front-channel metadata not persisted")
	}
	return stored
}

// patch 使用管理员账号 Cookie 提交客户端元数据变更
func (f *clientAdminFixture) patch(t *testing.T, clientID, extra string) {
	t.Helper()
	body := fmt.Sprintf(`{"name":"App","kind":"public","redirect_uris":["https://app.example.com/callback"]%s}`, extra)
	r := httptest.NewRequest("PATCH", data.StrConcat("/clients/", clientID), strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: f.accountRaw})
	res, err := f.app.Test(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal("metadata update rejected", res.StatusCode)
	}
}

// verifyLogoutUpdates 验证独立端点版本和排队端点快照
func (f *clientAdminFixture) verifyLogoutUpdates(t *testing.T, stored model.Client) {
	t.Helper()
	engine := f.engine
	sid := security.Token()
	insert := data.StrConcat(
		"INSERT INTO oidc_rp_sessions(sid,subject,session_id,client_id,logout_version,backchannel_uri,expires_at) ",
		"VALUES(?,?,?,?,1,?,now()+interval '1 day')",
	)
	if _, err := engine.Exec(insert, sid, "test-subject", security.Token(), stored.ID, stored.BackchannelLogoutURI); err != nil {
		t.Fatal(err)
	}
	f.app.Patch("/clients/:id", func(c fiber.Ctx) error {
		browsertransport.BindAuthority(c, f.adminSession, f.actor)
		return fixtureUpdateClient(c)
	})

	// 检查已更改的回传通道端点与排队中的快照是否一致
	f.patch(t, stored.ID, `,"backchannel_logout_uri":"https://app.example.com/new-logout","backchannel_logout_session_required":false`)
	stored = model.Client{ID: stored.ID}
	if _, err := engine.ID(stored.ID).Get(&stored); err != nil {
		t.Fatal(err)
	}
	if stored.LogoutVersion != 2 || stored.BackchannelLogoutURI != "https://app.example.com/new-logout" || stored.BackchannelLogoutSessionRequired {
		t.Fatal("metadata version not advanced")
	}
	if stored.FrontchannelLogoutVersion != 1 || stored.FrontchannelLogoutURI != "https://app.example.com/front" || !stored.FrontchannelLogoutSessionRequired {
		t.Fatal("back-channel edit changed front-channel metadata")
	}

	var queuedEndpoint string
	var queuedVersion int64
	err := engine.DB().DB.QueryRow("SELECT endpoint,logout_version FROM oidc_logout_jobs WHERE sid=$1", sid).Scan(&queuedEndpoint, &queuedVersion)
	if err != nil || queuedVersion != 1 || queuedEndpoint != "https://app.example.com/logout" {
		t.Fatal("notification was redirected to new configuration", err)
	}

	// 保留省略的元数据，仅推进编辑过的前端通道版本
	f.patch(t, stored.ID, "")
	stored = model.Client{ID: stored.ID}
	if _, err := engine.ID(stored.ID).Get(&stored); err != nil {
		t.Fatal(err)
	}
	if stored.LogoutVersion != 2 || stored.BackchannelLogoutURI != "https://app.example.com/new-logout" {
		t.Fatal("omitted fields reset logout metadata")
	}

	f.patch(t, stored.ID, `,"frontchannel_logout_uri":"https://app.example.com/new-front","frontchannel_logout_session_required":false`)
	stored = model.Client{ID: stored.ID}
	if _, err := engine.ID(stored.ID).Get(&stored); err != nil {
		t.Fatal(err)
	}
	if stored.FrontchannelLogoutVersion != 2 || stored.FrontchannelLogoutURI != "https://app.example.com/new-front" ||
		stored.FrontchannelLogoutSessionRequired || stored.LogoutVersion != 2 {
		t.Fatal("front-channel edit did not preserve independent versioning")
	}
}

// verifyDynamicReadOnly 验证通用管理写入操作不会修改动态客户端
func (f *clientAdminFixture) verifyDynamicReadOnly(t *testing.T) {
	t.Helper()
	dynamic := &model.Client{
		ID: security.Token(), Name: "Remote metadata", Kind: "public", Dynamic: true,
		Redirects: []string{"https://app.example.com/callback"}, LogoutRedirects: []string{},
	}
	if _, err := f.engine.Insert(dynamic); err != nil {
		t.Fatal(err)
	}
	f.app.Delete("/clients/:id", func(c fiber.Ctx) error {
		browsertransport.BindAuthority(c, f.adminSession, f.actor)
		return fixtureDeleteClient(c)
	})

	for _, method := range []string{"PATCH", "DELETE"} {
		r := httptest.NewRequest(
			method,
			data.StrConcat("/clients/", dynamic.ID),
			strings.NewReader(`{"name":"Edited","kind":"public","redirect_uris":["https://evil.example/cb"]}`),
		)
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: f.accountRaw})
		resp, err := f.app.Test(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatal("generic management mutated dynamic metadata", method, resp.StatusCode)
		}
	}

	var unchanged model.Client
	if ok, err := f.engine.ID(dynamic.ID).Get(&unchanged); err != nil || !ok || unchanged.Name != dynamic.Name || !unchanged.Dynamic {
		t.Fatal("read-only dynamic row changed", err)
	}
}

// TestFrontchannelRegistrationRequiresRegisteredOrigin 验证 frontchannel 注册需要已注册的来源
func TestFrontchannelRegistrationRequiresRegisteredOrigin(t *testing.T) {
	for _, target := range []string{
		"https://other.example.com/front", "https://app.example.com/front#", "https://app.example.com/front?iss=other",
		"https://app.example.com/front?sid=chosen", "/relative", "https://user@app.example.com/front",
	} {
		client := model.Client{Redirects: []string{"https://app.example.com/callback"}}
		client.BeforeInsert()
		if clientPolicy(&ApplicationInput{FrontchannelLogoutURI: &target}, &client, false) == nil {
			t.Fatal("unsafe front-channel registration accepted", target)
		}
	}

	required := true
	client := model.Client{Redirects: []string{"https://app.example.com/callback"}}
	client.BeforeInsert()
	if clientPolicy(&ApplicationInput{FrontchannelLogoutSessionRequired: &required}, &client, false) == nil {
		t.Fatal("front-channel session requirement accepted without endpoint")
	}
	target := "https://app.example.com:443/front?app=public"
	if clientPolicy(&ApplicationInput{FrontchannelLogoutURI: &target, FrontchannelLogoutSessionRequired: &required}, &client, false) != nil {
		t.Fatal("valid same-origin front-channel endpoint rejected")
	}
}

// TestBackchannelRegistrationRejectsInvalidTargets 验证回传通道注册，拒绝无效的目标
func TestBackchannelRegistrationRejectsInvalidTargets(t *testing.T) {
	for _, target := range []string{
		"/relative", "http://app.example.com/logout", "https://user:secret@app.example.com/logout",
		"https://app.example.com/logout#fragment", "https://*.example.com/logout",
	} {
		client := model.Client{}
		client.BeforeInsert()
		if clientPolicy(&ApplicationInput{BackchannelLogoutURI: &target}, &client, false) == nil {
			t.Fatal("unsafe registration accepted")
		}
	}

	client := model.Client{}
	client.BeforeInsert()
	required := true
	if clientPolicy(&ApplicationInput{BackchannelLogoutSessionRequired: &required}, &client, false) == nil {
		t.Fatal("session requirement accepted without endpoint")
	}
}
