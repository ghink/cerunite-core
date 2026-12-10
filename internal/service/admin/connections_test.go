package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"

	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// TestCustomerPlatformAuthorisation 验证客户平台的授权情况
func TestCustomerPlatformAuthorisation(t *testing.T) {
	fixture := newPlatformFixture(t)
	for _, platform := range []string{"wechat", "alipay"} {
		t.Run(platform, func(t *testing.T) { fixture.verifyDelegatedPlatform(t, platform) })
	}
	t.Run("machine connection lifecycle", fixture.verifyMachineLifecycle)
	fixture.verifyPendingDeletion(t)
	t.Run("direct app credentials", fixture.verifyDirectCredentials)
	t.Run("application ownership", fixture.verifyApplicationOwnership)
	t.Run("dynamic application eligibility", fixture.verifyDynamicApplicationEligibility)
	t.Run("client secret rotation statuses", fixture.verifyClientSecretRotationStatuses)
	fixture.verifyStaleSessionAndAudit(t)
}

// delegatedScenario 在权限检查中保留连接和平台操作器
type delegatedScenario struct {
	fixture  *platformFixture
	platform string
	conn     identity.Connection
	operator *testPlatform
}

// verifyDelegatedPlatform 检查一个平台的完整委托授权生命周期
func (fixture *platformFixture) verifyDelegatedPlatform(t *testing.T, platform string) {
	scenario := &delegatedScenario{fixture: fixture, platform: platform, operator: fixture.wechat}
	if platform == "alipay" {
		scenario.operator = fixture.alipay
	}
	scenario.create(t)
	scenario.verifyGrant(t)
	scenario.verifyActivation(t)
	scenario.verifyStaleIntents(t)
	scenario.verifyAuthorityChanges(t)
	scenario.verifyConcurrentCallbacks(t)
	scenario.verifyActivationRace(t)
	scenario.verifyAuditRollback(t)
}

// create 检查草稿创建和重复内容拒绝
func (scenario *delegatedScenario) create(t *testing.T) {
	payload := map[string]any{
		"name":      "Customer mini",
		"platform":  scenario.platform,
		"client_id": "mini",
		"app_id":    data.StrConcat("customer-", scenario.platform),
	}
	if err := json.Unmarshal(scenario.fixture.call(t, "POST", "", payload, 200), &scenario.conn); err != nil {
		t.Fatal(err)
	}
	scenario.fixture.call(t, "POST", "", payload, 409)
}

// verifyGrant 验证回调绑定、加密的授权以及无需凭据的列表
func (scenario *delegatedScenario) verifyGrant(t *testing.T) {
	state := scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	if scenario.platform == "wechat" {
		var intent platformAuthorisation
		if ok, err := scenario.fixture.engine.ID(security.Digest(state)).Get(&intent); err != nil || !ok || intent.UsedAt != nil {
			t.Fatal("launch consumed the callback intent", err)
		}
	}

	// 验证平台绑定和一次性回调完成
	other := "wechat"
	if scenario.platform == "wechat" {
		other = "alipay"
	}
	scenario.fixture.callback(t, other, state, "native-code", false)
	scenario.fixture.callback(t, scenario.platform, state, "native-code", true)
	if scenario.platform == "wechat" {
		response, err := scenario.fixture.app.Test(httptest.NewRequest("GET", data.StrConcat("/platforms/wechat/launch?state=", state), nil))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 303 || !strings.HasSuffix(response.Header.Get("Location"), "/failed") {
			t.Fatal("used launch remained available")
		}
	}

	scenario.fixture.callback(t, scenario.platform, state, "native-code", false)
	scenario.conn = scenario.fixture.load(t, scenario.conn.ID)
	if scenario.conn.Status != "authorized" || scenario.conn.GrantStartedAt == nil || strings.Contains(scenario.conn.SealedCredentials, "secret") {
		t.Fatal("grant not encrypted and staged for review")
	}
	grant, err := identity.OpenConnectionGrant(&scenario.conn)
	if err != nil || grant.AppID != scenario.conn.AppID {
		t.Fatal("stored grant cannot be opened", err)
	}

	changed := scenario.conn
	changed.ClientID = "another-client"
	if _, err := identity.OpenConnectionGrant(&changed); err == nil {
		t.Fatal("cross-client ciphertext accepted")
	}
	list := scenario.fixture.call(t, "GET", "", nil, 200)
	if strings.Contains(string(list), "secret-access") || strings.Contains(string(list), "SealedCredentials") ||
		strings.Contains(string(list), scenario.conn.SealedCredentials) {
		t.Fatal("credential leaked from listing")
	}
}

// verifyActivation 验证激活元数据并在断开连接时移除凭据
func (scenario *delegatedScenario) verifyActivation(t *testing.T) {
	scenario.fixture.call(
		t,
		"POST",
		data.StrConcat("/", scenario.conn.ID, "/activate"),
		map[string]any{"app_id": "wrong-app", "authority_epoch": scenario.conn.AuthorityEpoch},
		409,
	)
	scenario.fixture.call(t, "POST", data.StrConcat("/", scenario.conn.ID, "/activate"),
		map[string]any{"app_id": scenario.conn.AppID, "authority_epoch": scenario.conn.AuthorityEpoch - 1}, 409)
	scenario.fixture.call(t, "POST", data.StrConcat("/", scenario.conn.ID, "/activate"),
		map[string]any{"app_id": scenario.conn.AppID, "authority_epoch": scenario.conn.AuthorityEpoch}, 200)
	if scenario.fixture.load(t, scenario.conn.ID).Status != "active" {
		t.Fatal("activation failed")
	}
	scenario.fixture.call(t, "POST", data.StrConcat("/", scenario.conn.ID, "/authorize"), nil, 409)
	scenario.fixture.call(t, "POST", data.StrConcat("/", scenario.conn.ID, "/disconnect"), nil, 200)
	scenario.fixture.call(t, "DELETE", data.StrConcat("/", scenario.conn.ID), nil, 409)
	if c := scenario.fixture.load(t, scenario.conn.ID); c.Status != "revoked" || c.SealedCredentials != "" {
		t.Fatal("disconnect retained credentials")
	}
}

// verifyStaleIntents 检查替换内容、错误的应用以及过期的回调意图
func (scenario *delegatedScenario) verifyStaleIntents(t *testing.T) {
	old := scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	fresh := scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	scenario.fixture.callback(t, scenario.platform, old, "native-code", false)
	scenario.fixture.callback(t, scenario.platform, fresh, "wrong-app", false)
	scenario.fixture.callback(t, scenario.platform, fresh, "native-code", false)
	state := scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	update := "UPDATE platform_authorisations SET expires_at=now()-interval '1 second' WHERE hash=?"
	if _, err := scenario.fixture.engine.Exec(update, security.Digest(state)); err != nil {
		t.Fatal(err)
	}
	scenario.fixture.callback(t, scenario.platform, state, "native-code", false)
}

// verifyAuthorityChanges 检查在平台交换过程中角色、会话、时间戳和撤销信息的变更
func (scenario *delegatedScenario) verifyAuthorityChanges(t *testing.T) {
	// 在每次上游交互后，重新检查管理员权限并授予所有权
	state := scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	scenario.operator.hook = func() {
		if _, err := scenario.fixture.engine.Exec("UPDATE users SET admin=false WHERE id=?", scenario.fixture.actor.ID); err != nil {
			t.Error(err)
		}
	}
	scenario.fixture.callback(t, scenario.platform, state, "native-code", false)
	scenario.operator.hook = nil
	if _, err := scenario.fixture.engine.Exec("UPDATE users SET admin=true WHERE id=?", scenario.fixture.actor.ID); err != nil {
		t.Fatal(err)
	}
	if scenario.fixture.load(t, scenario.conn.ID).Status != "revoked" {
		t.Fatal("role revocation did not cancel completion")
	}

	state = scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	scenario.operator.hook = func() {
		if _, err := scenario.fixture.engine.ID(scenario.fixture.account.ID).Delete(new(model.Session)); err != nil {
			t.Error(err)
		}
	}
	scenario.fixture.callback(t, scenario.platform, state, "native-code", false)
	scenario.operator.hook = nil
	scenario.fixture.insert(t, scenario.fixture.account)

	state = scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	scenario.operator.hook = func() {
		if _, err := scenario.fixture.engine.Exec("UPDATE platform_connections SET authority_epoch=authority_epoch+1 WHERE id=?", scenario.conn.ID); err != nil {
			t.Error(err)
		}
	}
	scenario.fixture.callback(t, scenario.platform, state, "native-code", false)
	scenario.operator.hook = nil

	state = scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	scenario.operator.hook = func() {
		insert := "INSERT INTO platform_revocations(platform,component_app_id,app_id,revoked_at) VALUES(?,?,?,now()+interval '1 second') ON CONFLICT DO NOTHING"
		if _, err := scenario.fixture.engine.Exec(insert, scenario.platform, scenario.operator.AppID(), scenario.conn.AppID); err != nil {
			t.Error(err)
		}
	}
	scenario.fixture.callback(t, scenario.platform, state, "native-code", false)
	scenario.operator.hook = nil
	if _, err := scenario.fixture.engine.Exec("DELETE FROM platform_revocations WHERE platform=?", scenario.platform); err != nil {
		t.Fatal(err)
	}
}

// verifyConcurrentCallbacks 验证八个竞争的回调，只进行一次交换
func (scenario *delegatedScenario) verifyConcurrentCallbacks(t *testing.T) {
	state := scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	before := scenario.operator.exchanges.Load()
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			field := "app_auth_code"
			if scenario.platform == "wechat" {
				field = "auth_code"
			}

			request := httptest.NewRequest("GET",
				data.StrConcat("/platforms/", scenario.platform, "/return?", url.Values{"state": {state}, field: {"native-code"}}.Encode()), nil)
			r, err := scenario.fixture.app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})
			if err != nil {
				t.Error(err)
				return
			}
			r.Body.Close()
		})
	}

	group.Wait()
	if scenario.operator.exchanges.Load()-before != 1 || scenario.fixture.load(t, scenario.conn.ID).Status != "authorized" {
		t.Fatal("single-use intent did not serialise callbacks")
	}
	scenario.conn = scenario.fixture.load(t, scenario.conn.ID)
}

// verifyActivationRace 激活时无法覆盖并发撤销
func (scenario *delegatedScenario) verifyActivationRace(t *testing.T) {
	scenario.operator.validateHook = func() {
		update := "UPDATE platform_connections SET status='revoked',sealed_credentials='',authority_epoch=authority_epoch+1 WHERE id=?"
		if _, err := scenario.fixture.engine.Exec(update, scenario.conn.ID); err != nil {
			t.Error(err)
		}
	}
	scenario.fixture.call(t, "POST", data.StrConcat("/", scenario.conn.ID, "/activate"),
		map[string]any{"app_id": scenario.conn.AppID, "authority_epoch": scenario.conn.AuthorityEpoch}, 409)
	scenario.operator.validateHook = nil
	if scenario.fixture.load(t, scenario.conn.ID).Status != "revoked" {
		t.Fatal("concurrent revocation was overwritten by activation")
	}
}

// verifyAuditRollback 验证并拒绝审计请求，撤销分阶段授权的凭据
func (scenario *delegatedScenario) verifyAuditRollback(t *testing.T) {
	state := scenario.fixture.start(t, scenario.conn.ID, scenario.platform)
	scenario.operator.hook = func() {
		rejectAudit := data.StrConcat(
			"CREATE OR REPLACE FUNCTION reject_grant_audit() RETURNS trigger LANGUAGE plpgsql AS $$ ",
			"BEGIN RAISE EXCEPTION 'test audit rejection'; END $$;\n",
			"CREATE TRIGGER reject_grant_audit BEFORE INSERT ON audits FOR EACH ROW ",
			"WHEN (NEW.event='identity.platform_authorized') EXECUTE FUNCTION reject_grant_audit()",
		)
		if _, err := scenario.fixture.engine.Exec(rejectAudit); err != nil {
			t.Error(err)
		}
	}
	scenario.fixture.callback(t, scenario.platform, state, "native-code", false)
	scenario.operator.hook = nil
	if current := scenario.fixture.load(t, scenario.conn.ID); current.Status != "revoked" || current.SealedCredentials != "" {
		t.Fatal("audit failure committed grant credentials")
	}
	if _, err := scenario.fixture.engine.Exec("DROP TRIGGER reject_grant_audit ON audits"); err != nil {
		t.Fatal(err)
	}
}

// verifyPendingDeletion 检查已删除的草稿和缺失的 CSRF 凭证，这些凭证不能用于修改连接
func (fixture *platformFixture) verifyPendingDeletion(t *testing.T) {
	var pending identity.Connection
	if err := json.Unmarshal(fixture.call(t, "POST", "", map[string]any{
		"name": "Typo", "platform": "wechat", "app_id": "typo-app", "client_id": "mini",
	}, 200), &pending); err != nil {
		t.Fatal(err)
	}
	pendingState := fixture.start(t, pending.ID, "wechat")
	fixture.call(t, "DELETE", data.StrConcat("/", pending.ID), nil, 200)
	fixture.callback(t, "wechat", pendingState, "native-code", false)
	request := httptest.NewRequest("POST", "/api/v1/admin/mini-programs", nil)
	request.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.accountRaw})
	request.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: fixture.adminRaw})
	response, err := fixture.app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatal("CSRF-free mutation accepted")
	}
}

// verifyApplicationOwnership 验证删除操作是否能保留已验证的绑定，并能够移除未使用的草稿
func (fixture *platformFixture) verifyApplicationOwnership(t *testing.T) {
	fixture.adminRoutes.Delete("/clients/:id", middleware.RequireRecent, fixtureDeleteClient)
	verified := time.Now().UTC()
	for _, retained := range []identity.Connection{
		{ID: "verified-binding", ClientID: "verified-app", Platform: "wechat", ComponentAppID: "test-component",
			Name: "Previously verified app", AppID: "verified-app", AccessMode: "delegated", Status: "revoked", AuthorisedAt: &verified},
		{ID: "direct-binding", ClientID: "direct-app", Platform: "wechat", ComponentAppID: "direct-app",
			Name: "Direct app", AppID: "direct-app", AccessMode: "direct", Status: "revoked"},
	} {
		fixture.insert(t, &model.Client{ID: retained.ClientID, Name: retained.Name, Kind: "public"})
		const insert = `INSERT INTO platform_connections(id,client_id,platform,component_app_id,name,app_id,access_mode,status,
			authorised_at) VALUES(?,?,?,?,?,?,?,?,?)`

		if _, err := fixture.engine.Exec(insert, retained.ID, retained.ClientID, retained.Platform, retained.ComponentAppID,
			retained.Name, retained.AppID, retained.AccessMode, retained.Status, retained.AuthorisedAt); err != nil {
			t.Fatal(err)
		}
		fixture.adminRequest(t, "DELETE", data.StrConcat("/clients/", retained.ClientID), nil, http.StatusConflict)
		if found, err := fixture.engine.ID(retained.ClientID).Exist(new(model.Client)); err != nil || !found {
			t.Fatal("application with a verified platform binding was removed", err)
		}
		fixture.load(t, retained.ID)
	}
	fixture.insert(t, &model.Client{ID: "draft-app", Name: "Draft app", Kind: "public"})
	var draft identity.Connection
	body := fixture.call(t, "POST", "", map[string]any{
		"name": "Draft binding", "platform": "wechat", "app_id": "draft-app", "client_id": "draft-app",
	}, http.StatusOK)

	if err := json.Unmarshal(body, &draft); err != nil {
		t.Fatal(err)
	}
	fixture.adminRequest(t, "DELETE", "/clients/draft-app", nil, http.StatusOK)
	if found, err := fixture.engine.ID(draft.ID).Exist(new(identity.Connection)); err != nil || found {
		t.Fatal("unused binding was retained after deleting its application", err)
	}
}

// verifyDynamicApplicationEligibility 验证本地平台绑定是否需要一个本地公共客户端
func (fixture *platformFixture) verifyDynamicApplicationEligibility(t *testing.T) {
	fixture.insert(t, &model.Client{
		ID: "dynamic-mini", Name: "Dynamic client", Kind: "public", Dynamic: true,
		Redirects: []string{"https://app.example.test/callback"}, LogoutRedirects: []string{},
	})
	for _, request := range []struct {
		path    string
		payload map[string]any
		code    string
	}{
		{"/mini-programs", map[string]any{"name": "Delegated", "platform": "wechat", "app_id": "dynamic-mini", "client_id": "dynamic-mini"},
			"enabled public application required"},
		{"/clients/dynamic-mini/mini-programs/direct", map[string]any{"platform": "wechat", "app_id": "wx0123456789abcdef",
			"app_secret": "0123456789abcdef0123456789abcdef"}, "public application required"},
	} {
		body := fixture.adminRequest(t, "POST", request.path, request.payload, http.StatusBadRequest)
		if !bytes.Contains(body, []byte(data.StrConcat(`"error":"`, request.code, `"`))) {
			t.Fatal("unexpected application eligibility error", string(body))
		}
	}
}

// verifyClientSecretRotationStatuses 验证缺失和不合适的客户端会产生不同的错误
func (fixture *platformFixture) verifyClientSecretRotationStatuses(t *testing.T) {
	fixture.adminRoutes.Post("/clients/:id/secret", middleware.RequireRecent, fixtureRotateSecret)
	fixture.adminRequest(t, "POST", "/clients/absent/secret", nil, http.StatusNotFound)
	fixture.adminRequest(t, "POST", "/clients/mini/secret", nil, http.StatusBadRequest)
}

// verifyDirectCredentials 验证直接凭证加密、时代以及无秘密的响应
func (fixture *platformFixture) verifyDirectCredentials(t *testing.T) {
	fixture.adminRoutes.Post("/clients/:id/mini-programs/direct", middleware.RequireRecent, SaveDirectMini)
	fixture.adminRoutes.Get("/clients/:id/mini-programs", ClientMiniPrograms)
	secret := "0123456789abcdef0123456789abcdef"
	payload := map[string]any{"platform": "wechat", "app_id": "wx0123456789abcdef", "app_secret": secret}
	raw := fixture.invokeDirect(t, "", payload, 200)
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatal("secret exposed")
	}

	// 检查加密存储，并拒绝已更改的应用绑定
	var v identity.Connection
	json.Unmarshal(raw, &v)
	sealed := fixture.load(t, v.ID)
	if strings.Contains(sealed.SealedCredentials, secret) {
		t.Fatal("unencrypted credential")
	}
	creds, e := identity.OpenDirect(&sealed)
	if e != nil || creds.AppSecret != secret {
		t.Fatal("credential not bound", e)
	}
	sealed.AppID = "wxabcdef0123456789"
	if _, e := identity.OpenDirect(&sealed); e == nil {
		t.Fatal("credential accepted for other AppID")
	}

	payload["connection_id"] = v.ID
	payload["authority_epoch"] = v.AuthorityEpoch
	payload["app_secret"] = ""
	raw = fixture.invokeDirect(t, "", payload, 200)
	json.Unmarshal(raw, &v)
	if v.AuthorityEpoch != 2 {
		t.Fatal("epoch not advanced")
	}
	fixture.invokeDirect(t, "", payload, 409)
	if bytes.Contains(fixture.invokeDirect(t, "list", nil, 200), []byte(secret)) {
		t.Fatal("secret leaked in list")
	}

	fixture.call(t, "POST", data.StrConcat("/", v.ID, "/disconnect"), nil, 200)
	payload["authority_epoch"] = 3
	fixture.invokeDirect(t, "", payload, 400)
	payload["app_secret"] = secret
	fixture.invokeDirect(t, "", payload, 200)
}

// verifyStaleSessionAndAudit 验证最近的身份验证和审计密钥边界
func (fixture *platformFixture) verifyStaleSessionAndAudit(t *testing.T) {
	if _, err := fixture.engine.Exec("UPDATE sessions SET auth_time=now()-interval '20 minutes' WHERE id=?", fixture.admin.ID); err != nil {
		t.Fatal(err)
	}
	fixture.call(t, "POST", "", map[string]any{"name": "Stale", "platform": "wechat", "app_id": "another", "client_id": "mini"}, 403)
	var leaks int
	query := "SELECT count(*) FROM audits WHERE details::text LIKE '%secret-access%' OR details::text LIKE '%secret-refresh%'"
	if err := fixture.engine.DB().DB.QueryRow(query).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatal("audit contains platform secrets")
	}
}
