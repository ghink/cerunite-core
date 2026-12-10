package handler

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testImpersonation 检查一次性签发方中的管理员票据交换
func testImpersonation(t *testing.T, app *fiber.App) {
	// GoFiber 请求共享一个对等体，因此需要单独的 API 速率窗口
	resetImpersonationRate(t)
	t.Cleanup(func() { resetImpersonationRate(t) })

	t.Run("bounded history and older ticket revocation", func(t *testing.T) {
		newImpersonationFixture(t, app, "bounded history").verifyHistoryPagination(t)
	})

	for _, name := range []string{
		"public exchange",
		"confidential exchange",
		"authorisation boundaries",
		"concurrent consumption",
		"audit rollback",
		"source logout",
		"security changes",
		"application changes",
		"explicit revocation",
		"user device revocation",
		"pending ticket invalidation",
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newImpersonationFixture(t, app, name)
			fixture.run(t, name)
		})
	}
}

// run 保留原始的工单生命周期和场景顺序
func (fixture *impersonationFixture) run(t *testing.T, name string) {
	t.Helper()

	if name == "authorisation boundaries" {
		fixture.verifyAuthority(t)
		return
	}

	if name == "audit rollback" {
		fixture.verifyAuditRollback(t)
		return
	}

	// 成功创建票证后，才能进行列表的保密性和消费性检查
	raw, id := fixture.mint(t)
	listed, _ := fixture.request(t, fixture.adminReq(t, "GET", fixture.path, nil), 200)
	listJSON, _ := json.Marshal(listed)

	for _, secretValue := range []string{
		raw,
		fixture.verifier,
		fixture.secret,
		"token_hash",
		"actor_stamp",
		"subject_stamp",
		"client_stamp",
		"challenge",
		"account_session_id",
		"admin_session_id",
	} {
		if bytes.Contains(listJSON, []byte(secretValue)) {
			t.Fatal("list exposed a credential or authentication snapshot")
		}
	}

	if name == "pending ticket invalidation" {
		fixture.verifyPendingInvalidation(t, raw, id)
		return
	}

	if name == "concurrent consumption" {
		fixture.verifyConcurrentConsumption(t, raw)
		return
	}

	if name == "public exchange" || name == "confidential exchange" {
		fixture.verifyExchangeInputs(t, raw)
	}

	access := fixture.verifyTokens(t, raw)
	fixture.verifyNormalGrants(t, raw)

	if name == "confidential exchange" {
		r := httptest.NewRequest("POST", "http://localhost:8080/oauth/introspect", strings.NewReader(url.Values{"token": {access}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth(fixture.client.ID, fixture.secret)
		introspection, _ := fixture.request(t, r, 200)

		if introspection["active"] != true || introspection["act"].(map[string]any)["sub"] != fixture.actor.UID {
			t.Fatal("introspection actor missing")
		}
	}

	fixture.verifyRevocation(t, name, raw, id, access)
}

// verifyTokens 验证令牌的形状、目标和操作者的声明以及一次性票据的使用
func (fixture *impersonationFixture) verifyTokens(t *testing.T, raw string) string {
	t.Helper()
	data := fixture.exchange(t, raw, 200)
	access := data["access_token"].(string)

	if data["id_token"] != nil || data["refresh_token"] != nil ||
		data["expires_in"].(float64) > 300 ||
		data["issued_token_type"] != "urn:ietf:params:oauth:token-type:access_token" {
		t.Fatal("impersonation token shape or expiry")
	}

	info := fixture.userinfo(t, access, 200)

	if info["sub"] != fixture.target.UID || info["act"].(map[string]any)["sub"] != fixture.actor.UID {
		t.Fatal("lost target or actor attribution")
	}

	fixture.exchange(t, raw, 400)
	return access
}

// verifyNormalGrants 拒绝主体票据作为授权代码和刷新令牌
func (fixture *impersonationFixture) verifyNormalGrants(t *testing.T, raw string) {
	t.Helper()
	// 该主题票据既不是授权代码，也不是刷新令牌
	for _, grant := range []string{"authorization_code", "refresh_token"} {
		v := url.Values{
			"grant_type":    {grant},
			"client_id":     {fixture.client.ID},
			"code":          {raw},
			"refresh_token": {raw},
			"redirect_uri":  {fixture.client.Redirects[0]},
			"code_verifier": {fixture.verifier},
		}
		res, err := fixture.app.Test(fixture.exchangeReq(t, v))

		if err != nil {
			t.Fatal(err)
		}

		res.Body.Close()

		if res.StatusCode == 200 {
			t.Fatal("ticket accepted as normal grant")
		}
	}
}

// verifyRevocation 检查会话、账号和应用的变化会使已颁发的令牌失效
func (fixture *impersonationFixture) verifyRevocation(t *testing.T, name, raw, id, access string) {
	t.Helper()

	// 在检查访问权限之前，先修改原始场景中选定的权限
	switch name {
	case "source logout":
		execImpersonationMutation(t, "DELETE FROM sessions WHERE id=?", fixture.account.ID)
	case "security changes":
		execImpersonationMutation(t, "UPDATE users SET password_hash='changed' WHERE id=?", fixture.target.ID)

	case "application changes":
		pending, pendingID := fixture.mint(t)
		values := map[string]any{
			"name":                      fixture.client.Name,
			"kind":                      fixture.client.Kind,
			"redirect_uris":             fixture.client.Redirects,
			"post_logout_redirect_uris": fixture.client.LogoutRedirects,
			"allow_impersonation":       false,
		}
		fixture.request(t, fixture.adminReq(t, "PATCH", data.StrConcat("/clients/", fixture.client.ID), values), 200)
		values["allow_impersonation"] = true
		fixture.request(t, fixture.adminReq(t, "PATCH", data.StrConcat("/clients/", fixture.client.ID), values), 200)
		fixture.exchange(t, pending, 400)

		var revoked bool
		if err := database.E.DB().QueryRow("SELECT revoked_at IS NOT NULL FROM impersonation_tickets WHERE id=$1", pendingID).Scan(&revoked); err != nil || !revoked {
			t.Fatal("application toggle revived pending ticket", err)
		}

	case "explicit revocation":
		fixture.request(t, fixture.adminReq(t, "DELETE", data.StrConcat(fixture.path, "/", id), nil), 200)

	case "user device revocation":
		var sessionID string
		if err := database.E.DB().QueryRow("SELECT session_id FROM impersonation_tickets WHERE id=$1", id).Scan(&sessionID); err != nil {
			t.Fatal(err)
		}

		r := httptest.NewRequest("DELETE", data.StrConcat("http://localhost:8080/api/v1/account/sessions/", sessionID), nil)
		r.Header.Set("Origin", "http://localhost:3000")
		r.Header.Set("X-Cerunite-Client", "web")
		r.Header.Set("X-CSRF-Token", fixture.targetSession.CSRF)
		r.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.targetRaw})
		fixture.request(t, r, 200)
	default:
		return
	}

	fixture.userinfo(t, access, 401)
}

// verifyAuthority 拒绝缺失的会话、过期的多因素认证、被禁止的目标以及格式错误的票据输入
func (fixture *impersonationFixture) verifyAuthority(t *testing.T) {
	t.Helper()

	for _, mutation := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Cookie") },
		func(r *http.Request) { r.Header.Set("Cookie", data.StrConcat("cerunite-admin=", fixture.adminRaw)) },
	} {
		r := fixture.adminReq(t, "POST", fixture.path, fixture.input(t))
		mutation(r)
		fixture.request(t, r, 401)
	}

	r := fixture.adminReq(t, "POST", fixture.path, fixture.input(t))
	r.Header.Del("X-CSRF-Token")
	fixture.request(t, r, 403)

	// 在目标和应用策略之前，检查当前的多因素认证和最近的身份验证情况
	execImpersonationMutation(t, "UPDATE sessions SET authentication=authentication - 'second',mfa=false WHERE id=?", fixture.admin.ID)
	fixture.request(t, fixture.adminReq(t, "POST", fixture.path, fixture.input(t)), 401)
	execImpersonationMutation(t, data.StrConcat(
		"UPDATE sessions SET ",
		"authentication=jsonb_set(authentication,'{second}','\"totp\"'),mfa=true,auth_time=now()-interval '11 ",
		"minutes' WHERE id=?",
	), fixture.admin.ID)
	fixture.request(t, fixture.adminReq(t, "POST", fixture.path, fixture.input(t)), 403)
	execImpersonationMutation(t, "UPDATE sessions SET auth_time=now() WHERE id=?", fixture.admin.ID)
	fixture.request(t, fixture.adminReq(t, "POST", data.StrConcat("/users/", fixture.actor.UID, "/impersonations"), fixture.input(t)), 403)
	execImpersonationMutation(t, "UPDATE users SET admin=true WHERE id=?", fixture.target.ID)
	fixture.request(t, fixture.adminReq(t, "POST", fixture.path, fixture.input(t)), 403)
	execImpersonationMutation(t, "UPDATE users SET admin=false,disabled=true WHERE id=?", fixture.target.ID)
	fixture.request(t, fixture.adminReq(t, "POST", fixture.path, fixture.input(t)), 403)
	execImpersonationMutation(t, "UPDATE users SET disabled=false WHERE id=?", fixture.target.ID)
	execImpersonationMutation(t, "UPDATE oidc_clients SET allow_impersonation=false,device_version=device_version+1 WHERE id=?", fixture.client.ID)
	fixture.request(t, fixture.adminReq(t, "POST", fixture.path, fixture.input(t)), 403)
	execImpersonationMutation(t, "UPDATE oidc_clients SET allow_impersonation=true,device_version=device_version+1 WHERE id=?", fixture.client.ID)

	for _, change := range []map[string]any{
		{"scopes": []string{"openid", "offline_access"}},
		{"scopes": []string{"openid", "openid"}},
		{"code_challenge": ""},
		{"reason": ""},
		{"actor": fixture.actor.UID},
	} {
		v := fixture.input(t)

		maps.Copy(v, change)

		fixture.request(t, fixture.adminReq(t, "POST", fixture.path, v), 400)
	}
}

// verifyAuditRollback 在审计拒绝后，验证票据、会话以及撤销和回滚操作
func (fixture *impersonationFixture) verifyAuditRollback(t *testing.T) {
	t.Helper()
	execImpersonationMutation(t, `CREATE FUNCTION fail_impersonation_audit() RETURNS trigger LANGUAGE plpgsql
		AS $$ BEGIN IF NEW.event LIKE 'admin.impersonation_%' THEN RAISE EXCEPTION 'isolated audit failure'; END IF; RETURN NEW; END $$`)
	defer database.E.Exec("DROP TRIGGER IF EXISTS fail_impersonation_audit ON audits; DROP FUNCTION IF EXISTS fail_impersonation_audit()")
	execImpersonationMutation(t, "CREATE TRIGGER fail_impersonation_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION fail_impersonation_audit()")
	fixture.request(t, fixture.adminReq(t, "POST", fixture.path, fixture.input(t)), 500)
	var count int

	if err := database.E.DB().QueryRow("SELECT count(*) FROM impersonation_tickets WHERE subject=$1", fixture.target.UID).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed audit persisted ticket", err)
	}

	execImpersonationMutation(t, "DROP TRIGGER fail_impersonation_audit ON audits")
	raw, _ := fixture.mint(t)
	execImpersonationMutation(t, "CREATE TRIGGER fail_impersonation_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION fail_impersonation_audit()")
	fixture.exchange(t, raw, 500)

	if err := database.E.DB().QueryRow("SELECT count(*) FROM sessions WHERE user_id=$1 AND audience='impersonation'", fixture.target.ID).Scan(
		&count,
	); err != nil || count != 0 {
		t.Fatal("failed audit persisted session", err)
	}

	execImpersonationMutation(t, "DROP TRIGGER fail_impersonation_audit ON audits")
	data := fixture.exchange(t, raw, 200)
	fixture.userinfo(t, data["access_token"].(string), 200)
	var ticketID string

	if err := database.E.DB().QueryRow("SELECT id FROM impersonation_tickets WHERE token_hash=$1", security.Digest(raw)).Scan(&ticketID); err != nil {
		t.Fatal(err)
	}

	execImpersonationMutation(t, "CREATE TRIGGER fail_impersonation_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION fail_impersonation_audit()")
	fixture.request(t, fixture.adminReq(t, "DELETE", fmt.Sprint(fixture.path, "/", ticketID), nil), 500)
	fixture.userinfo(t, data["access_token"].(string), 200)
	execImpersonationMutation(t, "DROP TRIGGER fail_impersonation_audit ON audits")
	fixture.request(t, fixture.adminReq(t, "DELETE", fmt.Sprint(fixture.path, "/", ticketID), nil), 200)
	fixture.userinfo(t, data["access_token"].(string), 401)
}

// verifyPendingInvalidation 拒绝过期、被撤销以及权限已失效的票据
func (fixture *impersonationFixture) verifyPendingInvalidation(t *testing.T, raw, id string) {
	t.Helper()
	execImpersonationMutation(t, "UPDATE impersonation_tickets SET expires_at=now()-interval '1 second' WHERE id=?", id)
	fixture.exchange(t, raw, 400)
	raw, _ = fixture.mint(t)
	execImpersonationMutation(t,
		"UPDATE oidc_clients SET access_token_seconds=access_token_seconds+1,device_version=device_version+1 WHERE id=?", fixture.client.ID)
	fixture.exchange(t, raw, 400)
	raw, _ = fixture.mint(t)
	execImpersonationMutation(t, "UPDATE sessions SET auth_time=now()-interval '11 minutes' WHERE id=?", fixture.admin.ID)
	fixture.exchange(t, raw, 400)
	execImpersonationMutation(t, "UPDATE sessions SET auth_time=now() WHERE id=?", fixture.admin.ID)
	raw, id = fixture.mint(t)
	fixture.request(t, fixture.adminReq(t, "DELETE", data.StrConcat(fixture.path, "/", id), nil), 200)
	fixture.exchange(t, raw, 400)
	raw, _ = fixture.mint(t)
	execImpersonationMutation(t, "UPDATE users SET admin=false WHERE id=?", fixture.actor.ID)
	fixture.exchange(t, raw, 400)
}

// verifyConcurrentConsumption 当两个消费者交换票据时，需要恰好有一个成功
func (fixture *impersonationFixture) verifyConcurrentConsumption(t *testing.T, raw string) {
	t.Helper()
	var wg sync.WaitGroup
	statuses := make(chan int, 2)

	for range 2 {
		wg.Go(func() {
			res, err := fixture.app.Test(fixture.exchangeReq(t, fixture.form(t, raw)), fiber.TestConfig{Timeout: 10 * time.Second})

			if err != nil {
				statuses <- 0
				return
			}

			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			statuses <- res.StatusCode
		})
	}

	wg.Wait()
	close(statuses)
	success, failure := 0, 0

	for status := range statuses {
		if status == 200 {
			success++
		} else if status == 400 {
			failure++
		}
	}

	if success != 1 || failure != 1 {
		t.Fatal("ticket was not consumed exactly once")
	}
}

// verifyExchangeInputs 拒绝格式错误的授权和不正确的应用凭据
func (fixture *impersonationFixture) verifyExchangeInputs(t *testing.T, raw string) {
	t.Helper()
	bad := fixture.form(t, raw)
	otherClient := &model.Client{
		ID:                 security.Token(),
		Name:               "Other enabled fixture",
		Kind:               "public",
		AllowImpersonation: true,
		Redirects:          []string{},
		LogoutRedirects:    []string{},
	}
	insertImpersonationRecord(t, otherClient)
	bad.Set("client_id", otherClient.ID)

	if fixture.client.Kind == "public" {
		fixture.request(t, fixture.exchangeReq(t, bad), 400)
	}

	// 额外的令牌交换字段不得扩大票证权限的界限
	for key, value := range map[string]string{
		"actor_token":          security.Token(),
		"scope":                "openid",
		"subject_token_type":   "urn:ietf:params:oauth:token-type:access_token",
		"requested_token_type": "urn:ietf:params:oauth:token-type:refresh_token",
		"code_verifier":        security.Token(),
	} {
		bad := fixture.form(t, raw)
		bad.Set(key, value)
		fixture.request(t, fixture.exchangeReq(t, bad), 400)
	}

	bad = fixture.form(t, raw)
	bad.Add("subject_token", raw)
	fixture.request(t, fixture.exchangeReq(t, bad), 400)
	r := fixture.exchangeReq(t, fixture.form(t, raw))
	r.URL.RawQuery = data.StrConcat("client_id=", fixture.client.ID)
	fixture.request(t, r, 400)

	if fixture.client.Kind == "confidential" {
		r := fixture.exchangeReq(t, fixture.form(t, raw))
		r.SetBasicAuth(fixture.client.ID, "wrong")
		fixture.request(t, r, 401)
	}
}
