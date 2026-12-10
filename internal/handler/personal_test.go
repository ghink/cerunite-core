package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testPersonalTokens 验证个人令牌的能力、所有权和撤销边界
func testPersonalTokens(t *testing.T, app *fiber.App) {
	fixture := newPersonalFixture(t, app)
	fixture.verifyCreation()
	fixture.verifyProtocolBoundaries()
	fixture.verifyPagination()
	defer fixture.clear()
	fixture.verifyAuditRollback()
	fixture.verifyAppGrants()
	fixture.verifyOwnerLock()
	fixture.verifySecurityChanges()
	t.Run("real Go SDK", func(t *testing.T) { testPersonalSDK(t, app, fixture.u, fixture.pat) })
	fixture.verifyCapacity()
	fixture.verifyLogoutAndAudit()
}

// verifyCreation 验证凭据创建、目的前缀和元数据脱敏
func (fixture *personalFixture) verifyCreation() {
	t := fixture.t
	t.Helper()
	fixture.browser("POST", "", map[string]any{"name": "x", "expires_in_days": 91}, 400)
	fixture.browser("POST", "", map[string]any{"name": "x", "expires_in_days": 1, "user_id": fixture.other.ID}, 400)
	fixture.send(
		"POST",
		"/api/v1/account/personal-tokens",
		map[string]any{"name": "x", "expires_in_days": 1},
		"",
		true,
		func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		403,
	)
	fixture.exec("UPDATE sessions SET auth_time=now()-interval '11 minutes' WHERE id=?", fixture.session.ID)
	fixture.browser("POST", "", map[string]any{"name": "x", "expires_in_days": 1}, 403)
	fixture.exec("UPDATE sessions SET auth_time=now() WHERE id=?", fixture.session.ID)
	fixture.id, fixture.pat = fixture.create()
	metadata := fixture.browser("GET", "", nil, 200)
	metadataJSON, _ := json.Marshal(metadata)

	if strings.Contains(string(metadataJSON), fixture.pat) || strings.Contains(string(metadataJSON), security.Digest(fixture.pat)) {
		t.Fatal("list leaked credential")
	}

	if !strings.HasPrefix(fixture.pat, "pat_") || len(fixture.pat) != 47 {
		t.Fatal("credential purpose prefix")
	}

	profile := fixture.api("GET", "/me", fixture.pat, 200)

	if profile["uid"] != fixture.u.UID || profile["admin"] != nil || profile["totp_enabled"] != nil {
		t.Fatal("wrong profile boundary")
	}
}

// verifyProtocolBoundaries 验证凭据用途、区分浏览器以及处理无效的个人请求
func (fixture *personalFixture) verifyProtocolBoundaries() {
	t := fixture.t
	t.Helper()
	// 无论是浏览器会话、OIDC 凭据还是其他令牌，都无法被使用
	fixture.api("GET", "/me", fixture.raw, 401)
	fixture.api("GET", "/me", "oidc-token", 401)
	fixture.api("GET", "/me", "", 401)
	fixture.api("GET", data.StrConcat("/me?access_token=", fixture.pat), "", 400)
	fixture.send("GET", "/personal/v1/me", nil, fixture.pat, false, func(r *http.Request) { r.Header.Set("Origin", "http://localhost:3000") }, 403)
	fixture.send("GET", "/personal/v1/me", nil, fixture.pat, false, func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "unrelated", Value: "cookie"}) }, 403)
	fixture.send("POST", "/api/v1/account/password", map[string]any{}, fixture.pat, false, nil, 403)
	fixture.send("GET", "/api/v1/admin/users", nil, fixture.pat, true, nil, 401)
	fixture.api("PATCH", "/me", fixture.pat, 404)
	fixture.api("POST", "/personal-tokens", fixture.pat, 404)
	fixture.api("POST", "/password", fixture.pat, 404)
	fixture.api("GET", "/sessions?page=bad", fixture.pat, 400)
	fixture.api("GET", "/sessions?page=1&page=2", fixture.pat, 400)
	fixture.api("GET", data.StrConcat("/sessions?user_id=", fixture.other.ID), fixture.pat, 400)
	fixture.send("GET", "/personal/v1/me", map[string]any{"uid": fixture.other.UID}, fixture.pat, false, nil, 400)
}

// verifyPagination 检查精确的页面尺寸，以及不透明的跨账号撤销功能
func (fixture *personalFixture) verifyPagination() {
	t := fixture.t
	t.Helper()
	// 为令牌所有者填充两页的会话信息
	for range 53 {
		fixture.insert(
			&model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
				ID:        security.Token(),
				UserID:    fixture.u.ID,
				TokenHash: security.Digest(security.Token()),
				CSRF:      "DO_NOT_RELEASE",
				Audience:  "account",
				Method:    "password",
				AuthTime:  time.Now(),
				ExpiresAt: time.Now().Add(time.Hour),
			},
		)
	}

	first := fixture.api("GET", "/sessions", fixture.pat, 200)
	second := fixture.api("GET", "/sessions?page=2", fixture.pat, 200)
	empty := fixture.api("GET", "/sessions?page=3", fixture.pat, 200)

	if len(first["items"].([]any)) != 50 || len(second["items"].([]any)) != 4 || first["total"] != float64(54) {
		t.Fatal("pagination or owner filter")
	}
	if len(empty["items"].([]any)) != 0 || empty["total"] != first["total"] || second["total"] != first["total"] {
		t.Fatal("session count depends on the requested page")
	}

	fixture.verifySessionSnapshot(first["items"].([]any)[1].(map[string]any)["id"].(string))
	fixture.target = first["items"].([]any)[0].(map[string]any)["id"].(string)
	fixture.api("DELETE", data.StrConcat("/sessions/", fixture.foreign.ID), fixture.pat, 200)
	exists, e := database.E.ID(fixture.foreign.ID).Exist(new(model.Session))

	if e != nil || !exists {
		t.Fatal("cross-account session revocation", e)
	}
}

// verifyAuditRollback 验证审计写入操作时，需要保留会话、凭据轮换和令牌数量
func (fixture *personalFixture) verifyAuditRollback() {
	t := fixture.t
	t.Helper()
	fixture.fail("personal.session_revoked")
	fixture.api("DELETE", data.StrConcat("/sessions/", fixture.target), fixture.pat, 500)
	exists, e := database.E.ID(fixture.target).Exist(new(model.Session))

	if e != nil || !exists {
		t.Fatal("audit failure did not roll back device revoke", e)
	}

	fixture.clear()
	fixture.api("DELETE", data.StrConcat("/sessions/", fixture.target), fixture.pat, 200)
	fixture.fail("account.personal_token_rotated")
	fixture.browser("POST", data.StrConcat("/", fixture.id, "/rotate"), map[string]any{}, 500)
	fixture.api("GET", "/me", fixture.pat, 200)
	fixture.clear()
	rotated := fixture.browser("POST", data.StrConcat("/", fixture.id, "/rotate"), nil, 200)["token"].(string)
	fixture.api("GET", "/me", fixture.pat, 401)
	fixture.pat = rotated
	fixture.api("GET", "/me", fixture.pat, 200)
	fixture.fail("account.personal_token_revoked")
	fixture.browser("DELETE", data.StrConcat("/", fixture.id), nil, 500)
	fixture.api("GET", "/me", fixture.pat, 200)
	fixture.clear()
	fixture.fail("account.personal_token_created")
	fixture.browser("POST", "", map[string]any{"name": "rollback", "expires_in_days": 1}, 500)
	fixture.clear()
	var count int

	if e = database.E.DB().QueryRow("SELECT count(*) FROM personal_tokens WHERE user_id=$1", fixture.u.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("issuance rollback", count, e)
	}
}

// verifyAppGrants 检查仅针对所有者的授权同意移除以及家庭信息的刷新和撤销，并伴随审计回滚操作
func (fixture *personalFixture) verifyAppGrants() {
	t := fixture.t
	t.Helper()
	// 应用授权只能通过其所有者进行移除
	client := &model.Client{ID: security.Token(), Name: "PAT fixture", Kind: "public", Redirects: []string{}, LogoutRedirects: []string{}}
	fixture.insert(client)
	fixture.exec(
		"INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,CAST(? AS jsonb)),(?,?,CAST(? AS jsonb))",
		fixture.u.ID,
		client.ID,
		`["openid"]`,
		fixture.other.ID,
		client.ID,
		`["openid"]`,
	)

	for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
		key := "id"

		if table == "oidc_refresh" {
			key = "hash"
		}

		fixture.exec(
			data.StrConcat("INSERT INTO ", table, "(", key, ",subject,client_id,family,data,expires_at,session_id) VALUES(?,?,?,?,'{}',now()+interval '1 hour',?)"),
			fixture.id,
			fixture.u.UID,
			client.ID,
			fixture.id,
			fixture.session.ID,
		)
	}

	apps := fixture.api("GET", "/apps", fixture.pat, 200)

	if apps["total"] != float64(1) {
		t.Fatal("app ownership or shape", apps)
	}
	outside := fixture.send("GET", "/personal/v1/apps?page=2", nil, fixture.pat, false, func(request *http.Request) {
		request.Header.Set("Authorization", data.StrConcat("bearer ", fixture.pat))
	}, 200)
	items, ok := outside["items"].([]any)
	if !ok || len(items) != 0 || outside["total"] != float64(1) {
		t.Fatal("an empty page must retain the total", outside)
	}

	fixture.fail("personal.app_revoked")
	fixture.api("DELETE", data.StrConcat("/apps/", client.ID), fixture.pat, 500)
	fixture.clear()
	var count int

	if e := database.E.DB().QueryRow("SELECT count(*) FROM consents WHERE user_id=$1", fixture.u.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("consent rollback", e)
	}

	fixture.api("DELETE", data.StrConcat("/apps/", client.ID), fixture.pat, 200)

	if e := database.E.DB().QueryRow("SELECT count(*) FROM consents WHERE user_id=$1", fixture.other.ID).Scan(&count); e != nil || count != 1 {
		t.Fatal("foreign consent removed", e)
	}

	var revoked bool

	if e := database.E.DB().QueryRow("SELECT revoked FROM oidc_refresh WHERE hash=$1", fixture.id).Scan(&revoked); e != nil || !revoked {
		t.Fatal("refresh family retained", e)
	}
	fixture.api("DELETE", data.StrConcat("/apps/", client.ID), fixture.pat, 200)
	if e := database.E.DB().QueryRow("SELECT count(*) FROM audits WHERE actor=$1 AND event='personal.app_revoked'",
		fixture.u.UID).Scan(&count); e != nil || count != 1 {
		t.Fatalf("expected one personal grant revocation audit, got %d: %v", count, e)
	}

}

// verifyOwnerLock 验证一个等待持有者的个人请求在令牌撤销后无法继续存在
func (fixture *personalFixture) verifyOwnerLock() {
	t := fixture.t
	t.Helper()
	// 撤销单个浏览器设备不得创建 Cookie 或撤销 PAT
	fixture.api("DELETE", data.StrConcat("/sessions/", fixture.session.ID), fixture.pat, 200)
	fixture.api("GET", "/me", fixture.pat, 200)
	// 轮换和撤销操作与正在等待所有者锁的 API 调用依次执行
	tx, e := database.E.DB().Begin()

	if e != nil {
		t.Fatal(e)
	}

	defer tx.Rollback()
	var pid int
	if e = tx.QueryRow("SELECT pg_backend_pid()").Scan(&pid); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.Exec("SELECT id FROM users WHERE id=$1 FOR UPDATE", fixture.u.ID); e != nil {
		t.Fatal(e)
	}

	result := make(chan int, 1)
	go func() {
		req := httptest.NewRequest("GET", "http://localhost:8080/personal/v1/me", nil)
		req.Header.Set("Authorization", data.StrConcat("Bearer ", fixture.pat))
		res, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

		if err != nil {
			result <- 0
			return
		}

		res.Body.Close()
		result <- res.StatusCode
	}()
	waitReauthenticationLock(t, pid)

	if _, e = tx.Exec("UPDATE personal_tokens SET revoked_at=clock_timestamp() WHERE id=$1", fixture.id); e != nil {
		t.Fatal(e)
	}

	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}

	if status := <-result; status != 401 {
		t.Fatal("in-flight credential escaped revocation", status)
	}
}

// verifySecurityChanges 检查禁用账号、强制更改密码、安全印章以及有效期
func (fixture *personalFixture) verifySecurityChanges() {
	t := fixture.t
	t.Helper()
	// 禁用、强制更改密码以及更改安全印章会拒绝访问
	fixture.insert(fixture.session)
	_, fixture.pat = fixture.create()
	fixture.exec("UPDATE users SET disabled=true WHERE id=?", fixture.u.ID)
	fixture.api("GET", "/me", fixture.pat, 401)
	fixture.exec("UPDATE users SET disabled=false,must_change_password=true WHERE id=?", fixture.u.ID)
	fixture.api("GET", "/me", fixture.pat, 401)
	fixture.exec("UPDATE users SET must_change_password=false,password_hash='changed' WHERE id=?", fixture.u.ID)
	fixture.api("GET", "/me", fixture.pat, 401)
	_, fixture.pat = fixture.create()
	fixture.exec(data.StrConcat(
		"UPDATE personal_tokens SET expires_at=created_at-interval '1 day',created_at=created_at-interval '2 ",
		"days' WHERE token_hash=?",
	), security.Digest(fixture.pat))
	fixture.api("GET", "/me", fixture.pat, 401)
	_, fixture.pat = fixture.create()
}

// verifyCapacity 验证多个浏览器请求在所有者锁定下是否共享相同的活动令牌限制
func (fixture *personalFixture) verifyCapacity() {
	t := fixture.t
	t.Helper()
	// 持有同一所有者的锁时检查有效令牌数量上限
	// 测试在临时数据库模式中预置元数据后发起并发浏览器请求
	fixture.exec(
		"UPDATE personal_tokens SET revoked_at=clock_timestamp() WHERE user_id=? AND token_hash<>? AND revoked_at IS NULL",
		fixture.u.ID,
		security.Digest(fixture.pat),
	)

	var fresh model.User
	if _, e := database.E.ID(fixture.u.ID).Get(&fresh); e != nil {
		t.Fatal(e)
	}

	// 保留一个活跃的位置，并保留之前版本中未过期的凭据
	const insert = "INSERT INTO personal_tokens(id,user_id,name,token_hash,auth_stamp,expires_at) VALUES (?,?,'capacity fixture',?,?,now()+interval '1 day')"
	stamp := authsvc.CredentialStamp(&fresh)
	for range 18 {
		fixture.exec(insert, security.Token(), fresh.ID, security.Digest(security.Token()), stamp)
	}
	fixture.exec(insert, security.Token(), fresh.ID, security.Digest(security.Token()), security.Digest("previous credential revision"))
	statuses := make(chan int, 2)

	for range 2 {
		go func() {
			req := httptest.NewRequest(
				"POST",
				"http://localhost:8080/api/v1/account/personal-tokens",
				strings.NewReader(`{"name":"concurrent cap","expires_in_days":1}`),
			)
			req.Header.Set("Origin", "http://localhost:3000")
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Cerunite-Client", "web")
			req.Header.Set("X-CSRF-Token", fixture.session.CSRF)
			req.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.raw})
			res, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

			if err != nil {
				statuses <- 0
				return
			}

			res.Body.Close()
			statuses <- res.StatusCode
		}()
	}

	a, b := <-statuses, <-statuses

	if !(a == 201 && b == 409 || a == 409 && b == 201) {
		t.Fatal("concurrent cap escaped", a, b)
	}
}

// verifyLogoutAndAudit 检查完全注销会撤销活动的个人令牌，审计详情中不包含凭据
func (fixture *personalFixture) verifyLogoutAndAudit() {
	t := fixture.t
	t.Helper()
	fixture.send("POST", "/api/v1/account/logout-all", nil, "", true, nil, 200)
	fixture.api("GET", "/me", fixture.pat, 401)
	// 在审计细节中，neither 完整的凭据 nor 哈希值都不能出现
	var leaked bool

	if e := database.E.DB().QueryRow(
		"SELECT EXISTS(SELECT 1 FROM audits WHERE details::text LIKE $1 OR details::text LIKE $2)",
		data.StrConcat("%", fixture.pat, "%"),
		data.StrConcat("%", security.Digest(fixture.pat), "%"),
	).Scan(
		&leaked,
	); e != nil || leaked {
		t.Fatal("credential leaked into audit", e)
	}
}

// testPersonalSDK 通过隔离的 API 验证真实 SDK 设备并授权撤销权限
func testPersonalSDK(t *testing.T, app *fiber.App, u *model.User, pat string) {
	probe := testenv.Probe(t, false, "personal SDK conformance")

	s := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(security.Token()),
		CSRF:      security.Token(),
		Audience:  "account",
		Method:    "password",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	client := &model.Client{ID: security.Token(), Name: "PAT SDK fixture", Kind: "public", Redirects: []string{}, LogoutRedirects: []string{}}

	for _, v := range []any{s, client} {
		if _, e := database.E.Insert(v); e != nil {
			t.Fatal(e)
		}
	}

	if _, e := database.E.Exec("INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,CAST(? AS jsonb))", u.ID, client.ID, `["openid"]`); e != nil {
		t.Fatal(e)
	}

	bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, e := app.Test(r, fiber.TestConfig{Timeout: 10 * time.Second})

		if e != nil {
			http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
			return
		}

		defer res.Body.Close()

		for k, values := range res.Header {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}

		w.WriteHeader(res.StatusCode)
		io.Copy(w, res.Body)
	}))
	defer bridge.Close()
	// 通过私有标准输入传递的凭据来运行真实 SDK
	input, _ := json.Marshal(map[string]string{"token": pat, "session_id": s.ID, "app_id": client.ID})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, probe)
	command.Env = append(os.Environ(), "CERUNITE_PROBE_MODE=personal", data.StrConcat("CERUNITE_PROBE_ORIGIN=", bridge.URL))
	command.Stdin = bytes.NewReader(input)
	var out bytes.Buffer
	command.Stdout = &out

	if e := command.Run(); e != nil {
		t.Fatal("personal SDK probe failed")
	}

	var result struct {
		UID     string `json:"uid"`
		Revoked bool   `json:"revoked"`
	}

	if json.Unmarshal(out.Bytes(), &result) != nil || result.UID != u.UID || !result.Revoked {
		t.Fatal("personal SDK result invalid")
	}

	exists, e := database.E.ID(s.ID).Exist(new(model.Session))

	if e != nil || exists {
		t.Fatal("actual SDK device revocation failed", e)
	}

	var count int

	if e = database.E.DB().QueryRow("SELECT count(*) FROM consents WHERE user_id=$1 AND client_id=$2", u.ID, client.ID).Scan(&count); e != nil || count != 0 {
		t.Fatal("actual SDK consent revocation failed", e)
	}
}
