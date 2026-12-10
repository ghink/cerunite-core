package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testManagement 行使管理凭据能力边界
func testManagement(t *testing.T, app *fiber.App) {
	fixture := newManagementFixture(t, app)
	fixture.verifyCredentialCreation()
	fixture.verifyProtocolBoundaries()
	fixture.verifyUserOperations()
	fixture.verifyClientOperations()
	defer fixture.clear()
	fixture.verifyAuditRollback()
	t.Run("real Go management SDK", func(t *testing.T) { testManagementSDK(t, app, fixture.id, fixture.secret) })
	fixture.verifyCredentialRotation()
	fixture.verifyQueuedWrite()
	fixture.verifyQueuedRead()
	fixture.verifyAuditPrivacy()
}

// verifyCredentialCreation 在凭据脱敏之前，验证生命周期、字段、CSRF 以及最近权限验证
func (fixture *managementFixture) verifyCredentialCreation() {
	t := fixture.t
	t.Helper()
	fixture.browser("POST", "", map[string]any{"name": "Worker", "expires_in_days": 366}, 400)
	fixture.browser("POST", "", map[string]any{"name": "Worker", "expires_in_days": 1, "admin": true}, 400)
	fixture.send(
		"POST",
		"/api/v1/admin/management-credentials",
		map[string]any{"name": "Worker", "expires_in_days": 1},
		"",
		true,
		"",
		"",
		func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		403,
	)
	fixture.exec("UPDATE sessions SET auth_time=now()-interval '11 minutes' WHERE id=?", fixture.session.ID)
	fixture.browser("POST", "", map[string]any{"name": "Worker", "expires_in_days": 1}, 403)
	fixture.exec("UPDATE sessions SET auth_time=now() WHERE id=?", fixture.session.ID)

	fixture.id, fixture.secret = fixture.create()
	fixture.token = fixture.issue(fixture.id, fixture.secret)
	listJSON, _ := json.Marshal(fixture.browser("GET", "", nil, 200))

	if bytes.Contains(listJSON, []byte(fixture.secret)) || bytes.Contains(listJSON, []byte(security.Digest(fixture.secret))) {
		t.Fatal("credential metadata leaked secret")
	}
}

// verifyProtocolBoundaries 验证凭据用途、令牌传输以及缺失的特权机器路由
func (fixture *managementFixture) verifyProtocolBoundaries() {
	t := fixture.t
	t.Helper()

	// 在测试凭据传输和目的之前，先拒绝令牌端点输入
	for _, bad := range []url.Values{
		{"grant_type": {"authorization_code"}},
		{"grant_type": {"client_credentials"}, "scope": {"openid"}},
		{"grant_type": {"client_credentials", "client_credentials"}},
		{"grant_type": {"client_credentials"}, "client_secret": {fixture.secret}},
	} {
		fixture.send("POST", "/management/token", bad, "", false, fixture.id, fixture.secret, nil, 400)
	}

	fixture.send(
		"POST",
		"/management/token",
		url.Values{"grant_type": {"client_credentials"}},
		"",
		false,
		fixture.id,
		data.StrConcat("mcs_", security.Token()),
		nil,
		401,
	)

	fixture.send(
		"POST",
		data.StrConcat("/management/token?client_secret=", fixture.secret),
		url.Values{"grant_type": {"client_credentials"}},
		"",
		false,
		fixture.id,
		fixture.secret,
		nil,
		400,
	)

	fixture.send(
		"POST",
		"/management/token",
		url.Values{"grant_type": {"client_credentials"}},
		"",
		false,
		fixture.id,
		fixture.secret,
		func(r *http.Request) { r.Header.Set("Origin", "http://localhost:3000") },
		403,
	)

	// 机器资源会拒绝浏览器凭据以及无关的令牌用途
	fixture.api("GET", "/users", nil, "", 401)
	fixture.api("GET", "/users", nil, data.StrConcat("pat_", security.Token()), 401)

	fixture.send(
		"GET",
		"/management/v1/users",
		nil,
		fixture.token,
		false,
		"",
		"",
		func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "browser", Value: fixture.accountRaw}) },
		403,
	)

	fixture.send("GET", "/management/v1/users", nil, fixture.token, false, "", "", func(r *http.Request) { r.Header.Set("Origin", "http://localhost:3000") }, 403)
	fixture.api("GET", data.StrConcat("/users?access_token=", fixture.token), nil, "", 400)
	fixture.api("GET", "/users", nil, fixture.token, 200)
	fixture.send("GET", "/userinfo", nil, fixture.token, false, "", "", nil, 401)
	fixture.send("GET", "/personal/v1/me", nil, fixture.token, false, "", "", nil, 401)
	fixture.send("GET", "/api/v1/admin/users", nil, fixture.token, false, "", "", nil, 403)

	for _, path := range []string{
		"/settings",
		"/signing-keys/reload",
		"/saml/signing/reload",
		data.StrConcat("/users/", fixture.actor.UID, "/impersonations"),
		"/management-credentials",
		data.StrConcat("/users/", fixture.actor.UID, "/deletion-requests/test/review"),
	} {
		fixture.api("POST", path, map[string]any{}, fixture.token, 404)
	}
}

// verifyUserOperations 普通账号管理无法更改管理员权限
func (fixture *managementFixture) verifyUserOperations() {
	t := fixture.t
	t.Helper()
	input := map[string]any{"email": "management-target@example.test", "contacts_verified": true, "display_name": "Managed"}
	created := fixture.api("POST", "/users", input, fixture.token, 200).(map[string]any)
	fixture.uid = created["user"].(map[string]any)["uid"].(string)

	if created["initial_password"] == nil {
		t.Fatal("initial credential missing")
	}

	fixture.api(
		"PATCH",
		data.StrConcat("/users/", fixture.uid),
		map[string]any{"display_name": "Updated", "custom_data": map[string]any{"admin": true}},
		fixture.token,
		200,
	)

	// 保留外部头像图片，并拒绝无法使用的实例资源
	fixture.api("PATCH", data.StrConcat("/users/", fixture.uid), map[string]any{"avatar_url": "https://images.example.test/photo"}, fixture.token, 200)
	fixture.api(
		"PATCH",
		data.StrConcat("/users/", fixture.uid),
		map[string]any{"avatar_url": data.StrConcat("http://LOCALHOST:8080/media/avatars/", fixture.uid)},
		fixture.token,
		400,
	)

	for _, value := range []bool{false, true} {
		fixture.api("PATCH", data.StrConcat("/users/", fixture.uid), map[string]any{"admin": value}, fixture.token, 403)
	}

	fixture.api("POST", "/users", map[string]any{"admin": true}, fixture.token, 403)

	// 管理员账号始终位于每台机器的路由之外
	for _, op := range []struct {
		method, path string
		data         any
	}{
		{"PATCH", "", map[string]any{"display_name": "Takeover"}},
		{"DELETE", "", map[string]any{"confirm_uid": fixture.actor.UID}},
		{"POST", "/password", nil},
		{"POST", "/password-link", nil},
		{"POST", "/logout-all", nil},
		{"DELETE", "/factors/totp", nil},
		{"DELETE", "/sessions/unknown", nil},
		{"DELETE", "/identities/unknown", nil},
	} {
		fixture.api(op.method, data.StrConcat("/users/", fixture.actor.UID, op.path), op.data, fixture.token, 403)
	}

	fixture.api("GET", data.StrConcat("/users/", fixture.uid), nil, fixture.token, 200)
	fixture.api("POST", data.StrConcat("/users/", fixture.uid, "/password"), nil, fixture.token, 200)
}

// verifyClientOperations 在没有冒充权限的情况下，验证机器客户端元数据并进行密钥轮换
func (fixture *managementFixture) verifyClientOperations() {
	t := fixture.t
	t.Helper()
	appInput := map[string]any{"name": "Machine app", "kind": "confidential", "redirect_uris": []string{"https://rp.example.test/callback"}}
	appResult := fixture.api("POST", "/clients", appInput, fixture.token, 200).(map[string]any)
	fixture.clientID = appResult["client_id"].(string)

	if appResult["client_secret"] == nil {
		t.Fatal("missing client secret")
	}

	appInput["allow_impersonation"] = true
	fixture.api("PATCH", data.StrConcat("/clients/", fixture.clientID), appInput, fixture.token, 403)
	delete(appInput, "allow_impersonation")
	fixture.api("PATCH", data.StrConcat("/clients/", fixture.clientID), map[string]any{"disabled": true,
		"post_logout_redirect_uris": []string{"https://rp.example.test/bye"}}, fixture.token, 200)
	changed := fixture.api("PATCH", data.StrConcat("/clients/", fixture.clientID), map[string]any{"name": "Changed app"}, fixture.token, 200).(map[string]any)
	if changed["disabled"] != true || len(changed["post_logout_redirect_uris"].([]any)) != 1 {
		t.Fatal("machine patch reset omitted application settings")
	}
	fixture.api("POST", data.StrConcat("/clients/", fixture.clientID, "/rotate-secret"), nil, fixture.token, 200)
}

// verifyAuditRollback 验证用户和应用的变更操作，并回滚与其机器审计记录相关的数据
func (fixture *managementFixture) verifyAuditRollback() {
	t := fixture.t
	t.Helper()
	fixture.fail("admin.user_updated")
	fixture.api("PATCH", data.StrConcat("/users/", fixture.uid), map[string]any{"display_name": "Must roll back"}, fixture.token, 500)
	fixture.clear()
	var name string

	if e := database.E.DB().QueryRow("SELECT display_name FROM users WHERE uid=$1", fixture.uid).Scan(&name); e != nil || name != "Updated" {
		t.Fatal("user audit rollback", e)
	}

	fixture.fail("admin.client_created")
	fixture.api(
		"POST",
		"/clients",
		map[string]any{"name": "Must roll back", "kind": "public", "redirect_uris": []string{"https://rp.example.test/callback"}},
		fixture.token,
		500,
	)
	fixture.clear()
	var count int

	if e := database.E.DB().QueryRow("SELECT count(*) FROM oidc_clients WHERE name='Must roll back'").Scan(&count); e != nil || count != 0 {
		t.Fatal("app audit rollback", e)
	}

	fixture.fail("admin.client_deleted")
	fixture.api("DELETE", data.StrConcat("/clients/", fixture.clientID), nil, fixture.token, 500)
	fixture.clear()
	fixture.api("DELETE", data.StrConcat("/clients/", fixture.clientID), nil, fixture.token, 200)
	fixture.api("GET", "/extensions", nil, fixture.token, 404)
	fixture.api("POST", "/extensions/test", map[string]any{}, fixture.token, 404)
	fixture.api("GET", "/mini-programs", nil, fixture.token, 200)
	fixture.api("POST", "/mini-programs/unknown/authorize", nil, fixture.token, 404)
}

// verifyCredentialRotation 检查轮换、回滚、过期的令牌以及凭据范围的令牌撤销
func (fixture *managementFixture) verifyCredentialRotation() {
	t := fixture.t
	t.Helper()
	// 凭据轮换和撤销会使所有先前颁发的令牌失效
	fixture.fail("admin.management_credential_rotated")
	fixture.browser("POST", data.StrConcat("/", fixture.id, "/rotate"), nil, 500)
	fixture.clear()
	fixture.api("GET", "/users", nil, fixture.token, 200)
	rotated := fixture.browser("POST", data.StrConcat("/", fixture.id, "/rotate"), nil, 200)["client_secret"].(string)
	fixture.api("GET", "/users", nil, fixture.token, 401)
	fixture.send("POST", "/management/token", url.Values{"grant_type": {"client_credentials"}}, "", false, fixture.id, fixture.secret, nil, 401)
	fixture.secret = rotated
	fixture.token = fixture.issue(fixture.id, fixture.secret)
	fixture.secondID, fixture.secondSecret = fixture.create()
	fixture.secondToken = fixture.issue(fixture.secondID, fixture.secondSecret)
	fixture.send("POST", "/management/revoke", url.Values{"token": {fixture.secondToken}}, "", false, fixture.id, fixture.secret, nil, 200)
	fixture.api("GET", "/users", nil, fixture.secondToken, 200)
	fixture.send("POST", "/management/revoke", url.Values{"token": {fixture.token}}, "", false, fixture.id, fixture.secret, nil, 200)
	fixture.api("GET", "/users", nil, fixture.token, 401)
	fixture.token = fixture.issue(fixture.id, fixture.secret)
}

// verifyQueuedWrite 在获取事务锁定后，验证等待中的业务写操作是否重新验证了其凭据
func (fixture *managementFixture) verifyQueuedWrite() {
	t := fixture.t
	t.Helper()
	// 获取业务事务锁后，排队请求必须重新验证
	tx, e := database.E.DB().Begin()

	if e != nil {
		t.Fatal(e)
	}

	if _, e = tx.Exec("SELECT id FROM management_credentials WHERE id=$1 FOR UPDATE", fixture.id); e != nil {
		t.Fatal(e)
	}

	result := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(
			"PATCH",
			data.StrConcat("http://localhost:8080/management/v1/users/", fixture.uid),
			strings.NewReader(`{"display_name":"Queued takeover"}`),
		)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", data.StrConcat("Bearer ", fixture.token))
		res, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

		if err != nil {
			result <- 0
			return
		}

		res.Body.Close()
		result <- res.StatusCode
	}()
	waiting := false

	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if e = database.E.DB().QueryRow(data.StrConcat(
			"SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE ",
			"'SELECT * FROM management_credentials%FOR SHARE' AND pid<>pg_backend_pid())",
		)).Scan(&waiting); e != nil {
			t.Fatal(e)
		}

		if waiting {
			break
		}

		time.Sleep(10 * time.Millisecond)
	}

	if !waiting {
		tx.Rollback()
		t.Fatal("machine write never reached its credential lock")
	}

	if _, e = tx.Exec("UPDATE management_credentials SET revoked_at=clock_timestamp(),revision=revision+1 WHERE id=$1", fixture.id); e != nil {
		t.Fatal(e)
	}

	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}

	if status := <-result; status != 401 {
		t.Fatal("queued write escaped revocation", status)
	}

	var name string

	if e = database.E.DB().QueryRow("SELECT display_name FROM users WHERE uid=$1", fixture.uid).Scan(&name); e != nil || name != "Updated" {
		t.Fatal("revoked write changed user", e)
	}

	fixture.browser("DELETE", data.StrConcat("/", fixture.secondID), nil, 200)
	fixture.api("GET", "/users", nil, fixture.secondToken, 401)
}

// verifyQueuedRead 在凭据被撤销后，无法释放等待的个人资料数据
func (fixture *managementFixture) verifyQueuedRead() {
	t := fixture.t
	t.Helper()
	// 即使读取操作已在等待用户行锁，也须先完成最终授权检查
	// 若机器凭据已被撤销，就不能返回已缓冲的用户资料
	readID, readSecret := fixture.create()
	readToken := fixture.issue(readID, readSecret)
	readTx, e := database.E.DB().Begin()

	if e != nil {
		t.Fatal(e)
	}

	if _, e = readTx.Exec("SELECT id FROM users WHERE uid=$1 FOR UPDATE", fixture.uid); e != nil {
		t.Fatal(e)
	}

	readResult := make(chan int, 1)
	go func() {
		r := httptest.NewRequest("GET", data.StrConcat("http://localhost:8080/management/v1/users/", fixture.uid), nil)
		r.Header.Set("Authorization", data.StrConcat("Bearer ", readToken))
		res, err := fixture.app.Test(r, fiber.TestConfig{Timeout: 10 * time.Second})

		if err != nil {
			readResult <- 0
			return
		}

		res.Body.Close()
		readResult <- res.StatusCode
	}()
	waiting := false

	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		if e = database.E.DB().QueryRow(data.StrConcat(
			"SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE 'SELECT * FROM ",
			"users WHERE id =%FOR SHARE%')",
		)).Scan(&waiting); e != nil {
			t.Fatal(e)
		}

		if waiting {
			break
		}

		time.Sleep(10 * time.Millisecond)
	}

	if !waiting {
		readTx.Rollback()
		t.Fatal("machine read never reached user snapshot lock")
	}

	if _, e = readTx.Exec("UPDATE management_credentials SET revoked_at=clock_timestamp(),revision=revision+1 WHERE id=$1", readID); e != nil {
		t.Fatal(e)
	}

	if e = readTx.Commit(); e != nil {
		t.Fatal(e)
	}

	if status := <-readResult; status != 401 {
		t.Fatal("revoked read released profile", status)
	}
}

// verifyAuditPrivacy 验证机器操作者身份和审计记录中的凭据脱敏情况
func (fixture *managementFixture) verifyAuditPrivacy() {
	t := fixture.t
	t.Helper()
	var found bool

	if e := database.E.DB().QueryRow(data.StrConcat(
		"SELECT EXISTS(SELECT 1 FROM audits WHERE actor=$1 AND target=$2 AND event='admin.user_updated' AND ",
		"details->>'credential_type'='management')",
	), data.StrConcat("machine:", fixture.id), fixture.uid).Scan(&found); e != nil || !found {
		t.Fatal("machine actor audit missing", e)
	}

	for _, s := range []string{fixture.token, fixture.secondToken, fixture.secret, fixture.secondSecret} {
		if e := database.E.DB().QueryRow(
			"SELECT EXISTS(SELECT 1 FROM audits WHERE details::text LIKE $1 OR details::text LIKE $2)",
			data.StrConcat("%", s, "%"),
			data.StrConcat("%", security.Digest(s), "%"),
		).Scan(
			&found,
		); e != nil || found {
			t.Fatal("audit leaked machine credential", e)
		}
	}
}

// testManagementSDK 在隔离的 API 上运行现有的管理 SDK
func testManagementSDK(t *testing.T, app *fiber.App, id, secret string) {
	probe := testenv.Probe(t, false, "management SDK conformance")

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
	// 通过私有标准输入将凭据传递给真实 SDK
	input, _ := json.Marshal(map[string]string{"id": id, "secret": secret, "email": "management-sdk@example.test"})
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, probe)
	cmd.Env = append(os.Environ(), "CERUNITE_PROBE_MODE=management", data.StrConcat("CERUNITE_PROBE_ORIGIN=", bridge.URL))
	cmd.Stdin = bytes.NewReader(input)
	var out bytes.Buffer
	cmd.Stdout = &out

	if e := cmd.Run(); e != nil {
		t.Fatal("actual management SDK failed")
	}

	var result struct {
		UID      string `json:"uid"`
		ClientID string `json:"client_id"`
		Closed   bool   `json:"closed"`
	}

	if json.Unmarshal(out.Bytes(), &result) != nil || !security.ValidUID(result.UID) || result.ClientID == "" || !result.Closed {
		t.Fatal("invalid management SDK result")
	}

	var count int

	if e := database.E.DB().QueryRow(
		"SELECT (SELECT count(*) FROM users WHERE uid=$1)+(SELECT count(*) FROM oidc_clients WHERE id=$2)",
		result.UID,
		result.ClientID,
	).Scan(
		&count,
	); e != nil || count != 0 {
		t.Fatal("actual SDK cleanup failed", e)
	}

	var audited bool

	if e := database.E.DB().QueryRow(
		"SELECT EXISTS(SELECT 1 FROM audits WHERE actor=$1 AND target=$2 AND event='admin.user_deleted')",
		data.StrConcat("machine:", id),
		result.UID,
	).Scan(
		&audited,
	); e != nil || !audited {
		t.Fatal("SDK machine actor missing", e)
	}
}
