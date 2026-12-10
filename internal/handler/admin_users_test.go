package handler

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testAdminUserManagement 通过独立的签发方进行用户管理验证
func testAdminUserManagement(t *testing.T, app *fiber.App) {
	fixture := newAdminUserFixture(t, app)
	testTemporaryUserAccess(t, app, fixture.call, fixture.actor.UID)
	fixture.verifyCreation()
	fixture.verifyIdentityMetadata()
	fixture.verifyProfile()
	fixture.verifyAdminFactors()
	fixture.prepareDeviceGrants()
	fixture.verifyRevocation()
	fixture.verifyPasswordReset()
	fixture.verifyDisableAndDelete()
	fixture.verifyConcurrentDemotion()
}

// verifyCreation 验证用户创建、已保存的版本以及凭据的脱敏处理
func (fixture *adminUserFixture) verifyCreation() {
	t := fixture.t
	t.Helper()
	fixture.send("POST", "/users", map[string]any{"email": "no-csrf@example.test", "contacts_verified": true}, "", 403)
	fixture.call("POST", "/users", map[string]any{}, 400)
	fixture.call("POST", "/users", map[string]any{"email": "new@example.test"}, 400)
	created := fixture.call("POST", "/users", map[string]any{"email": "NEW@example.test", "display_name": "New User", "contacts_verified": true}, 200)
	user := created["user"].(map[string]any)
	fixture.uid = user["uid"].(string)
	fixture.base = data.StrConcat("/users/", fixture.uid)
	testUserResponseVersions(t, fixture.call, fixture.base, user)

	if ok, err := database.E.Where("uid = ?", fixture.uid).Get(&fixture.stored); err != nil || !ok {
		t.Fatal(err)
	}

	if *fixture.stored.Email != "new@example.test" || fixture.stored.Admin || !security.VerifyPassword(
		fixture.stored.PasswordHash,
		created["initial_password"].(string),
	) {
		t.Fatal("invalid create result")
	}

	if strings.Contains(fmt.Sprint(created), fixture.stored.ID) || strings.Contains(fmt.Sprint(created), fixture.stored.PasswordHash) {
		t.Fatal("create leaked persistence secrets")
	}
}

// verifyIdentityMetadata 验证身份元数据，解除权限及其确切的审计次数
func (fixture *adminUserFixture) verifyIdentityMetadata() {
	t := fixture.t
	t.Helper()
	linked := &identity.AccountIdentity{
		ID:          security.Token(),
		UserID:      fixture.stored.ID,
		Platform:    "wechat",
		AppID:       "admin-test-app",
		SubjectKind: "openid",
		SubjectHash: "must-not-expose-platform-lookup-hash",
	}
	fixture.insert(linked)
	view := fixture.call("GET", data.StrConcat(fixture.base, "/identities"), nil, 200)

	if len(view["items"].([]any)) != 1 || strings.Contains(fmt.Sprint(view), linked.SubjectHash) {
		t.Fatal("missing or leaking identity metadata", view)
	}

	fixture.send("DELETE", data.StrConcat(fixture.base, "/identities/", linked.ID), nil, "", 403)
	fixture.call("DELETE", data.StrConcat(fixture.base, "/identities/", security.Token()), nil, 404)
	fixture.call("DELETE", data.StrConcat(fixture.base, "/identities/", linked.ID), nil, 200)
	view = fixture.call("GET", data.StrConcat(fixture.base, "/identities"), nil, 200)

	if len(view["items"].([]any)) != 0 {
		t.Fatal("admin unlink failed", view)
	}

	var identityAudits int64
	identityAudits, err := database.E.Where("actor=? AND target=? AND event='admin.user_identity_unlinked'", fixture.actor.UID, fixture.stored.UID).Count(
		new(model.Audit),
	)

	if err != nil || identityAudits != 1 {
		t.Fatalf("unlink audit: %d %v", identityAudits, err)
	}
}

// verifyProfile 验证联系验证、私人资料持久化以及过时写入情况
func (fixture *adminUserFixture) verifyProfile() {
	t := fixture.t
	t.Helper()
	fixture.call("POST", "/users", map[string]any{"email": "new@example.test", "contacts_verified": true}, 409)
	fixture.call("PATCH", fixture.base, map[string]any{"email": "updated@example.test"}, 400)
	fixture.call("PATCH", fixture.base, map[string]any{"avatar_url": "javascript:alert(1)"}, 400)
	fixture.call("PATCH", fixture.base, map[string]any{"custom_data": []string{"invalid"}}, 400)
	fixture.call("PATCH", fixture.base, map[string]any{"email": "console-admin@example.test", "contacts_verified": true}, 409)
	fixture.call(
		"PATCH",
		fixture.base,
		map[string]any{"display_name": "Team's account", "avatar_url": "https://example.test/avatar.png", "custom_data": map[string]any{"department": "Support"}},
		200,
	)
	d := fixture.call("GET", fixture.base, nil, 200)

	if d["custom_data"].(map[string]any)["department"] != "Support" || d["user"].(map[string]any)["display_name"] != "Team's account" {
		t.Fatal("profile did not persist")
	}

	fixture.call("PATCH", fixture.base, map[string]any{"expected_updated_at": "2000-01-01T00:00:00Z", "display_name": "stale"}, 409)
}

// verifyAdminFactors 验证最后一个因素、自我管理边界以及最近的权限
func (fixture *adminUserFixture) verifyAdminFactors() {
	t := fixture.t
	t.Helper()
	fixture.call("PATCH", fixture.base, map[string]any{"admin": true}, 409)
	key := &model.Credential{ID: security.Token(), UserID: fixture.stored.ID, Name: "Security key", Data: "secret-credential-data"}
	fixture.insert(key)
	fixture.call("PATCH", fixture.base, map[string]any{"admin": true}, 200)
	fixture.call("DELETE", data.StrConcat(fixture.base, "/factors/passkey/", key.ID), nil, 409)
	count, err := database.E.Where("id = ?", key.ID).Count(new(model.Credential))

	if err != nil || count != 1 {
		t.Fatal("last admin factor removal did not roll back", err)
	}

	fixture.call("PATCH", data.StrConcat("/users/", fixture.actor.UID), map[string]any{"admin": false}, 409)
	fixture.call("PATCH", data.StrConcat("/users/", fixture.actor.UID), map[string]any{"disabled": true}, 409)
	fixture.call("DELETE", data.StrConcat("/users/", fixture.actor.UID), map[string]any{"confirm_uid": fixture.actor.UID}, 409)
	fixture.call("PATCH", fixture.base, map[string]any{"admin": false}, 200)
	fixture.call("DELETE", data.StrConcat(fixture.base, "/factors/passkey/", key.ID), nil, 200)

	if _, err := database.E.Table(new(model.User)).Where("id = ?", fixture.stored.ID).Update(map[string]any{"totp_secret": "hidden-totp-secret"}); err != nil {
		t.Fatal(err)
	}

	fixture.insert(&model.RecoveryCode{UserID: fixture.stored.ID, Hash: "hidden-recovery-hash"})
	factors := fixture.call("GET", fixture.base, nil, 200)

	if factors["recovery_codes_remaining"] != float64(
		1,
	) || strings.Contains(fmt.Sprint(factors), "hidden-totp-secret") || strings.Contains(fmt.Sprint(factors), "hidden-recovery-hash") {
		t.Fatal("unsafe MFA detail")
	}

	fixture.call("DELETE", data.StrConcat(fixture.base, "/factors/recovery"), nil, 200)
	fixture.call("DELETE", data.StrConcat(fixture.base, "/factors/totp"), nil, 200)

	// 在中间件边界重新验证过期的操作者会话
	database.E.ID(fixture.actorSession.ID).Cols("auth_time").Update(&model.Session{AuthTime: time.Now().Add(-11 * time.Minute)})
	fixture.call("PATCH", fixture.base, map[string]any{"disabled": true}, 403)
	database.E.ID(fixture.actorSession.ID).Cols("auth_time").Update(&model.Session{AuthTime: time.Now()})
}

// prepareDeviceGrants 创建两个设备授权，并检查控制台详细信息，排除凭据
func (fixture *adminUserFixture) prepareDeviceGrants() {
	t := fixture.t
	t.Helper()
	fixture.first = fixture.targetSession()
	fixture.second = fixture.targetSession()
	fixture.client = &model.Client{
		ID:              data.StrConcat("admin-user-app-", security.UID()),
		Name:            "Granted app",
		Kind:            "public",
		Redirects:       []string{"https://app.example.test/callback"},
		LogoutRedirects: []string{},
	}
	fixture.insert(fixture.client)

	if _, err := database.E.Exec(
		"INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,?::jsonb)",
		fixture.stored.ID,
		fixture.client.ID,
		`["openid","profile"]`,
	); err != nil {
		t.Fatal(err)
	}

	fixture.seedToken("console-access", fixture.first.ID)
	fixture.seedToken("other-device-access", fixture.second.ID)
	d := fixture.call("GET", fixture.base, nil, 200)

	sessions := fixture.call("GET", data.StrConcat(fixture.base, "/sessions"), nil, 200)
	for _, secret := range []string{fixture.stored.ID, fixture.first.TokenHash, "private-csrf", "secret-credential-data", "sealed-test-fixture"} {
		if strings.Contains(fmt.Sprint(d, sessions), secret) {
			t.Fatal("profile or session inventory leaked private data")
		}
	}

	apps := fixture.call("GET", data.StrConcat(fixture.base, "/apps"), nil, 200)
	if d["session_count"] != float64(2) || d["app_count"] != float64(1) || len(sessions["items"].([]any)) != 2 || len(apps["items"].([]any)) != 1 {
		t.Fatalf("missing sessions or apps: %v", d)
	}
}

// verifyRevocation 在联系人变更之前，验证精确的会话和应用撤销情况
func (fixture *adminUserFixture) verifyRevocation() {
	t := fixture.t
	t.Helper()
	// 另一个用户的会话路径不得撤销该会话
	fixture.call("DELETE", data.StrConcat(fixture.base, "/sessions/", fixture.actorSession.ID), nil, 404)
	fixture.call("DELETE", data.StrConcat(fixture.base, "/sessions/", fixture.first.ID), nil, 200)
	count, err := database.E.Where("id = ?", fixture.second.ID).Count(new(model.Session))

	if err != nil || count != 1 {
		t.Fatal("single session revocation removed other devices")
	}

	var active int

	if err = database.E.DB().QueryRow("SELECT count(*) FROM oidc_tokens WHERE subject=$1 AND NOT revoked", fixture.uid).Scan(&active); err != nil || active != 1 {
		t.Fatal("single session revocation did not retain exactly the other device's token", err)
	}

	var revoked bool

	if err = database.E.DB().QueryRow("SELECT revoked FROM oidc_tokens WHERE id='console-access'").Scan(&revoked); err != nil || !revoked {
		t.Fatal("single session revocation retained its own token", err)
	}

	fixture.call("DELETE", data.StrConcat(fixture.base, "/apps/", fixture.client.ID), nil, 200)
	d := fixture.call("GET", data.StrConcat(fixture.base, "/apps"), nil, 200)

	if len(d["items"].([]any)) != 0 {
		t.Fatal("app consent retained")
	}

	fixture.call("PATCH", fixture.base, map[string]any{"email": "updated@example.test", "contacts_verified": true}, 200)
	count, err = database.E.Where("user_id = ?", fixture.stored.ID).Count(new(model.Session))

	if err != nil || count != 0 {
		t.Fatal("contact change retained sessions")
	}
}

// verifyPasswordReset 注释：验证重置密码的操作是否同时撤销授权并清除登录标识符的锁定状态
func (fixture *adminUserFixture) verifyPasswordReset() {
	t := fixture.t
	t.Helper()
	resetSession := fixture.targetSession()
	fixture.seedToken("reset-access", resetSession.ID)
	var target model.User
	if found, err := database.E.ID(fixture.stored.ID).Get(&target); err != nil || !found {
		t.Fatal("password reset user lookup", err)
	}
	ctx := context.Background()

	// 在重置当前账号的密码之前，需要先锁定其标识符
	var locks []string

	for _, contact := range []*string{target.Username, target.Email, target.Phone} {
		if contact == nil {
			continue
		}
		key := testutil.Must(cache.Key("identifier-lock", strings.ToLower(*contact)))
		if err := cache.R.Set(ctx, key, "locked", time.Minute).Err(); err != nil {
			t.Fatal(err)
		}
		locks = append(locks, key)
	}
	if len(locks) == 0 {
		t.Fatal("test user has no persisted sign-in identifier")
	}
	reset := fixture.call("POST", data.StrConcat(fixture.base, "/password"), nil, 200)
	if count, err := cache.R.Exists(ctx, locks...).Result(); err != nil || count != 0 {
		t.Fatal("password reset retained login locks", err)
	}
	var refreshed model.User

	if ok, err := database.E.ID(fixture.stored.ID).Get(&refreshed); err != nil || !ok {
		t.Fatal("reset user lookup", err)
	}

	fixture.stored = refreshed

	if !security.VerifyPassword(fixture.stored.PasswordHash, reset["initial_password"].(string)) {
		t.Fatal("reset password invalid")
	}

	count, err := database.E.Where("user_id = ?", fixture.stored.ID).Count(new(model.Session))

	if err != nil || count != 0 {
		t.Fatal("password reset retained sessions", err)
	}

	var active int

	if err = database.E.DB().QueryRow("SELECT count(*) FROM oidc_tokens WHERE subject=$1 AND NOT revoked", fixture.uid).Scan(&active); err != nil || active != 0 {
		t.Fatal("password reset retained application tokens", err)
	}
}

// verifyDisableAndDelete 检查用户过滤器、完成注销、删除级联操作以及保留审计历史记录
func (fixture *adminUserFixture) verifyDisableAndDelete() {
	t := fixture.t
	t.Helper()
	fixture.call("PATCH", fixture.base, map[string]any{"disabled": true}, 200)
	fixture.call("PATCH", fixture.base, map[string]any{"admin": true}, 409)
	filtered := fixture.call("GET", "/users?disabled=true&admin=false&q=Team%27s", nil, 200)

	if filtered["total"] != float64(1) {
		t.Fatalf("filters failed: %v", filtered)
	}
	if wildcard := fixture.call("GET", "/users?disabled=true&q=%25", nil, 200); wildcard["total"] != float64(0) {
		t.Fatal("directory search treated a percent sign as a wildcard")
	}

	fixture.call("PATCH", fixture.base, map[string]any{"disabled": false}, 200)
	fixture.targetSession()
	fixture.call("POST", data.StrConcat(fixture.base, "/logout-all"), nil, 200)
	count, err := database.E.Where("user_id = ?", fixture.stored.ID).Count(new(model.Session))

	if err != nil || count != 0 {
		t.Fatal("logout retained sessions")
	}

	logs := fixture.call("GET", data.StrConcat(fixture.base, "/audit"), nil, 200)

	if logs["total"].(float64) < 10 {
		t.Fatal("missing atomic audit events")
	}

	// 仅在注销验证后删除，并保留审计历史记录
	fixture.call("DELETE", fixture.base, map[string]any{"confirm_uid": "wrong"}, 400)
	fixture.insert(&model.Credential{ID: security.Token(), UserID: fixture.stored.ID, Name: "Delete fixture", Data: "hidden"})
	fixture.call("DELETE", fixture.base, map[string]any{"confirm_uid": fixture.uid}, 200)
	fixture.call("GET", fixture.base, nil, 404)
	count, err = database.E.Where("user_id = ?", fixture.stored.ID).Count(new(model.Credential))

	if err != nil || count != 0 {
		t.Fatal("delete did not cascade", err)
	}

	count, err = database.E.Where("target = ? AND event = ?", fixture.uid, "admin.user_deleted").Count(new(model.Audit))

	if err != nil || count != 1 {
		t.Fatal("delete audit not retained", err)
	}
}

// verifyConcurrentDemotion 检查竞争的管理员无法同时移除两个活跃角色
func (fixture *adminUserFixture) verifyConcurrentDemotion() {
	t := fixture.t
	t.Helper()
	// 并发的管理员试图互相降级时，无法同时移除两者
	var other model.User
	otherEmail := "other-console-admin@example.test"
	other = model.User{ID: security.UUID(), UID: security.UID(), Email: &otherEmail, Admin: true, TOTPSecret: "sealed-fixture"}
	fixture.insert(&other)
	otherAccount, otherAdmin, otherCSRF := security.Token(), security.Token(), security.Token()

	for _, audience := range []string{"account", "admin"} {
		token := otherAccount

		if audience == "admin" {
			token = otherAdmin
		}

		fixture.insert(
			&model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
				ID:        security.Token(),
				UserID:    other.ID,
				TokenHash: security.Digest(token),
				CSRF:      otherCSRF,
				Audience:  audience,
				MFA:       true,
				AuthTime:  time.Now(),
				ExpiresAt: time.Now().Add(time.Hour),
			},
		)
	}

	var wg sync.WaitGroup
	statuses := make(chan int, 2)

	for _, candidate := range []struct{ account, admin, csrf, uid string }{
		{fixture.accountRaw, fixture.adminRaw, fixture.actorSession.CSRF, other.UID},
		{otherAccount, otherAdmin, otherCSRF, fixture.actor.UID},
	} {
		wg.Add(1)
		go func(f struct{ account, admin, csrf, uid string }) {
			defer wg.Done()
			req := httptest.NewRequest("PATCH", data.StrConcat("http://localhost:8080/api/v1/admin/users/", f.uid), strings.NewReader(`{"admin":false}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", "http://localhost:3000")
			req.Header.Set("X-Cerunite-Client", "web")
			req.Header.Set("X-CSRF-Token", f.csrf)
			req.AddCookie(&http.Cookie{Name: "cerunite-account", Value: f.account})
			req.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: f.admin})
			resp, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

			if err != nil {
				statuses <- 500
				return
			}

			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			statuses <- resp.StatusCode
		}(candidate)
	}

	wg.Wait()
	close(statuses)
	successes := 0

	for status := range statuses {
		if status == 200 {
			successes++
		} else if status != 401 && status != 403 {
			t.Fatalf("unexpected concurrent status: %d", status)
		}
	}

	count, err := database.E.Where("id IN (?,?) AND admin = true AND disabled = false", fixture.actor.ID, other.ID).Count(new(model.User))

	if err != nil || count != 1 || successes != 1 {
		t.Fatalf("concurrent demotion left %d admins, successes %d: %v", count, successes, err)
	}
}

// testUserResponseVersions 检查连续写入是否使用持久的响应版本，并拒绝过时的编辑
func testUserResponseVersions(t *testing.T, call func(string, string, any, int) map[string]any, path string, created map[string]any) {
	t.Helper()
	version := created["updated_at"]

	for _, name := range []string{"First saved name", "Second saved name"} {
		updated := call("PATCH", path, map[string]any{"display_name": name, "expected_updated_at": version}, 200)
		stored := call("GET", path, nil, 200)["user"].(map[string]any)

		if updated["updated_at"] != stored["updated_at"] {
			t.Fatal("response version differs from the stored version", updated["updated_at"], stored["updated_at"])
		}

		version = updated["updated_at"]
	}

	call("PATCH", path, map[string]any{"display_name": "Stale edit", "expected_updated_at": created["updated_at"]}, 409)
}
