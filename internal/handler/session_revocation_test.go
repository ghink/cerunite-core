package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/json"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testSessionRevocation 验证事务回滚情况，以及哪些设备会话和授权被撤销
func testSessionRevocation(t *testing.T, app *fiber.App) {
	insert := func(value any) {
		t.Helper()

		if _, err := database.E.Insert(value); err != nil {
			t.Fatal(err)
		}
	}
	email, otherEmail := "sessions@example.test", "other-sessions@example.test"
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Admin: true}
	insert(u)
	other := &model.User{ID: security.UUID(), UID: security.UID(), Email: &otherEmail}
	insert(other)

	// 同时验证本地设备和独立设备
	current, raw := newRevocationSession(t, u, "account")
	admin, adminToken := newRevocationSession(t, u, "admin")
	otherAdmin, _ := newRevocationSession(t, u, "admin")
	target, _ := newRevocationSession(t, u, "account")
	retained, _ := newRevocationSession(t, u, "account")
	foreign, _ := newRevocationSession(t, other, "account")
	client := &model.Client{ID: security.Token(), Name: "Session test", Kind: "public", Redirects: []string{}, LogoutRedirects: []string{}}
	insert(client)

	seedRevocationGrants(t, client, u, other, []*model.Session{current, target, retained, foreign})

	send := func(id string, expected int) *http.Response {
		return sendSessionRevocation(t, app, current, raw, adminToken, id, expected)
	}

	check := func(session *model.Session, active bool) {
		t.Helper()
		checkRevocationSession(t, session, active)

		for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
			var revoked bool

			if err := database.E.DB().QueryRow(data.StrConcat("SELECT revoked FROM ", table, " WHERE session_id=$1"), session.ID).Scan(&revoked); err != nil ||
				revoked == active {
				t.Fatal(table, "grant state", revoked, err)
			}
		}
	}
	// 其他用户的不透明 ID 具有幂等响应，但没有实际效果
	send(foreign.ID, 200)
	check(foreign, true)

	if _, err := database.E.Exec(data.StrConcat(
		"CREATE FUNCTION session_revoke_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE ",
		"EXCEPTION 'test audit failure'; END; $$;\nCREATE TRIGGER session_revoke_audit_failure BEFORE INSERT ON ",
		"audits FOR EACH ROW WHEN (NEW.event='account.session_revoke') EXECUTE FUNCTION ",
		"session_revoke_audit_failure()",
	)); err != nil {
		t.Fatal(err)
	}

	defer database.E.Exec("DROP TRIGGER IF EXISTS session_revoke_audit_failure ON audits; DROP FUNCTION IF EXISTS session_revoke_audit_failure()")
	send(current.ID, 500)
	check(current, true)
	checkRevocationSession(t, admin, true)
	check(retained, true)

	if _, err := database.E.Exec("DROP TRIGGER session_revoke_audit_failure ON audits"); err != nil {
		t.Fatal(err)
	}

	send(target.ID, 200)
	check(target, false)
	check(retained, true)
	check(current, true)
	checkRevocationSession(t, admin, true)
	check(foreign, true)
	var audits int

	if err := database.E.DB().QueryRow("SELECT count(*) FROM audits WHERE event='account.session_revoke' AND actor=$1 AND target=$1", u.UID).Scan(
		&audits,
	); err != nil || audits != 1 {
		t.Fatal("revocation audit was not atomic", audits, err)
	}

	response := send(current.ID, 200)
	cleared := map[string]bool{}
	for _, cookie := range response.Cookies() {
		cleared[cookie.Name] = cookie.MaxAge < 0
	}
	if !cleared["cerunite-account"] || !cleared["cerunite-admin"] {
		t.Fatal("current browser session cookies were not cleared")
	}

	check(current, false)
	checkRevocationSession(t, admin, false)
	checkRevocationSession(t, otherAdmin, true)
	check(retained, true)
	send(retained.ID, 401)
}

// newRevocationSession 为设备插入一个账号或提升权限的管理员会话
func newRevocationSession(t *testing.T, user *model.User, audience string) (*model.Session, string) {
	t.Helper()
	raw := security.Token()
	proof := model.NewAuthenticationProof(model.FactorPassword)
	if audience == "admin" {
		proof.Second = model.FactorTOTP
	}
	s := &model.Session{
		ID: security.Token(), UserID: user.ID, TokenHash: security.Digest(raw), CSRF: security.Token(),
		Audience: audience, Proof: proof, Method: proof.Method(), MFA: proof.HasMFA(),
		AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}
	if _, err := database.E.Insert(s); err != nil {
		t.Fatal(err)
	}
	return s, raw
}

// checkRevocationSession 验证所选会话是否仍被存储
func checkRevocationSession(t *testing.T, session *model.Session, active bool) {
	t.Helper()
	exists, err := database.E.ID(session.ID).Exist(new(model.Session))
	if err != nil || exists != active {
		t.Fatal("session state", exists, err)
	}
}

// seedRevocationGrants 将访问凭证和刷新凭证绑定到每个撤销测试数据会话中
func seedRevocationGrants(t *testing.T, client *model.Client, u, other *model.User, sessions []*model.Session) {
	t.Helper()
	for _, session := range sessions {
		uid := u.UID

		if session.UserID == other.ID {
			uid = other.UID
		}

		for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
			key := "id"

			if table == "oidc_refresh" {
				key = "hash"
			}

			if _, err := database.E.Exec(
				data.StrConcat("INSERT INTO ", table, "(", key, ",subject,client_id,family,data,expires_at,session_id) VALUES(?,?,?,?,'{}',now()+interval '1 hour',?)"),
				session.ID,
				uid,
				client.ID,
				session.ID,
				session.ID,
			); err != nil {
				t.Fatal(err)
			}
		}
	}

}

// sendSessionRevocation 向浏览器相关的会话撤销发送请求，并检查其响应
func sendSessionRevocation(t *testing.T, app *fiber.App, current *model.Session, raw, adminToken, id string, expected int) *http.Response {

	t.Helper()
	req := httptest.NewRequest("DELETE", data.StrConcat("http://localhost:8080/api/v1/account/sessions/", id), nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("X-CSRF-Token", current.CSRF)
	req.AddCookie(&http.Cookie{Name: "cerunite-account", Value: raw})
	req.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: adminToken})
	response, err := app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Fatal(err)
	}

	body, _ := io.ReadAll(response.Body)
	response.Body.Close()

	if response.StatusCode != expected {
		t.Fatalf("revoke got %d want %d: %s", response.StatusCode, expected, body)
	}
	if expected == http.StatusOK {
		var result struct {
			Data struct {
				CurrentEnded *bool `json:"current_session_ended"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &result); err != nil || result.Data.CurrentEnded == nil || *result.Data.CurrentEnded != (id == current.ID) {
			t.Fatal("revocation reported the wrong current session outcome", err)
		}
	}

	return response

}
