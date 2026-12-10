package handler

import (
	"context"
	"database/sql"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/handler/browserauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"github.com/pquerna/otp/totp"
	"go.gh.ink/toolbox/data"
)

// reauthenticationBrowser 使用历史通行密钥创建一个管理员账号
func reauthenticationBrowser(t *testing.T, app *fiber.App) (*model.User, *model.Session, *credentialBrowser) {
	t.Helper()
	hash, err := security.HashPassword("Original-password-2026!")

	if err != nil {
		t.Fatal(err)
	}

	email := data.StrConcat(security.UID(), "@example.test")
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, PasswordHash: hash, Admin: true}
	raw := security.Token()
	s := &model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: true},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(raw),
		CSRF:      security.Token(),
		Audience:  "account",
		MFA:       true,
		Method:    "passkey",
		AuthTime:  time.Now().Add(-time.Hour),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	for _, item := range []any{u, s} {
		if _, err := database.E.Insert(item); err != nil {
			t.Fatal(err)
		}
	}

	t.Cleanup(func() { database.E.ID(u.ID).Delete(new(model.User)) })
	b := &credentialBrowser{
		t:       t,
		app:     app,
		csrf:    s.CSRF,
		cookies: map[string]*http.Cookie{auth.CookieName("account"): {Name: auth.CookieName("account"), Value: raw}},
	}
	return u, s, b
}

// testReauthenticationAuthority 验证密码更新、新的 TOTP 令牌提升以及事务性回滚操作
func testReauthenticationAuthority(t *testing.T, app *fiber.App) {
	u, s, b := reauthenticationBrowser(t, app)
	var stored model.Session
	if found, err := database.E.ID(s.ID).Get(&stored); err != nil || !found {
		t.Fatal("original session was not stored", err)
	}

	// 仅通过密码更新就能取代原有的验证因素，无法提升安全性
	previous := b.cookies[auth.CookieName("account")]
	result := b.request("/auth/reauth", map[string]any{"password": "Original-password-2026!"}, 200)
	var renewed model.Session

	if found, err := database.E.ID(s.ID).Get(&renewed); err != nil || !found || renewed.MFA || renewed.Method != "password" || !auth.Recent(&renewed) {
		t.Fatal("password renewal did not replace historical MFA", err)
	}
	assertAccountRenewalSecrets(t, b, previous, &stored, &renewed, result)

	b.request("/admin-auth/elevate", map[string]any{}, 403)

	// 一个全新的认证器代码仅能建立一次当前的多因素认证
	u.TOTPSecret, _ = security.Seal("JBSWY3DPEHPK3PXP")

	if _, err := database.E.ID(u.ID).Cols("totp_secret").Update(u); err != nil {
		t.Fatal(err)
	}

	code, err := totp.GenerateCode("JBSWY3DPEHPK3PXP", time.Now())

	if err != nil {
		t.Fatal(err)
	}

	b.request("/auth/reauth", map[string]any{"password": "Original-password-2026!", "code": code}, 200)
	renewed = model.Session{}
	found, err := database.E.ID(s.ID).Get(&renewed)
	current := renewed.MFA && renewed.Proof.Second == model.FactorTOTP && renewed.Method == "password+totp" && auth.Recent(&renewed)

	if err != nil || !found || !current {
		t.Fatal("fresh TOTP did not establish current MFA", err)
	}

	b.request("/auth/reauth", map[string]any{"password": "Original-password-2026!", "code": code}, 400)
	b.request("/admin-auth/elevate", map[string]any{}, 200)
	assertIndependentAdminRenewal(t, u, b)

	// 拒绝的写入操作和并发的凭据更改都不会改变权限
	t.Run("audit rejection", func(t *testing.T) { testReauthenticationRollback(t, app, false) })
	t.Run("commit rejection", func(t *testing.T) { testReauthenticationRollback(t, app, true) })
	for _, change := range []string{"password revision", "bearer rotation", "MFA withdrawal"} {
		t.Run(change, func(t *testing.T) { testReauthenticationConcurrentChange(t, app, change) })
	}
}

// assertAccountRenewalSecrets 验证 Cookie 和 CSRF 轮换，无需更改会话身份或有效期
func assertAccountRenewalSecrets(t *testing.T, browser *credentialBrowser, previous *http.Cookie, original, renewed *model.Session, result map[string]any) {
	t.Helper()
	current := browser.cookies[previous.Name]
	if current == nil || current.Value == previous.Value || !current.HttpOnly || renewed.TokenHash != security.Digest(current.Value) {
		t.Fatal("account renewal did not deliver the stored replacement bearer as an HTTP-only cookie")
	}
	if result["ok"] != true || result["csrf_token"] != renewed.CSRF || renewed.CSRF == "" || renewed.CSRF == original.CSRF {
		t.Fatal("account renewal did not return the stored replacement CSRF token")
	}
	cookieLifetime := time.Duration(current.MaxAge) * time.Second
	if renewed.ID != original.ID || !renewed.ExpiresAt.Equal(original.ExpiresAt) ||
		cookieLifetime <= 0 || (time.Until(original.ExpiresAt)-cookieLifetime).Abs() > 3*time.Second {
		t.Fatal("account renewal changed the session identity or expiry")
	}
	stale := &credentialBrowser{t: t, app: browser.app, csrf: original.CSRF, cookies: map[string]*http.Cookie{previous.Name: previous}}
	stale.request("/auth/logout", nil, 401)
	stale.cookies[previous.Name] = current
	stale.request("/auth/logout", nil, 403)
}

// assertIndependentAdminRenewal 验证更改管理员密钥是否会保留账号持有者信息
func assertIndependentAdminRenewal(t *testing.T, user *model.User, browser *credentialBrowser) {
	t.Helper()
	accountName, adminName := auth.CookieName("account"), auth.CookieName("admin")
	account, previous := browser.cookies[accountName], browser.cookies[adminName]
	oldCSRF := browser.csrf
	recovery := &model.RecoveryCode{UserID: user.ID, Hash: testutil.Must(security.MAC(data.StrConcat("recovery:", user.ID, ":admin-renewal-fixture")))}
	if _, err := database.E.Insert(recovery); err != nil {
		t.Fatal(err)
	}
	result := browser.request("/admin-auth/reauth", map[string]any{"password": "Original-password-2026!", "code": "admin-renewal-fixture"}, 200)
	current := browser.cookies[adminName]
	if current == nil || current.Value == previous.Value || browser.cookies[accountName].Value != account.Value ||
		browser.csrf == "" || browser.csrf == oldCSRF || result["csrf_token"] != browser.csrf {
		t.Fatal("administrator renewal did not rotate secrets independently of the account session")
	}
	stale := &credentialBrowser{t: t, app: browser.app, csrf: oldCSRF,
		cookies: map[string]*http.Cookie{accountName: account, adminName: previous}}
	stale.request("/admin-auth/logout", nil, 401)
	stale.cookies[adminName] = current
	stale.request("/admin-auth/logout", nil, 403)
}

// testReauthenticationConcurrentChange 验证被阻止的请求，重新验证已提交的凭据和验证因素权限
func testReauthenticationConcurrentChange(t *testing.T, app *fiber.App, change string) {
	t.Helper()
	u, s, _ := reauthenticationBrowser(t, app)
	s.AuthTime = time.Now().UTC().Truncate(time.Microsecond)

	if _, err := database.E.ID(s.ID).Cols("auth_time").Update(s); err != nil {
		t.Fatal(err)
	}

	// 保持账号行不变，使得捕获的请求在竞争性的更改之后等待
	before := auditSnapshot(t, u, "auth.reauthenticated")
	locker, err := database.E.DB().DB.Begin()

	if err != nil {
		t.Fatal(err)
	}

	defer locker.Rollback()
	var pid int

	if err := locker.QueryRow("SELECT pg_backend_pid() FROM users WHERE id=$1 FOR UPDATE", u.ID).Scan(&pid); err != nil {
		t.Fatal(err)
	}

	// 在请求被阻塞时提交更改，并检查其结果
	finished := startCapturedReauthentication(u, s, change)
	waitReauthenticationLock(t, pid)
	commitReauthenticationChange(t, locker, u.ID, s.ID, change)
	result := <-finished

	if result.err != nil {
		t.Fatal(result.err)
	}

	defer result.response.Body.Close()
	assertReauthenticationRejected(t, u, s, before, change, result.response.StatusCode)
}

// reauthenticationOutcome 包含从捕获的权限请求中获得的完整响应
type reauthenticationOutcome struct {
	response *http.Response
	err      error
}

// startCapturedReauthentication 以原始的请求权限开始续约或升级
func startCapturedReauthentication(u *model.User, s *model.Session, change string) <-chan reauthenticationOutcome {
	probe := testutil.App()
	probe.Post("/api/v1/admin-auth/elevate", browsertransport.AdminAudience, func(c fiber.Ctx) error {
		browsertransport.BindAuthority(c, s, u)

		if change == "MFA withdrawal" {
			return browserauth.ElevateRecent(c)
		}

		current, user := auth.CurrentBrowserAuthority(c.Context())
		request := auth.BrowserAuthentication{Browser: browsertransport.Binding(c), Address: c.IP()}
		input := auth.Reauthentication{Password: "Original-password-2026!"}
		if _, _, err := auth.Reauthenticate(c.Context(), input, request, current, user); err != nil {
			return err
		}

		return c.SendStatus(http.StatusOK)
	})
	finished := make(chan reauthenticationOutcome, 1)
	go func() {
		response, err := probe.Test(
			httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/v1/admin-auth/elevate", nil),
			fiber.TestConfig{Timeout: 10 * time.Second},
		)
		finished <- reauthenticationOutcome{response, err}
	}()
	return finished
}

// commitReauthenticationChange 提交冲突的凭据或验证因素更新
func commitReauthenticationChange(t *testing.T, locker *sql.Tx, userID, sessionID, change string) {
	t.Helper()
	statement := "UPDATE users SET password_hash='changed-fixture' WHERE id=$1"
	resource := userID

	if change == "bearer rotation" {
		statement, resource = "UPDATE sessions SET token_hash='changed-fixture' WHERE id=$1", sessionID
	} else if change == "MFA withdrawal" {
		statement, resource = "UPDATE sessions SET authentication='{\"version\":1,\"primary\":\"password\"}',mfa=false,method='password' WHERE id=$1", sessionID
	}

	if _, err := locker.Exec(statement, resource); err != nil {
		t.Fatal(err)
	}

	if err := locker.Commit(); err != nil {
		t.Fatal(err)
	}
}

// assertReauthenticationRejected 在凭证被拒绝后，验证响应和持久状态
func assertReauthenticationRejected(t *testing.T, u *model.User, s *model.Session, before auditSecuritySnapshot, change string, status int) {
	t.Helper()
	want := http.StatusBadRequest

	if change == "MFA withdrawal" {
		want = http.StatusForbidden
	}

	if status != want {
		t.Fatalf("stale proof returned %d, want %d", status, want)
	}

	after := auditSnapshot(t, u, "auth.reauthenticated")

	if after.audits != before.audits || after.deliveries != before.deliveries {
		t.Fatal("stale proof created an audit or delivery")
	}

	var live model.Session

	if found, err := database.E.ID(s.ID).Get(
		&live,
	); err != nil || !found || !live.AuthTime.Equal(s.AuthTime) || change != "MFA withdrawal" && (!live.MFA || live.Method != "passkey") {
		t.Fatal("stale proof renewed session authority", err)
	}

	var administrators int

	if err := database.E.DB().QueryRow("SELECT count(*) FROM sessions WHERE user_id=$1 AND audience='admin'", u.ID).Scan(
		&administrators,
	); err != nil || administrators != 0 {
		t.Fatal("stale MFA created administrator authority", err)
	}
}

// waitReauthenticationLock 等待直到 PostgreSQL 确认请求已被凭据事务阻塞
func waitReauthenticationLock(t *testing.T, pid int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		err := database.E.DB().QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", pid).Scan(&waiting)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("request did not reach the locked credential revision")
		case <-ticker.C:
		}
	}
}

// testReauthenticationRollback 验证被拒绝的审计记录，并允许推迟的提交操作，使得持久因素权限不受影响
func testReauthenticationRollback(t *testing.T, app *fiber.App, deferred bool) {
	t.Helper()
	u, session, b := reauthenticationBrowser(t, app)
	before := auditSnapshot(t, u, "auth.reauthenticated")
	oldCookie := b.cookies[auth.CookieName("account")]

	if _, err := database.E.Exec(`CREATE FUNCTION reject_reauthentication_audit() RETURNS trigger LANGUAGE plpgsql
		AS $$ BEGIN RAISE EXCEPTION 'reauthentication fixture unavailable'; END $$`); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if _, err := database.E.Exec("DROP FUNCTION reject_reauthentication_audit() CASCADE"); err != nil {
			t.Error(err)
		}
	})
	trigger := `CREATE TRIGGER reject_reauthentication_audit BEFORE INSERT ON audits FOR EACH ROW
		WHEN (NEW.event='auth.reauthenticated') EXECUTE FUNCTION reject_reauthentication_audit()`
	if deferred {
		trigger = `CREATE CONSTRAINT TRIGGER reject_reauthentication_audit AFTER INSERT ON audits DEFERRABLE INITIALLY DEFERRED
			FOR EACH ROW WHEN (NEW.event='auth.reauthenticated') EXECUTE FUNCTION reject_reauthentication_audit()`
	}

	if _, err := database.E.Exec(trigger); err != nil {
		t.Fatal(err)
	}

	b.request("/auth/reauth", map[string]any{"password": "Original-password-2026!"}, 500)

	if after := auditSnapshot(t, u, "auth.reauthenticated"); after != before {
		t.Fatal("rejected reauthentication changed durable credentials or authority")
	}
	var unchanged model.Session
	if found, err := database.E.ID(session.ID).Get(&unchanged); err != nil || !found || unchanged.TokenHash != session.TokenHash ||
		unchanged.CSRF != session.CSRF || b.cookies[oldCookie.Name].Value != oldCookie.Value || b.csrf != session.CSRF {
		t.Fatal("rejected reauthentication changed the session secrets", err)
	}
}
