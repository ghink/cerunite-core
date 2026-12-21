package oidc

import (
	"database/sql"
	"fmt"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// grantFixture 持有一个账号、一个应用、一个浏览器会话以及一个授权请求
type grantFixture struct {
	user    model.User
	client  model.Client
	session model.Session
	request Request
}

// newGrantFixture 创建一个独立的账号、应用和授权数据库测试数据
func newGrantFixture(t *testing.T, engine *xorm.Engine) grantFixture {
	t.Helper()
	return newGrantFixtureForUID(t, engine, security.UID())
}

// newGrantFixtureForUID 使用指定的公开标识符构造授权数据，便于校验迁入账号的主体
func newGrantFixtureForUID(t *testing.T, engine *xorm.Engine, uid string) grantFixture {
	t.Helper()
	email := data.StrConcat(uid, "@example.com")
	f := grantFixture{
		user: model.User{ID: security.UUID(), UID: uid, Email: &email},
		client: model.Client{ID: security.Token(), Name: "Test", Kind: "public",
			Redirects: []string{"https://app.example.com/callback"}, LogoutRedirects: []string{}},
	}

	if _, err := engine.Insert(&f.user); err != nil {
		t.Fatal(err)
	}

	if _, err := engine.Insert(&f.client); err != nil {
		t.Fatal(err)
	}

	f.session = model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID: security.Token(), UserID: f.user.ID, TokenHash: security.Digest(security.Token()), CSRF: security.Token(),
		Audience: "account", Method: "password", AuthTime: time.Now().UTC().Truncate(time.Microsecond), ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, err := engine.Insert(&f.session); err != nil {
		t.Fatal(err)
	}

	if _, err := engine.Exec("INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,?)", f.user.ID, f.client.ID, `["openid","offline_access"]`); err != nil {
		t.Fatal(err)
	}

	f.request = Request{
		Proof: f.session.Proof, ID: security.Token(), Subject: f.user.UID, SessionID: f.session.ID, AuthTime: f.session.AuthTime, Complete: true,
		Auth: protocol.AuthRequest{ClientID: f.client.ID, RedirectURI: f.client.Redirects[0], Scopes: []string{"openid", "offline_access"}},
	}
	return f
}

// waitBlocked 观察并发操作达到预期的 PostgreSQL 锁等待时间
func waitBlocked(t *testing.T, db *sql.DB, app, query string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var found bool
		lockQuery := "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND query LIKE $2)"
		err := db.QueryRow(lockQuery, app, data.StrConcat("%", query, "%")).Scan(&found)
		if err != nil {
			t.Fatal(err)
		}
		if found {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("concurrent database operation did not reach expected lock wait")
}

// awaitError 等待有限并发测试数据操作结果
func awaitError(t *testing.T, result <-chan error) error {
	t.Helper()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("concurrent operation did not finish")
		return nil
	}
}

// TestOIDCIssuanceSerialisesWithRevocation 验证 OIDC 签发和撤销操作按顺序执行
func TestOIDCIssuanceSerialisesWithRevocation(t *testing.T) {
	fixture := newIssuanceFixture(t)
	t.Run("support grants end at the support deadline", fixture.verifySupportDeadline)
	t.Run("support provenance survives SSO rotation", func(t *testing.T) { testSupportProvenance(t, fixture.engine, fixture.storage) })
	t.Run("consent audit atomicity", func(t *testing.T) { testConsentAuditAtomicity(t, fixture.engine, fixture.storage) })
	t.Run("back-channel logout", func(t *testing.T) { testLogoutSessions(t, fixture.engine, fixture.storage) })
	t.Run("SSO reauthentication", func(t *testing.T) { testSSOReauthentication(t, fixture.engine, fixture.storage) })
	t.Run("durable replay revocation", func(t *testing.T) { testDurableReplayRevocation(t, fixture.engine, fixture.storage) })
	t.Run("unavailable refresh leaves access active", func(t *testing.T) { testUnavailableRefreshKeepsFamily(t, fixture.engine, fixture.storage) })
	t.Run("bounded revocation claims", func(t *testing.T) { testFamilyClaimDefersPendingWork(t, fixture.engine) })
	t.Run("code redemption family", func(t *testing.T) { testCodeFamilyRevocation(t, fixture, false) })
	t.Run("concurrent code redemption family", func(t *testing.T) { testCodeFamilyRevocation(t, fixture, true) })
	t.Run("replay intent serialises with rotation", func(t *testing.T) { testReplayIntentSerialisation(t, fixture.engine, fixture.storage, fixture.schema) })

	t.Run("logout invalidates in-flight initial issuance", fixture.verifyLogoutDuringIssuance)
	t.Run("consent revocation invalidates authorisation code", fixture.verifyConsentDuringIssuance)
	t.Run("disabled client rejects blocked issuance", fixture.verifyDisabledClientDuringIssuance)
	t.Run("removed redirect rejects blocked code exchange", fixture.verifyRedirectDuringIssuance)
	t.Run("application token policy is enforced at issuance", fixture.verifyApplicationPolicy)
	t.Run("standard profile and address respect consent scopes", fixture.verifyConsentScopes)
	t.Run("browser origin normalises registered callback and preserves a letters-only subject", fixture.verifyBrowserOrigin)
	t.Run("browser origin follows the granted native port", fixture.verifyNativeBrowserOrigin)
	t.Run("family revoke catches concurrent rotation", fixture.verifyFamilyRotationRevocation)
	t.Run("single session revocation keeps another session's access and refresh grants", fixture.verifySessionIsolation)
	t.Run("session revocation catches a rotation already in flight", fixture.verifySessionRotationRevocation)
	t.Run("refresh can outlive browser session", fixture.verifyOfflineRefresh)
}

// verifySupportDeadline 检查访问权限和刷新期限是否未超过支持截止日期
func (fixture *issuanceFixture) verifySupportDeadline(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	deadline := time.Now().UTC().Add(3 * time.Minute).Truncate(time.Microsecond)
	f.user.TemporaryPasswordHash, f.user.TemporaryPasswordExpiresAt = "support-test", &deadline

	if _, err := fixture.engine.ID(f.user.ID).Cols("temporary_password_hash", "temporary_password_expires_at").Update(&f.user); err != nil {
		t.Fatal(err)
	}

	// 携带凭证和截止日期以进行初始令牌发放
	f.session.SupportStamp, f.session.ExpiresAt = auth.SupportStamp(&f.user), deadline
	f.session.Method = "temporary-password"
	f.session.Proof.TemporaryPassword = true
	f.request.Authenticate(&f.session, &f.user)

	if _, err := fixture.engine.ID(f.session.ID).Cols("authentication", "support_stamp", "expires_at", "method").Update(&f.session); err != nil {
		t.Fatal(err)
	}

	_, refresh, expiry, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, &f.request, "")

	if err != nil || expiry.After(deadline) {
		t.Fatal("access outlived support session", expiry, err)
	}

	var storedExpiry time.Time
	query := "SELECT expires_at FROM oidc_refresh WHERE hash=$1"

	if err := fixture.engine.DB().DB.QueryRow(query, security.Digest(refresh)).Scan(&storedExpiry); err != nil || storedExpiry.After(deadline) {
		t.Fatal("refresh outlived support session", err)
	}

	loaded, err := fixture.storage.TokenRequestByRefreshToken(fixture.ctx, refresh)

	if err != nil {
		t.Fatal(err)
	}

	update := "UPDATE oidc_refresh SET expires_at=clock_timestamp()-interval '1 second' WHERE hash=?"

	if _, err := fixture.engine.Exec(update, security.Digest(refresh)); err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, loaded, refresh); err == nil {
		t.Fatal("expired support refresh accepted")
	}
}

// verifyLogoutDuringIssuance 在用户锁定状态下，验证会话移除的验证过程
func (fixture *issuanceFixture) verifyLogoutDuringIssuance(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	tx, err := fixture.engine.DB().DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SELECT id FROM users WHERE id=$1 FOR UPDATE", f.user.ID); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		_, _, err := fixture.storage.CreateAccessToken(fixture.ctx, &f.request)
		result <- err
	}()
	waitBlocked(t, fixture.admin, fixture.schema, "SELECT id,disabled FROM users")
	if _, err := tx.Exec("DELETE FROM sessions WHERE user_id=$1", f.user.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if awaitError(t, result) == nil {
		t.Fatal("issued a token after logout")
	}
}

// verifyConsentDuringIssuance 在授权码等待用户解锁时，检查是否移除授权同意
func (fixture *issuanceFixture) verifyConsentDuringIssuance(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	tx, err := fixture.engine.DB().DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SELECT id FROM users WHERE id=$1 FOR UPDATE", f.user.ID); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		_, _, err := fixture.storage.CreateAccessToken(fixture.ctx, &f.request)
		result <- err
	}()
	waitBlocked(t, fixture.admin, fixture.schema, "SELECT id,disabled FROM users")
	if _, err := tx.Exec("DELETE FROM consents WHERE user_id=$1", f.user.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if awaitError(t, result) == nil {
		t.Fatal("issued a token after consent revocation")
	}
}

// verifyDisabledClientDuringIssuance 在客户端锁定等待期间，检查客户端是否处于禁用状态
func (fixture *issuanceFixture) verifyDisabledClientDuringIssuance(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	tx, err := fixture.engine.DB().DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SELECT id FROM oidc_clients WHERE id=$1 FOR UPDATE", f.client.ID); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		_, _, err := fixture.storage.CreateAccessToken(fixture.ctx, &f.request)
		result <- err
	}()
	waitBlocked(t, fixture.admin, fixture.schema, "FROM oidc_clients WHERE id=$1 FOR SHARE")
	if _, err := tx.Exec("UPDATE oidc_clients SET disabled=true WHERE id=$1", f.client.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if awaitError(t, result) == nil {
		t.Fatal("issued a token for disabled client")
	}
}

// verifyRedirectDuringIssuance 在客户端锁等待期间，检查回调的移除
func (fixture *issuanceFixture) verifyRedirectDuringIssuance(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	tx, err := fixture.engine.DB().DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SELECT id FROM oidc_clients WHERE id=$1 FOR UPDATE", f.client.ID); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		_, _, err := fixture.storage.CreateAccessToken(fixture.ctx, &f.request)
		result <- err
	}()
	waitBlocked(t, fixture.admin, fixture.schema, "FROM oidc_clients WHERE id=$1 FOR SHARE")
	if _, err := tx.Exec("UPDATE oidc_clients SET redirects=$1 WHERE id=$2", `["https://replacement.example.com/callback"]`, f.client.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if awaitError(t, result) == nil {
		t.Fatal("issued a token for a callback removed during exchange")
	}
}

// verifyApplicationPolicy 在颁发过程中，验证多因素认证（MFA）以及应用的令牌生命周期
func (fixture *issuanceFixture) verifyApplicationPolicy(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	f.client.AccessTokenSeconds = 120
	f.client.RefreshTokenDays = 2
	f.client.RequireMFA = true

	if _, e := fixture.engine.ID(f.client.ID).Cols("access_token_seconds", "refresh_token_days", "require_mfa").Update(&f.client); e != nil {
		t.Fatal(e)
	}

	if _, _, e := fixture.storage.CreateAccessToken(fixture.ctx, &f.request); e == nil {
		t.Fatal("MFA policy bypassed")
	}

	// 在重试应用策略之前，明确建立第二个验证因素
	f.session.Proof.Second = model.FactorTOTP

	if _, err := fixture.engine.ID(f.session.ID).Cols("authentication").Update(&f.session); err != nil {
		t.Fatal(err)
	}

	f.request.Authenticate(&f.session, &f.user)
	id, refresh, expiry, e := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, &f.request, "")

	if e != nil {
		t.Fatal(e)
	}

	if d := time.Until(expiry); d > 121*time.Second || d < 115*time.Second {
		t.Fatal("incorrect access TTL", d)
	}

	request, e := fixture.storage.TokenRequestByRefreshToken(fixture.ctx, refresh)

	if e != nil {
		t.Fatal(e)
	}

	if d := time.Until(request.(*TokenData).AbsoluteExpiry); d > 49*time.Hour || d < 47*time.Hour {
		t.Fatal("incorrect refresh TTL", d)
	}

	if id == "" {
		t.Fatal("no access token")
	}
}

// verifyConsentScopes 验证个人资料声明与授权同意的范围是否一致
func (fixture *issuanceFixture) verifyConsentScopes(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	username := "scope_user"
	f.user.Username = &username
	f.user.DisplayName = "Test Name"
	f.user.Profile = map[string]any{"given_name": "Jane", "locale": "zh-CN", "address": map[string]any{"country": "CN"}}
	f.user.CustomData = map[string]any{"private_note": "never-release"}
	if _, err := fixture.engine.ID(f.user.ID).Cols("username", "display_name", "profile", "custom_data").Update(&f.user); err != nil {
		t.Fatal(err)
	}

	minimal := new(protocol.UserInfo)
	if err := fixture.storage.claims(fixture.ctx, minimal, f.user.UID, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	if minimal.GivenName != "" || minimal.PreferredUsername != "" || minimal.Address != nil {
		t.Fatal("profile released without scope")
	}

	profile := new(protocol.UserInfo)
	if err := fixture.storage.claims(fixture.ctx, profile, f.user.UID, []string{"openid", "profile"}); err != nil {
		t.Fatal(err)
	}
	if profile.GivenName != "Jane" || profile.PreferredUsername != username || profile.Locale == nil || profile.Address != nil {
		t.Fatal("profile scope boundary failed")
	}

	address := new(protocol.UserInfo)
	if err := fixture.storage.claims(fixture.ctx, address, f.user.UID, []string{"openid", "address"}); err != nil {
		t.Fatal(err)
	}
	if address.Address == nil || address.Address.Country != "CN" || address.GivenName != "" {
		t.Fatal("address scope boundary failed")
	}
}

// verifyBrowserOrigin 验证可信来源可读取纯字母主体，并拒绝未注册的来源
func (fixture *issuanceFixture) verifyBrowserOrigin(t *testing.T) {
	f := newGrantFixtureForUID(t, fixture.engine, "abcdefghijkl")
	f.client.Redirects = []string{"https://APP.Example.com:0443/callback"}
	if _, err := fixture.engine.ID(f.client.ID).Cols("redirects").Update(&f.client); err != nil {
		t.Fatal(err)
	}
	f.request.Auth.RedirectURI = f.client.Redirects[0]
	id, _, err := fixture.storage.CreateAccessToken(fixture.ctx, &f.request)
	if err != nil {
		t.Fatal(err)
	}
	info := new(protocol.UserInfo)
	if err := fixture.storage.SetUserinfoFromToken(fixture.ctx, info, id, f.user.UID, "https://app.example.com"); err != nil {
		t.Fatal("normalised browser origin was denied", err)
	}
	if info.Subject != f.user.UID {
		t.Fatal("wrong subject")
	}
	if err := fixture.storage.SetUserinfoFromToken(fixture.ctx, new(protocol.UserInfo), id, f.user.UID, "https://attacker.example.com"); err == nil {
		t.Fatal("unregistered origin accepted")
	}
}

// verifyNativeBrowserOrigin 验证用户信息与用于令牌颁发的原生回调相匹配
func (fixture *issuanceFixture) verifyNativeBrowserOrigin(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	f.client.ApplicationType = "native"
	f.client.Redirects = []string{"http://127.0.0.1:15100/callback"}
	if _, err := fixture.engine.ID(f.client.ID).Cols("application_type", "redirects").Update(&f.client); err != nil {
		t.Fatal(err)
	}
	f.request.Auth.RedirectURI = "http://127.0.0.1:15200/callback"
	id, _, err := fixture.storage.CreateAccessToken(fixture.ctx, &f.request)
	if err != nil {
		t.Fatal(err)
	}
	info := new(protocol.UserInfo)
	if err := fixture.storage.SetUserinfoFromToken(fixture.ctx, info, id, f.user.UID, "http://127.0.0.1:15200"); err != nil || info.Subject != f.user.UID {
		t.Fatal("the granted native origin could not read its profile", err)
	}
	if err := fixture.storage.SetUserinfoFromToken(fixture.ctx, info, id, f.user.UID, "http://127.0.0.1:15300"); err == nil {
		t.Fatal("a port unrelated to the grant could read the profile")
	}
}

// verifyFamilyRotationRevocation 验证家族撤销是否与正在等待刷新行的轮换相冲突
func (fixture *issuanceFixture) verifyFamilyRotationRevocation(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	_, refresh, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, &f.request, "")
	if err != nil {
		t.Fatal(err)
	}
	request, err := fixture.storage.TokenRequestByRefreshToken(fixture.ctx, refresh)
	if err != nil {
		t.Fatal(err)
	}
	data := request.(*TokenData)

	// 在观察签发方和撤销者锁定顺序的同时，保持刷新行不变
	blocker, err := fixture.engine.DB().DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err := blocker.Exec("SELECT hash FROM oidc_refresh WHERE hash=$1 FOR UPDATE", security.Digest(refresh)); err != nil {
		t.Fatal(err)
	}

	issued := make(chan error, 1)
	go func() {
		_, _, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, data, refresh)
		issued <- err
	}()
	waitBlocked(t, fixture.admin, fixture.schema, "SELECT used,revoked FROM oidc_refresh")

	revoked := make(chan error, 1)
	go func() { revoked <- fixture.storage.revokeFamily(fixture.ctx, data.Family) }()
	waitBlocked(t, fixture.admin, fixture.schema, "SELECT id FROM users WHERE uid=(SELECT subject")

	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := awaitError(t, issued); err != nil {
		t.Fatal(err)
	}
	if err := awaitError(t, revoked); err != nil {
		t.Fatal(err)
	}

	for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
		var active int
		query := fmt.Sprint("SELECT count(*) FROM ", table, " WHERE family=$1 AND NOT revoked")
		if err := fixture.engine.DB().DB.QueryRow(query, data.Family).Scan(&active); err != nil || active != 0 {
			t.Fatalf("%s escaped revocation: %d %v", table, active, err)
		}
	}
}

// verifySessionIsolation 在撤销和回滚操作时不影响其他会话
func (fixture *issuanceFixture) verifySessionIsolation(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	other := f.session
	other.ID, other.TokenHash = security.Token(), security.Digest(security.Token())
	if _, err := fixture.engine.Insert(&other); err != nil {
		t.Fatal(err)
	}
	otherRequest := f.request
	otherRequest.SessionID = other.ID
	access, refresh, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, &f.request, "")
	if err != nil {
		t.Fatal(err)
	}

	otherAccess, otherRefresh, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, &otherRequest, "")
	if err != nil {
		t.Fatal(err)
	}
	staleRefreshRequest, err := fixture.storage.TokenRequestByRefreshToken(fixture.ctx, refresh)
	if err != nil {
		t.Fatal(err)
	}

	// 比较所选会话的回滚和已提交的撤销操作
	tx := fixture.engine.NewSession()
	defer tx.Close()

	if err = tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if ok, err := repository.RevokeSession(fixture.ctx, tx, &f.user, f.session.ID); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if _, _, err = fixture.storage.loadAccess(fixture.ctx, access, f.user.UID); err != nil {
		t.Fatal("rollback revoked access", err)
	}

	if err = tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if ok, err := repository.RevokeSession(fixture.ctx, tx, &f.user, f.session.ID); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, _, err = fixture.storage.loadAccess(fixture.ctx, access, f.user.UID); err == nil {
		t.Fatal("revoked session retained access")
	}
	if _, err = fixture.storage.TokenRequestByRefreshToken(fixture.ctx, refresh); err == nil {
		t.Fatal("revoked session retained refresh")
	}
	if _, _, _, err = fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, staleRefreshRequest, refresh); err == nil {
		t.Fatal("stale refresh snapshot escaped revocation")
	}

	if _, _, err = fixture.storage.loadAccess(fixture.ctx, otherAccess, f.user.UID); err != nil {
		t.Fatal("other session lost access", err)
	}
	request, err := fixture.storage.TokenRequestByRefreshToken(fixture.ctx, otherRefresh)
	if err != nil {
		t.Fatal("other session lost refresh", err)
	}
	if _, _, _, err = fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, request, otherRefresh); err != nil {
		t.Fatal("other session cannot rotate", err)
	}
}

// verifySessionRotationRevocation 验证正在进行的刷新轮换中的会话撤销情况
func (fixture *issuanceFixture) verifySessionRotationRevocation(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	_, refresh, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, &f.request, "")
	if err != nil {
		t.Fatal(err)
	}
	request, err := fixture.storage.TokenRequestByRefreshToken(fixture.ctx, refresh)
	if err != nil {
		t.Fatal(err)
	}

	// 在观察签发方和撤销者锁定顺序的同时，保持刷新行不变
	blocker, err := fixture.engine.DB().DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err = blocker.Exec("SELECT hash FROM oidc_refresh WHERE hash=$1 FOR UPDATE", security.Digest(refresh)); err != nil {
		t.Fatal(err)
	}

	issued := make(chan error, 1)
	go func() {
		_, _, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, request, refresh)
		issued <- err
	}()
	waitBlocked(t, fixture.admin, fixture.schema, "SELECT used,revoked FROM oidc_refresh")

	revoked := make(chan error, 1)
	go func() {
		// 在获取用户锁定后，撤销会话
		tx := fixture.engine.NewSession()
		defer tx.Close()
		if err := tx.Begin(); err != nil {
			revoked <- err
			return
		}
		defer tx.Rollback()

		if _, err := repository.RevokeSession(fixture.ctx, tx, &f.user, f.session.ID); err != nil {
			revoked <- err
			return
		}
		revoked <- tx.Commit()
	}()
	waitBlocked(t, fixture.admin, fixture.schema, `FROM "users"%FOR UPDATE`)

	if err = blocker.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = awaitError(t, issued); err != nil {
		t.Fatal(err)
	}
	if err = awaitError(t, revoked); err != nil {
		t.Fatal(err)
	}

	for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
		var active int
		query := data.StrConcat("SELECT count(*) FROM ", table, " WHERE session_id=$1 AND NOT revoked")
		if err := fixture.engine.DB().QueryRow(query, f.session.ID).Scan(&active); err != nil || active != 0 {
			t.Fatalf("%s escaped device revocation: %d %v", table, active, err)
		}
	}
}

// verifyOfflineRefresh 在浏览器会话超时后，验证刷新发行的合法性
func (fixture *issuanceFixture) verifyOfflineRefresh(t *testing.T) {
	f := newGrantFixture(t, fixture.engine)
	_, refresh, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, &f.request, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.engine.Where("id = ?", f.session.ID).Delete(new(model.Session)); err != nil {
		t.Fatal(err)
	}
	request, err := fixture.storage.TokenRequestByRefreshToken(fixture.ctx, refresh)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, request, refresh); err != nil {
		t.Fatal("valid offline refresh required a browser session", err)
	}
}
