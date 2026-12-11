package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/gofiber/fiber/v3"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// logoutTransport 处理独立的依赖方注销请求
type logoutTransport func(*http.Request) (*http.Response, error)

// RoundTrip 提供配置的隔离 HTTP 传输响应
func (f logoutTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// testLogoutSessions 执行会话撤销和依赖方注销绑定操作
func testLogoutSessions(t *testing.T, engine *xorm.Engine, s *Storage) {
	fixture := &logoutFixture{engine: engine, storage: s, ctx: context.Background(), grant: newGrantFixture(t, engine),
		endpoint: "https://rp.example.com/backchannel"}
	fixture.verifyInitialGrant(t)
	fixture.prepareOtherDevice(t)
	fixture.verifySessionRevocation(t)
	fixture.prepareDelivery(t)
	fixture.verifyDeliveryRetries(t)
	fixture.verifyObsoleteDestination(t)
	t.Run("consent reauthorization uses a new RP sid", fixture.verifyRenewedConsent)
}

// logoutFixture 持有两台设备并观察注销后的投递状态
type logoutFixture struct {
	engine       *xorm.Engine
	storage      *Storage
	ctx          context.Context
	grant        grantFixture
	endpoint     string
	access       string
	originalSID  string
	other        model.Session
	otherRequest Request
	otherAccess  string
	tx           *xorm.Session
	key          *rsa.PrivateKey
	client       *http.Client
	calls        int
	seenJTI      string
}

// verifyInitialGrant 验证独立的 RP 标识符并确保刷新连续性
func (fixture *logoutFixture) verifyInitialGrant(t *testing.T) {
	t.Helper()

	if _, err := fixture.engine.Exec("UPDATE oidc_clients SET backchannel_logout_uri=? WHERE id=?", fixture.endpoint, fixture.grant.client.ID); err != nil {
		t.Fatal(err)
	}

	var refresh string
	var err error
	fixture.access, refresh, _, err = fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, &fixture.grant.request, "")

	if err != nil {
		t.Fatal(err)
	}

	fixture.originalSID = fixture.grant.request.LogoutSessionID

	if len(fixture.originalSID) != 43 || fixture.originalSID == fixture.grant.session.ID {
		t.Fatal("missing independent RP sid")
	}

	info := new(protocol.UserInfo)
	err = fixture.storage.SetUserinfoFromRequest(fixture.ctx, info, &fixture.grant.request, []string{"openid"})

	if err != nil || info.Claims["sid"] != fixture.originalSID {
		t.Fatal("ID token sid missing", err)
	}

	loaded, err := fixture.storage.TokenRequestByRefreshToken(fixture.ctx, refresh)

	if err != nil {
		t.Fatal(err)
	}

	if _, _, _, err = fixture.storage.CreateAccessAndRefreshTokens(fixture.ctx, loaded, refresh); err != nil || logoutSID(loaded) != fixture.originalSID {
		t.Fatal("refresh changed sid", err)
	}
}

// prepareOtherDevice 检查设备分离和不匹配的浏览器注销操作
func (fixture *logoutFixture) prepareOtherDevice(t *testing.T) {
	t.Helper()
	fixture.other = fixture.grant.session
	fixture.other.ID = security.Token()
	fixture.other.TokenHash = security.Digest(security.Token())

	if _, err := fixture.engine.Insert(&fixture.other); err != nil {
		t.Fatal(err)
	}

	fixture.otherRequest = fixture.grant.request
	fixture.otherRequest.SessionID = fixture.other.ID
	var err error
	fixture.otherAccess, _, err = fixture.storage.CreateAccessToken(fixture.ctx, &fixture.otherRequest)

	if err != nil || fixture.otherRequest.LogoutSessionID == fixture.originalSID {
		t.Fatal("device sid collision", err)
	}

	wrongBrowser := WithBrowser(fixture.ctx, &fixture.other, &fixture.grant.user, "")
	request := &op.EndSessionRequest{
		UserID: fixture.grant.user.UID, ClientID: fixture.grant.client.ID,
		RedirectURI:       data.StrConcat(config.Get().URLs.Account, "/login"),
		IDTokenHintClaims: &protocol.IDTokenClaims{SessionID: fixture.originalSID},
	}

	if redirect, err := fixture.storage.TerminateSessionFromRequest(wrongBrowser, request); err != nil || redirect != request.RedirectURI {
		t.Fatal("ID token from another device did not return harmlessly", err)
	}
}

// verifySessionRevocation 验证回滚、已撤销的操作以及幂等性的注销任务
func (fixture *logoutFixture) verifySessionRevocation(t *testing.T) {
	t.Helper()
	fixture.tx = fixture.engine.NewSession()
	t.Cleanup(func() { fixture.tx.Close() })

	if err := fixture.tx.Begin(); err != nil {
		t.Fatal(err)
	}

	if _, err := repository.RevokeSession(fixture.ctx, fixture.tx, &fixture.grant.user, fixture.grant.session.ID); err != nil {
		t.Fatal(err)
	}

	if err := fixture.tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	var count int

	if err := fixture.engine.DB().DB.QueryRow("SELECT count(*) FROM oidc_logout_jobs WHERE sid=$1", fixture.originalSID).Scan(&count); err != nil || count != 0 {
		t.Fatal("rolled-back logout escaped", err)
	}

	// 撤销所选设备的权限，并保留其他设备的访问权限
	if err := fixture.tx.Begin(); err != nil {
		t.Fatal(err)
	}

	if _, err := repository.RevokeSession(fixture.ctx, fixture.tx, &fixture.grant.user, fixture.grant.session.ID); err != nil {
		t.Fatal(err)
	}

	if err := fixture.tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if _, _, err := fixture.storage.loadAccess(fixture.ctx, fixture.access, fixture.grant.user.UID); err == nil {
		t.Fatal("ended access remained valid")
	}

	if _, _, err := fixture.storage.loadAccess(fixture.ctx, fixture.otherAccess, fixture.grant.user.UID); err != nil {
		t.Fatal("other device revoked", err)
	}

	if err := fixture.engine.DB().DB.QueryRow("SELECT count(*) FROM oidc_logout_jobs WHERE sid=$1", fixture.originalSID).Scan(&count); err != nil || count != 1 {
		t.Fatal("missing durable logout job", err)
	}

	if err := fixture.tx.Begin(); err != nil {
		t.Fatal(err)
	}

	scope := repository.RPSessionScope{Subject: fixture.grant.user.UID, SessionID: fixture.grant.session.ID}
	if err := repository.EndRPSessions(t.Context(), database.TransactionOf(fixture.tx), scope); err != nil {
		t.Fatal(err)
	}

	if err := fixture.tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if err := fixture.engine.DB().DB.QueryRow("SELECT count(*) FROM oidc_logout_jobs WHERE sid=$1", fixture.originalSID).Scan(&count); err != nil || count != 1 {
		t.Fatal("logout was not idempotent", err)
	}
}

// prepareDelivery 安装签名快照并验证回传通道传输
func (fixture *logoutFixture) prepareDelivery(t *testing.T) {
	t.Helper()
	var err error
	fixture.key, err = rsa.GenerateKey(rand.Reader, 2048)

	if err != nil {
		t.Fatal(err)
	}

	fixture.storage.keys.Store(&keyState{signer: signingKey{key: fixture.key, id: "test-logout"}})
	fixture.client = &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
		return fixture.serveDelivery(t, r)
	})}
}

// serveDelivery 验证注销 JWT，并返回配置的重试响应
func (fixture *logoutFixture) serveDelivery(t *testing.T, r *http.Request) (*http.Response, error) {
	t.Helper()
	fixture.calls++

	if r.URL.String() != fixture.endpoint || r.Method != "POST" || r.Header.Get("Cookie") != "" {
		t.Fatal("wrong logout request")
	}

	raw, _ := io.ReadAll(r.Body)
	form, e := url.ParseQuery(string(raw))

	if e != nil || len(form["logout_token"]) != 1 {
		t.Fatal("wrong form", e)
	}

	signed, e := jose.ParseSignedCompact(form.Get("logout_token"), []jose.SignatureAlgorithm{jose.RS256})

	if e != nil {
		t.Fatal(e)
	}

	if signed.Signatures[0].Header.ExtraHeaders["typ"] != "logout+jwt" || signed.Signatures[0].Header.KeyID != "test-logout" {
		t.Fatal("wrong token purpose")
	}

	// 验证已签署的声明，每次尝试时都需要一个新的标识符
	payload, e := signed.Verify(&fixture.key.PublicKey)

	if e != nil {
		t.Fatal(e)
	}

	var claims map[string]any

	if json.Unmarshal(payload, &claims) != nil {
		t.Fatal("invalid claims")
	}

	events, ok := claims["events"].(map[string]any)

	if !ok || events["http://schemas.openid.net/event/backchannel-logout"] == nil || claims["sid"] != fixture.originalSID ||
		claims["sub"] != fixture.grant.user.UID || claims["aud"] != fixture.grant.client.ID || claims["nonce"] != nil ||
		claims["exp"].(float64)-claims["iat"].(float64) != 120 || time.Now().Unix()-int64(claims["iat"].(float64)) > 3 {
		t.Fatal("invalid logout claims")
	}

	if fixture.seenJTI == claims["jti"] {
		t.Fatal("retry reused jti")
	}

	fixture.seenJTI = claims["jti"].(string)
	status := 503

	if fixture.calls > 1 {
		status = 200
	}

	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("ignored")), Header: http.Header{}}, nil
}

// verifyDeliveryRetries 检查临时失败，然后重新发送带有签名的新重试请求
func (fixture *logoutFixture) verifyDeliveryRetries(t *testing.T) {
	t.Helper()

	if err := fixture.storage.drainLogout(fixture.ctx, fixture.client); err != nil {
		t.Fatal(err)
	}

	var state string
	query := "SELECT state FROM oidc_logout_jobs WHERE sid=$1"

	if err := fixture.engine.DB().DB.QueryRow(query, fixture.originalSID).Scan(&state); err != nil || state != "pending" || fixture.calls != 1 {
		t.Fatal("temporary error not retried", state, fixture.calls, err)
	}

	if _, err := fixture.engine.Exec(
		"UPDATE oidc_logout_jobs SET next_attempt_at=now(),updated_at=now()-interval '11 seconds' WHERE sid=?",
		fixture.originalSID,
	); err != nil {
		t.Fatal(err)
	}

	if err := fixture.storage.drainLogout(fixture.ctx, fixture.client); err != nil {
		t.Fatal(err)
	}

	if err := fixture.engine.DB().DB.QueryRow(query, fixture.originalSID).Scan(&state); err != nil || state != "delivered" || fixture.calls != 2 {
		t.Fatal("retry not delivered", state, fixture.calls, err)
	}
}

// verifyObsoleteDestination 在注销后验证取消操作，并替换元数据
func (fixture *logoutFixture) verifyObsoleteDestination(t *testing.T) {
	t.Helper()
	var state string

	if _, err := fixture.engine.Exec("UPDATE oidc_logout_jobs SET state='pending',next_attempt_at=now() WHERE sid=?", fixture.originalSID); err != nil {
		t.Fatal(err)
	}

	if _, err := fixture.engine.Exec("UPDATE oidc_clients SET logout_version=logout_version+1 WHERE id=?", fixture.grant.client.ID); err != nil {
		t.Fatal(err)
	}

	if err := fixture.storage.drainLogout(fixture.ctx, fixture.client); err != nil {
		t.Fatal(err)
	}

	query := "SELECT state FROM oidc_logout_jobs WHERE sid=$1"

	if err := fixture.engine.DB().DB.QueryRow(query, fixture.originalSID).Scan(&state); err != nil || state != "cancelled" || fixture.calls != 2 {
		t.Fatal("obsolete notification sent", state, fixture.calls, err)
	}
}

// verifyRenewedConsent 在获得授权同意后，检查最终尝试次数限制和新的 RP 标识符
func (fixture *logoutFixture) verifyRenewedConsent(t *testing.T) {
	t.Helper()
	var state string
	// 在结束其他设备的 RP 绑定之前，恢复之前的版本
	if _, err := fixture.engine.Exec("UPDATE oidc_clients SET logout_version=logout_version-1 WHERE id=?", fixture.grant.client.ID); err != nil {
		t.Fatal(err)
	}

	// 恢复已过期的最终租约，并保留投递尝试限制
	update := "UPDATE oidc_logout_jobs SET state='processing',attempts=8,lease_until=now()-interval '1 second' WHERE sid=?"

	if _, err := fixture.engine.Exec(update, fixture.originalSID); err != nil {
		t.Fatal(err)
	}

	if err := fixture.storage.drainLogout(fixture.ctx, fixture.client); err != nil {
		t.Fatal(err)
	}

	query := "SELECT state FROM oidc_logout_jobs WHERE sid=$1"

	if err := fixture.engine.DB().DB.QueryRow(query, fixture.originalSID).Scan(&state); err != nil || state != "failed" || fixture.calls != 2 {
		t.Fatal("crashed final lease exceeded send limit", state, fixture.calls, err)
	}

	before := fixture.otherRequest.LogoutSessionID

	if err := fixture.tx.Begin(); err != nil {
		t.Fatal(err)
	}

	scope := repository.RPSessionScope{Subject: fixture.grant.user.UID, SessionID: fixture.other.ID, ClientID: fixture.grant.client.ID}
	if err := repository.EndRPSessions(t.Context(), database.TransactionOf(fixture.tx), scope); err != nil {
		t.Fatal(err)
	}

	if err := fixture.tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if _, _, err := fixture.storage.CreateAccessToken(fixture.ctx, &fixture.otherRequest); err != nil || fixture.otherRequest.LogoutSessionID == before {
		t.Fatal("old logout can affect new RP session", err)
	}
}

// testSSOReauthentication 测试浏览器重新验证及逻辑 SSO 会话的连续性
func testSSOReauthentication(t *testing.T, engine *xorm.Engine, s *Storage) {
	f := newGrantFixture(t, engine)
	oldBearer := security.Token()

	if _, err := engine.Exec("UPDATE sessions SET token_hash=? WHERE id=?", security.Digest(oldBearer), f.session.ID); err != nil {
		t.Fatal(err)
	}

	access, _, err := s.CreateAccessToken(context.Background(), &f.request)

	if err != nil {
		t.Fatal(err)
	}

	other := newGrantFixture(t, engine)
	app := testutil.App()
	var created *model.Session
	var bearer string
	app.Post("/reauth", func(c fiber.Ctx) error {
		var err error
		_, created, bearer, err = auth.ReplaceBrowserSession(
			c.Context(), browsertransport.Authentication(c), &f.user, auth.PrimaryEvidence(model.FactorPassword), nil,
		)
		return err
	})
	app.Post("/switch", func(c fiber.Ctx) error {
		_, _, _, err := auth.ReplaceBrowserSession(
			c.Context(), browsertransport.Authentication(c), &other.user, auth.PrimaryEvidence(model.FactorPassword), nil,
		)
		return err
	})

	// 使用新的 bearer 重新验证相同的逻辑浏览器会话
	request := httptest.NewRequest("POST", "http://localhost/reauth", nil)
	request.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: oldBearer})
	response, err := app.Test(request)

	if err != nil {
		t.Fatal(err)
	}

	response.Body.Close()

	if response.StatusCode != 200 || created == nil || created.ID != f.session.ID || created.TokenHash == security.Digest(oldBearer) || bearer == oldBearer {
		t.Fatal("reauthentication broke logical SSO session or reused bearer")
	}

	if _, _, err = s.loadAccess(context.Background(), access, f.user.UID); err != nil {
		t.Fatal("reauthentication logged out RP", err)
	}

	// 切换账号并验证原始依赖方会话结束
	request = httptest.NewRequest("POST", "http://localhost/switch", nil)
	request.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: bearer})
	response, err = app.Test(request)

	if err != nil {
		t.Fatal(err)
	}

	response.Body.Close()

	if response.StatusCode != 200 {
		t.Fatal("account switch failed", response.StatusCode)
	}

	if _, _, err = s.loadAccess(context.Background(), access, f.user.UID); err == nil {
		t.Fatal("old account's application token survived account switch")
	}

	var ended bool
	query := "SELECT ended_at IS NOT NULL FROM oidc_rp_sessions WHERE sid=$1"

	if err = engine.DB().DB.QueryRow(query, f.request.LogoutSessionID).Scan(&ended); err != nil || !ended {
		t.Fatal("account switch missed RP logout", err)
	}
}
