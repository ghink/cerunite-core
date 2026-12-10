package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"github.com/gofiber/fiber/v3"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/json"
	"xorm.io/xorm"
)

// supportFixture 将经过身份验证的授权绑定到一个限定的临时密码版本
func supportFixture(t *testing.T, engine *xorm.Engine) grantFixture {
	t.Helper()
	f := newGrantFixture(t, engine)
	deadline := time.Now().UTC().Add(90 * time.Second).Truncate(time.Microsecond)
	f.user.TemporaryPasswordHash, f.user.TemporaryPasswordExpiresAt = "fixture-hash", &deadline

	if _, err := engine.ID(f.user.ID).Cols("temporary_password_hash", "temporary_password_expires_at").Update(&f.user); err != nil {
		t.Fatal(err)
	}

	f.session.Proof.TemporaryPassword = true
	f.session.Method, f.session.SupportStamp, f.session.ExpiresAt = "temporary-password", auth.SupportStamp(&f.user), deadline

	if _, err := engine.ID(f.session.ID).Cols("authentication", "method", "support_stamp", "expires_at").Update(&f.session); err != nil {
		t.Fatal(err)
	}

	f.request.Authenticate(&f.session, &f.user)
	return f
}

// rotateSupportFixture 使用原始账号密码替换浏览器凭证
func rotateSupportFixture(t *testing.T, engine *xorm.Engine, f *grantFixture) *model.Session {
	t.Helper()
	bearer := security.Token()

	if _, err := engine.Exec("UPDATE sessions SET token_hash=? WHERE id=?", security.Digest(bearer), f.session.ID); err != nil {
		t.Fatal(err)
	}

	app := testutil.App()
	var created *model.Session
	app.Post("/login", func(c fiber.Ctx) error {
		var err error
		_, created, _, err = auth.ReplaceBrowserSession(c.Context(), browsertransport.Authentication(c), &f.user, auth.PrimaryEvidence(model.FactorPassword), nil)
		return err
	})
	request := httptest.NewRequest("POST", "http://localhost/login", nil)
	request.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: bearer})
	response, err := app.Test(request)

	if err != nil {
		t.Fatal(err)
	}

	response.Body.Close()

	if response.StatusCode != 200 || created == nil || created.ID != f.session.ID || created.SupportStamp != "" {
		t.Fatal("original login did not rotate the browser authority")
	}

	return created
}

// testSupportProvenance 验证延迟发放、刷新快照以及独立的原始密码授权
func testSupportProvenance(t *testing.T, engine *xorm.Engine, storage *Storage) {
	f := supportFixture(t, engine)
	ctx := withProtocolState(context.Background(), protocolRequestState{lifetime: &grantLifetime{}})
	encoded, err := json.Marshal(&f.request)

	if err != nil {
		t.Fatal(err)
	}

	if _, err = engine.Exec(
		"INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,?)",
		f.request.ID,
		string(encoded),
		time.Now().Add(time.Minute),
	); err != nil {
		t.Fatal(err)
	}

	// 从存储的支持请求中发放授权，并检查其较短的截止日期
	code := security.Token()

	if err = storage.SaveAuthCode(ctx, f.request.ID, code); err != nil {
		t.Fatal(err)
	}

	access, refresh, expiry, err := storage.CreateAccessAndRefreshTokens(ctx, &f.request, "")

	if err != nil || expiry.After(f.session.ExpiresAt) {
		t.Fatal("support access escaped its deadline", err)
	}

	stale, err := storage.TokenRequestByRefreshToken(ctx, refresh)

	if err != nil {
		t.Fatal(err)
	}

	original := rotateSupportFixture(t, engine, &f)
	delayed, err := storage.AuthRequestByCode(ctx, code)

	if err != nil {
		t.Fatal(err)
	}

	_, delayedRefresh, _, err := storage.CreateAccessAndRefreshTokens(ctx, delayed, "")

	if err != nil {
		t.Fatal("unrevoked delayed support grant rejected", err)
	}

	loaded, err := storage.TokenRequestByRefreshToken(ctx, delayedRefresh)

	if err != nil || !loaded.(*TokenData).SupportExpiresAt.Equal(f.session.ExpiresAt) || loaded.(*TokenData).AbsoluteExpiry.After(f.session.ExpiresAt) {
		t.Fatal("delayed code lost its immutable support deadline", err)
	}

	client := &Client{lifetime: protocolState(ctx).lifetime}

	if validity := client.IDTokenLifetime(); validity > 90*time.Second || validity <= 0 {
		t.Fatal("identity assertion outlived the support authority", validity)
	}

	ordinary := f.request
	ordinary.Authenticate(original, &f.user)
	ordinaryAccess, ordinaryRefresh, _, err := storage.CreateAccessAndRefreshTokens(ctx, &ordinary, "")

	if err != nil {
		t.Fatal(err)
	}

	revokeSupportFixture(t, engine, &f.user)
	assertSupportRevoked(t, storage, &f.request, stale.(*TokenData), access, refresh)

	if _, err := storage.TokenRequestByRefreshToken(ctx, delayedRefresh); err == nil {
		t.Fatal("delayed token family escaped support revocation")
	}

	if _, _, err := storage.loadAccess(ctx, ordinaryAccess, f.user.UID); err != nil {
		t.Fatal("support revocation removed original-password access", err)
	}

	if _, err := storage.TokenRequestByRefreshToken(ctx, ordinaryRefresh); err != nil {
		t.Fatal("support revocation removed original-password refresh", err)
	}
}

// revokeSupportFixture 应用与管理员支持移除相同的锁定修订更改和授权撤销功能
func revokeSupportFixture(t *testing.T, engine *xorm.Engine, user *model.User) {
	t.Helper()
	tx := engine.NewSession()
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE users SET temporary_password_hash='',temporary_password_expires_at=NULL WHERE id=?", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := repository.RevokeSupportGrants(context.Background(), tx, user); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// assertSupportRevoked 验证每一个旧支持凭证的服务器端使用，并拒绝这些使用
func assertSupportRevoked(t *testing.T, storage *Storage, request *Request, stale *TokenData, access, refresh string) {
	t.Helper()
	ctx := context.Background()
	if _, _, err := storage.loadAccess(ctx, access, request.Subject); err == nil {
		t.Fatal("revoked support access accepted")
	}
	if _, err := storage.TokenRequestByRefreshToken(ctx, refresh); err == nil {
		t.Fatal("revoked support refresh accepted")
	}
	if _, _, _, err := storage.CreateAccessAndRefreshTokens(ctx, stale, refresh); err == nil {
		t.Fatal("stale refresh snapshot escaped revision revocation")
	}
	if _, _, err := storage.CreateAccessToken(ctx, request); err == nil {
		t.Fatal("unredeemed support request escaped revision revocation")
	}
	if err := storage.SetUserinfoFromRequest(ctx, new(protocol.UserInfo), request, []string{"openid"}); err == nil {
		t.Fatal("revoked support proof issued fresh identity claims")
	}
}
