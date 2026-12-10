package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/handler/nativeauth"
	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
	"github.com/redis/go-redis/v9"
	"go.gh.ink/cask"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// nativeFixture 保留独立签发方资源以及平台交换钩子
type nativeFixture struct {
	engine       *xorm.Engine
	app          *fiber.App
	exchanges    atomic.Int32
	exchangeHook func(*identity.Connection)
}

// newNativeFixture 准备签发方、缓存和隔离平台交换回调
func newNativeFixture(t *testing.T) *nativeFixture {
	t.Helper()
	engine, address := nativeDatabase(t)
	configureNativeIssuer(t)
	configureNativeCache(t, address)
	fixture := &nativeFixture{engine: engine}
	oldExchange := nativeExchange
	t.Cleanup(func() { nativeExchange = oldExchange })
	nativeExchange = fixture.exchange
	fixture.app = nativeTestApp()
	oldSend := nativeSendCode
	t.Cleanup(func() { nativeSendCode = oldSend })
	nativeSendCode = func(ctx context.Context, identifier, binding, userID, ip string, principal auth.CodePrincipal) (string, error) {
		return fixture.sendCode(t, ctx, identifier, binding, userID, ip, principal)
	}
	return fixture
}

// nativeDatabase 打开隔离的数据库模式，并保留之前的共享引擎
func nativeDatabase(t *testing.T) (*xorm.Engine, string) {
	t.Helper()
	address := os.Getenv("CERUNITE_TEST_REDIS")
	if address == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_REDIS for platform integration tests")
	}
	engine := testutil.UsePostgreSQL(t)
	engine.SetMaxOpenConns(12)
	return engine, address
}

// configureNativeIssuer 创建签名密钥并初始化隔离的签发方
func configureNativeIssuer(t *testing.T) {
	t.Helper()
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	if e := security.Init(key, 2); e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	private, _ := rsa.GenerateKey(rand.Reader, 2048)
	raw, _ := x509.MarshalPKCS8PrivateKey(private)
	keyPath := filepath.Join(dir, "signing.pem")
	if e := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600); e != nil {
		t.Fatal(e)
	}

	configPath := filepath.Join(dir, "config.yaml")
	pattern := data.StrConcat(
		"development: true\nurls:\n  api: http://localhost:8080\n  account: http://localhost:3000\n",
		"security:\n  encryption_key: %q\n  signing_key_file: %q\n  rp_id: localhost\n",
	)
	if e := os.WriteFile(configPath, []byte(fmt.Sprintf(pattern, key, keyPath)), 0600); e != nil {
		t.Fatal(e)
	}
	if e := config.Load(configPath, nil); e != nil {
		t.Fatal(e)
	}
	oldS, oldProvider := S, Provider
	t.Cleanup(func() {
		S = oldS
		Provider = oldProvider
	})
	if e := Init(); e != nil {
		t.Fatal(e)
	}
}

// configureNativeCache 初始化测试数据缓存状态，并清除自身的速率限制键
func configureNativeCache(t *testing.T, address string) {
	t.Helper()
	oldRedis, oldCask := cache.R, cache.C
	cache.R = redis.NewClient(&redis.Options{Addr: address, DB: 7})
	t.Cleanup(func() {
		cache.R.Close()
		cache.R = oldRedis
		cache.C = oldCask
	})
	var e error
	cache.C, e = cask.New(cache.R, "cerunite")
	if e != nil {
		t.Fatal(e)
	}

	// 清除测试数据的本地速率限制
	cache.R.Del(context.Background(), testutil.Must(cache.Key("limit:native-ip", "0.0.0.0")))
}

// exchange 为请求的代码族返回一个独立的平台身份
func (fixture *nativeFixture) exchange(ctx context.Context, c *identity.Connection, code string) (*identity.MiniProgramIdentity, error) {
	fixture.exchanges.Add(1)
	if fixture.exchangeHook != nil {
		fixture.exchangeHook(c)
	}
	subject := "same-openid"
	if strings.HasPrefix(code, "other-subject") {
		subject = "other-openid"
	}
	appID := c.AppID
	if strings.HasPrefix(code, "wrong-app") {
		appID = "wrong-app"
	}
	return &identity.MiniProgramIdentity{AppSubject: identity.Subject{Platform: c.Platform, Namespace: appID, Kind: func() string {
		if strings.HasPrefix(code, "legacy-") {
			return "user_id"
		}
		return "openid"
	}(), Value: subject}}, nil
}

// nativeTestApp 注册原生端点和账号身份路由
func nativeTestApp() *fiber.App {
	app := fiber.New(fiber.Config{ErrorHandler: func(c fiber.Ctx, e error) error {
		code := 500

		if f, ok := e.(*fiber.Error); ok {
			code = f.Code
		}
		if status, _, ok := httpfault.Classify(e); ok {
			code = status
		}
		return c.Status(code).JSON(fiber.Map{"error": http.StatusText(code), "error_code": httpfault.Describe(e).Code})
	}})

	// 注册原生路由及其生产请求保护机制
	app.Use(middleware.AuditContext)
	native := nativeauth.New(BeginNativeLogin, PollNativeLogin, CancelNativeLogin, AssociateNativeLogin)
	app.Post("/native/v1/login", nativeauth.Guard, native.Begin)
	app.Post("/native/v1/result", nativeauth.Guard, native.Result)
	app.Post("/native/v1/cancel", nativeauth.Guard, native.Cancel)
	app.Post("/native/v1/interaction", nativeauth.Guard, native.Associate)

	api := app.Group("/api/v1", func(c fiber.Ctx) error {
		if c.Get("Origin") != "http://localhost:3000" || c.Get("X-Cerunite-Client") != "web" {
			return fiber.ErrForbidden
		}
		return c.Next()
	})

	// 使用测试数据中的签发方和会话保护来执行账号身份操作
	api.Get("/account/identities", middleware.RequireAccount, func(c fiber.Ctx) error {
		_, u := auth.CurrentBrowserAuthority(c.Context())
		page, err := pagehttp.Request(c, 25)
		if err != nil {
			return err
		}
		items, total, err := ListMiniIdentities(c.Context(), database.E, u.ID, page.Size, page.Offset())
		if err != nil {
			return err
		}
		return c.JSON(pagehttp.Envelope(page, items, total))
	})

	api.Delete("/account/identities/:id", middleware.RequireAccount, middleware.RequireRecent, func(c fiber.Ctx) error {
		s, u := auth.CurrentBrowserAuthority(c.Context())
		if err := UnlinkMiniIdentity(c.Context(), database.E, s, u, c.Params("id"), c.IP()); err != nil {
			return err
		}
		return c.JSON(fiber.Map{"ok": true})
	})
	app.Use(adaptor.HTTPHandlerWithContext(Handler()))
	return app
}

// insert 保持一个本地流程测试数据记录不变
func (fixture *nativeFixture) insert(t *testing.T, v any) {
	t.Helper()
	if _, e := fixture.engine.Insert(v); e != nil {
		t.Fatal(e)
	}
}

// seed 创建账号、应用和加密的委托平台连接
func (fixture *nativeFixture) seed(t *testing.T) (model.User, model.Client, *identity.Connection, *model.Session, string) {
	t.Helper()
	f := newGrantFixture(t, fixture.engine)
	f.user.PasswordHash = "usable-password-hash"
	if _, e := fixture.engine.ID(f.user.ID).Cols("password_hash").Update(&f.user); e != nil {
		t.Fatal(e)
	}

	conn := &identity.Connection{
		ID: security.Token(), Platform: "wechat", ComponentAppID: "component-test", ClientID: f.client.ID, Name: "Mini",
		AppID: data.StrConcat("app-", security.Token()), Status: "active", AuthorityEpoch: 2, UpdatedAt: time.Now().UTC(),
		AuthorisedAt: func() *time.Time { v := time.Now(); return &v }(),
	}
	grant := &identity.CustomerGrant{
		AppID: conn.AppID, Wechat: &identity.WechatGrant{
			AppID: conn.AppID, AccessToken: "access", RefreshToken: "refresh", ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	sealed, e := identity.SealConnectionGrant(conn, grant)
	if e != nil {
		t.Fatal(e)
	}
	conn.SealedCredentials = sealed
	fixture.insert(t, conn)

	accountRaw := security.Token()
	f.session.TokenHash = security.Digest(accountRaw)
	if _, e := fixture.engine.ID(f.session.ID).Cols("token_hash").Update(&f.session); e != nil {
		t.Fatal(e)
	}
	return f.user, f.client, conn, &f.session, accountRaw
}

// sendCode 存储一个带有固定测试验证码的限定范围 OTP 质询
func (fixture *nativeFixture) sendCode(
	t *testing.T, ctx context.Context, identifier, binding, userID, ip string, principal auth.CodePrincipal,
) (string, error) {
	purpose, audience := "mini_link", "native"
	if principal.ClientID != repository.AuditRecord(ctx, "", "", "", "").ClientID || len(principal.SubjectHash) != 64 {
		t.Fatal("unscoped code")
	}
	id := security.Token()
	stamp := ""
	if userID != "" {
		u, err := repository.ByID(ctx, userID)
		if err != nil {
			return "", err
		}
		stamp = auth.AuthStamp(u)
	}
	challenge := auth.CodeChallenge{
		Identifier: identifier, Purpose: purpose, Hash: testutil.Must(security.MAC(data.StrConcat(id, ":123456"))), Browser: security.Digest(binding),
		Audience: audience, UserID: userID, Stamp: stamp, ClientID: repository.AuditRecord(ctx, "", "", "", "").ClientID,
	}
	return id, cache.Put(ctx, "code", id, challenge, 10*time.Minute)
}
