package admin

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/handler/platformauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// testPlatform 提供受控的委托授权和验证结果
type testPlatform struct {
	platform     string
	exchanges    atomic.Int32
	hook         func()
	validateHook func()
}

// AppID 返回测试数据平台应用标识符
func (p *testPlatform) AppID() string { return "test-component" }

// AuthorisationURL 返回测试数据中的授权地址
func (p *testPlatform) AuthorisationURL(_ context.Context, callback, state string) (string, error) {
	endpoint := "https://platform.example.test/authorize?"
	if p.platform == "wechat" {
		endpoint = "https://mp.weixin.qq.com/cgi-bin/componentloginpage?"
	}
	return data.StrConcat(endpoint, url.Values{"redirect_uri": {callback}, "state": {state}}.Encode()), nil
}

// Exchange 返回配置的测试数据授权信息
func (p *testPlatform) Exchange(_ context.Context, code string) (*identity.CustomerGrant, error) {
	p.exchanges.Add(1)
	if p.hook != nil {
		p.hook()
	}
	appID := data.StrConcat("customer-", p.platform)
	if code == "wrong-app" {
		appID = "different-app"
	}
	g := &identity.CustomerGrant{AppID: appID}
	if p.platform == "wechat" {
		g.Wechat = &identity.WechatGrant{AppID: appID, AccessToken: "secret-access", RefreshToken: "secret-refresh", ExpiresAt: time.Now().Add(time.Hour)}
	} else {
		g.Alipay = &identity.AlipayGrant{AppID: appID, Token: "secret-access", RefreshToken: "secret-refresh"}
	}
	return g, nil
}

// Validate 验证测试数据授权信息
func (p *testPlatform) Validate(_ context.Context, g *identity.CustomerGrant) (*identity.CustomerGrant, error) {
	if p.validateHook != nil {
		p.validateHook()
	}
	return g, nil
}

// platformFixture 拥有管理员权限，负责路由和管控平台操作
type platformFixture struct {
	engine      *xorm.Engine
	app         *fiber.App
	adminRoutes fiber.Router
	actor       *model.User
	account     *model.Session
	admin       *model.Session
	accountRaw  string
	adminRaw    string
	wechat      *testPlatform
	alipay      *testPlatform
}

// newPlatformFixture 准备隔离的存储、管理员权限和路由
func newPlatformFixture(t *testing.T) *platformFixture {
	t.Helper()
	engine, address := platformTestDatabase(t)
	configurePlatformTest(t, address)
	wechat, alipay := &testPlatform{platform: "wechat"}, &testPlatform{platform: "alipay"}
	previous := platformFor
	platformFor = func(_ *xorm.Session, platform string) (platformOperator, error) {
		if platform == "wechat" {
			return wechat, nil
		}
		if platform == "alipay" {
			return alipay, nil
		}
		return nil, nil
	}
	t.Cleanup(func() { platformFor = previous })
	fixture := &platformFixture{engine: engine, wechat: wechat, alipay: alipay}
	fixture.prepareAdministrator(t)
	fixture.registerRoutes(t)
	return fixture
}

// platformTestDatabase 创建独立的平台管理模式
func platformTestDatabase(t *testing.T) (*xorm.Engine, string) {
	t.Helper()
	address := os.Getenv("CERUNITE_TEST_REDIS")
	if address == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_REDIS for platform integration tests")
	}
	engine := testutil.UsePostgreSQL(t)
	return engine, address
}

// configurePlatformTest 初始化加密、配置以及独立的 Redis 客户端
func configurePlatformTest(t *testing.T, address string) {
	t.Helper()
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))
	if err := security.Init(key, 2); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	pattern := data.StrConcat(
		"development: true\nurls:\n  api: http://localhost:8080\n  account: http://localhost:3000\n",
		"security:\n  encryption_key: %q\n  signing_key_file: unused.pem\n  rp_id: localhost\n",
	)
	if err := os.WriteFile(path, []byte(fmt.Sprintf(pattern, key)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}

	cache.R = redis.NewClient(&redis.Options{Addr: address, DB: 8})
	t.Cleanup(func() {
		cache.R.Close()
		cache.R = nil
	})
	if err := cache.R.Ping(context.Background()).Err(); err != nil {
		t.Fatal(err)
	}
}

// insert 保留管理员或授权连接的测试数据记录
func (fixture *platformFixture) insert(t *testing.T, value any) {
	t.Helper()
	if _, err := fixture.engine.Insert(value); err != nil {
		t.Fatal(err)
	}
}

// prepareAdministrator 创建管理员、账号会话和目标应用
func (fixture *platformFixture) prepareAdministrator(t *testing.T) {
	t.Helper()
	email := "admin@example.test"
	fixture.actor = &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Admin: true, TOTPSecret: "test-sealed-factor"}
	fixture.insert(t, fixture.actor)
	fixture.accountRaw, fixture.adminRaw = security.Token(), security.Token()
	fixture.account = &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID: security.Token(), UserID: fixture.actor.ID, TokenHash: security.Digest(fixture.accountRaw), CSRF: security.Token(),
		Audience: "account", MFA: true, AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}
	fixture.admin = &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
		ID: security.Token(), UserID: fixture.actor.ID, TokenHash: security.Digest(fixture.adminRaw), CSRF: security.Token(),
		Audience: "admin", MFA: true, AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}
	fixture.insert(t, fixture.account)
	fixture.insert(t, fixture.admin)
	fixture.insert(t, &model.Client{ID: "mini", Name: "Mini", Kind: "public"})
}

// clearPlatformFixtureLimits 仅移除一次性测试数据的公共路由计数器
func clearPlatformFixtureLimits(address string) {
	returnKey := testutil.Must(cache.Key("limit:platform-return-ip", address))
	launchKey := testutil.Must(cache.Key("limit:platform-launch-ip", address))
	_ = cache.R.Del(context.Background(), returnKey, launchKey).Err()
}

// registerRoutes 注册浏览器管理路由，并负责其速率限制清理工作
func (fixture *platformFixture) registerRoutes(t *testing.T) {
	t.Helper()
	fixture.app = testutil.App()
	var firstRequest sync.Once
	remoteIP := ""
	fixture.app.Use(func(c fiber.Ctx) error {
		c.SetContext(database.WithEngine(c.Context(), fixture.engine))
		firstRequest.Do(func() {
			remoteIP = c.IP()
			clearPlatformFixtureLimits(remoteIP)
		})
		return c.Next()
	})
	t.Cleanup(func() {
		if remoteIP != "" {
			clearPlatformFixtureLimits(remoteIP)
		}
	})

	fixture.app.Use(middleware.AuditContext)
	fixture.adminRoutes = fixture.app.Group("/api/v1/admin", func(c fiber.Ctx) error {
		c.SetContext(middleware.WithRejectionAudit(c.Context(), middleware.RejectionAudit{Scope: middleware.AuditBrowser}))
		return c.Next()
	}, browsertransport.AdminAudience, middleware.RequireAdmin)
	fixture.adminRoutes.Get("/mini-programs", Connections)
	fixture.adminRoutes.Post("/mini-programs", middleware.RequireRecent, CreateConnection)
	fixture.adminRoutes.Post("/mini-programs/:id/authorize", middleware.RequireRecent, AuthoriseConnection)
	fixture.adminRoutes.Post("/mini-programs/:id/activate", middleware.RequireRecent, ActivateConnection)
	fixture.adminRoutes.Post("/mini-programs/:id/disconnect", middleware.RequireRecent, DisconnectConnection)
	fixture.adminRoutes.Delete("/mini-programs/:id", middleware.RequireRecent, DeletePendingConnection)
	delegation := NewPlatformDelegation(database.E)
	platform := platformauth.New(delegation.PrepareWechatLaunch, delegation.ReceivePlatformGrant)
	fixture.app.Get("/platforms/wechat/launch", platform.WechatLaunch)
	fixture.app.Get("/platforms/:platform/return", platform.PlatformReturn)
	fixture.app.Get("/platforms/authorization/:result", platformauth.PlatformReturnPage)
}
