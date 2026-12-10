package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// boundaryFixture 在协议的不同阶段都保留独立的签发方和浏览器权限
type boundaryFixture struct {
	app                                     *fiber.App
	key                                     *rsa.PrivateKey
	email                                   string
	u                                       *model.User
	csrf                                    string
	client                                  model.Client
	cookies                                 map[string]*http.Cookie
	cookieMu                                sync.Mutex
	basicClient, basicSecret, accountOrigin string
}

// newBoundaryFixture 准备独立的签发方、账号会话和应用
func newBoundaryFixture(t *testing.T) *boundaryFixture {
	t.Helper()
	redis := os.Getenv("CERUNITE_TEST_REDIS")

	if redis == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_REDIS")
	}

	testutil.UsePostgreSQL(t)
	key := configureBoundaryIssuer(t, redis)
	return seedBoundaryFixture(t, key)
}

// configureBoundaryIssuer 加载原始的签名密钥、服务配置和提供方信息
func configureBoundaryIssuer(t *testing.T, redis string) *rsa.PrivateKey {
	t.Helper()
	dir := t.TempDir()
	key, e := rsa.GenerateKey(rand.Reader, 2048)

	if e != nil {
		t.Fatal(e)
	}

	der, e := x509.MarshalPKCS8PrivateKey(key)

	if e != nil {
		t.Fatal(e)
	}

	if e = os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); e != nil {
		t.Fatal(e)
	}

	// 使用隔离的模式和生成的密钥初始化相同的服务
	encryption := make([]byte, 32)
	_, _ = rand.Read(encryption)

	cfg := fmt.Sprintf(`development: true
server:
  address: 127.0.0.1:8080
urls:
  api: http://localhost:8080
  account: http://localhost:3000
redis:
  address: %q
  db: 13
security:
  encryption_key: %q
  signing_key_file: %q
  rp_id: localhost
media:
  directory: %q
`, redis, base64.StdEncoding.EncodeToString(encryption), filepath.Join(dir, "key.pem"), filepath.Join(dir, "media"))
	path := filepath.Join(dir, "config.yaml")

	if e = os.WriteFile(path, []byte(cfg), 0600); e != nil {
		t.Fatal(e)
	}

	for _, init := range []func() error{
		func() error { return config.Load(path, nil) },
		logger.Init,
		func() error { return security.Init(config.Get().Security.EncryptionKey, 2) },
		cache.Init,
		oidcsvc.Init,
	} {
		if e = init(); e != nil {
			t.Fatal(e)
		}
	}

	t.Cleanup(logger.Cleanup)
	t.Cleanup(cache.Cleanup)
	return key
}

// seedBoundaryFixture 插入原始的浏览器账号和依赖方客户端
func seedBoundaryFixture(t *testing.T, key *rsa.PrivateKey) *boundaryFixture {
	t.Helper()
	ctx := context.Background()
	email := "oidc@example.test"
	u := &model.User{
		ID:          security.UUID(),
		UID:         security.UID(),
		Email:       &email,
		DisplayName: "OIDC Test",
		AvatarURL:   "https://example.test/avatar.png",
		CustomData:  map[string]any{"private_note": "do-not-release"},
	}

	if _, e := database.E.Insert(u); e != nil {
		t.Fatal(e)
	}

	raw, csrf := security.Token(), security.Token()
	s := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(raw),
		CSRF:      csrf,
		Audience:  "account",
		Method:    "password",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, e := database.E.Insert(s); e != nil {
		t.Fatal(e)
	}

	// 在检查持久化的会话之前，先绑定公共应用元数据
	client := model.Client{
		ID:       "fixture-client",
		Name:     "Fixture app",
		NameI18n: map[string]string{"fr": "Mon application"},
		Branding: model.ApplicationBranding{
			DisplayName: "Public fixture",
			LogoURL:     "https://app.example.test/logo.png",
			TermsURL:    "https://app.example.test/terms",
		},
		Kind:            "public",
		Redirects:       []string{"http://localhost:4000/callback"},
		LogoutRedirects: []string{"http://localhost:4000/"},
	}

	if _, e := database.E.Insert(&client); e != nil {
		t.Fatal(e)
	}

	if _, _, err := authsvc.SessionFromRequest(ctx, raw, "account"); err != nil {
		var stored model.Session
		found, readErr := database.E.ID(s.ID).Get(&stored)
		t.Fatalf(
			"session fixture: %v found=%v read=%v expires=%v now=%v hashMatch=%v audience=%s userMatch=%v",
			err,
			found,
			readErr,
			stored.ExpiresAt,
			time.Now(),
			stored.TokenHash == security.Digest(raw),
			stored.Audience,
			stored.UserID == u.ID,
		)
	}

	return &boundaryFixture{
		app:           New(config.Get(), Runtime{Database: database.E, Cache: cache.ConfiguredStore()}),
		key:           key,
		email:         email,
		u:             u,
		csrf:          csrf,
		client:        client,
		cookies:       map[string]*http.Cookie{"cerunite-account": {Name: "cerunite-account", Value: raw}},
		accountOrigin: "http://localhost:3000",
	}
}

// request 执行浏览器和客户端身份验证，并保留返回的 Cookie
func (fixture *boundaryFixture) request(
	t *testing.T, method, path string, body io.Reader,
	origin, csrfHeader, contentType, bearer string, sendCookies bool,
) (*http.Response, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080", path), body)

	if origin != "" {
		req.Header.Set("Origin", origin)
		req.Header.Set("X-Cerunite-Client", "web")
	}

	if csrfHeader != "" {
		req.Header.Set("X-CSRF-Token", csrfHeader)
	}

	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	if bearer != "" {
		req.Header.Set("Authorization", data.StrConcat("Bearer ", bearer))
	} else if fixture.basicClient != "" && method == "POST" {
		req.SetBasicAuth(fixture.basicClient, fixture.basicSecret)
	}

	if sendCookies {
		fixture.cookieMu.Lock()

		for _, c := range fixture.cookies {
			req.AddCookie(c)
		}

		fixture.cookieMu.Unlock()
	}

	// 在保留浏览器 cookie 之前，先消耗响应内容
	res, e := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	b, e := io.ReadAll(res.Body)
	_ = res.Body.Close()

	if e != nil {
		t.Fatal(e)
	}

	if sendCookies {
		fixture.cookieMu.Lock()

		for _, c := range res.Cookies() {
			fixture.cookies[c.Name] = c
		}

		fixture.cookieMu.Unlock()
	}

	return res, b
}

// api 将浏览器 API 请求进行编码，并解码其响应包
func (fixture *boundaryFixture) api(t *testing.T, method, path string, payload any, origin, token string) (int, map[string]any) {
	t.Helper()
	var b io.Reader

	if payload != nil {
		encoded, _ := json.Marshal(payload)
		b = bytes.NewReader(encoded)
	}

	r, raw := fixture.request(t, method, data.StrConcat("/api/v1", path), b, origin, token, "application/json", "", true)
	var result map[string]any

	if e := json.Unmarshal(raw, &result); e != nil {
		t.Fatalf("invalid API JSON %s", raw)
	}

	return r.StatusCode, result
}
