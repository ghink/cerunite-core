package handler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// sdkImpersonationFixture 与真实的 SDK 进程共享一个独立的操作者、主体和客户端
type sdkImpersonationFixture struct {
	app                        *fiber.App
	actor, target              *model.User
	accountRaw, adminRaw, csrf string
	client                     *model.Client
	secret                     string
	envelope                   struct {
		// Data 包含已颁发的单次使用票证及其撤销记录
		Data struct {
			// Token 携带传递给 SDK 的一次性票据
			Token string `json:"subject_token"`
			// Impersonation 在 SDK 撤销后，验证已存储的授权信息
			Impersonation struct {
				// ID 标识存储的冒充票据
				ID string `json:"id"`
			} `json:"impersonation"`
		} `json:"data"`
	}
}

// newSDKImpersonationBridge 使隔离的签发方暴露于原始请求超时时间
func newSDKImpersonationBridge(t *testing.T, app *fiber.App) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.URL.Scheme = "http"
		r.URL.Host = "localhost:8080"
		r.Host = "localhost:8080"
		res, e := app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})

		if e != nil {
			http.Error(w, "test bridge unavailable", http.StatusServiceUnavailable)
			return
		}

		defer res.Body.Close()

		for key, values := range res.Header {
			for _, v := range values {
				w.Header().Add(key, v)
			}
		}

		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	server.Config.ReadHeaderTimeout = 3 * time.Second
	server.Config.ReadTimeout = 20 * time.Second
	server.Config.WriteTimeout = 20 * time.Second
	server.Start()
	t.Cleanup(server.Close)
	return server
}

// resetSDKImpersonationLimit 清除符合性测试数据之间的桥接地址限流
func resetSDKImpersonationLimit(t *testing.T) {
	t.Helper()

	if err := cache.R.Del(context.Background(), testutil.Must(cache.Key("limit:api-ip", "0.0.0.0"))).Err(); err != nil {
		t.Fatal(err)
	}
}

// newSDKImpersonationFixture 同时创建管理员会话和选定的 SDK 客户端
func newSDKImpersonationFixture(t *testing.T, app *fiber.App, kind string) *sdkImpersonationFixture {
	t.Helper()
	insert := func(v any) {
		t.Helper()

		if _, e := database.E.Insert(v); e != nil {
			t.Fatal(e)
		}
	}
	actorEmail, targetEmail := data.StrConcat(security.UID(), "@example.test"), data.StrConcat(security.UID(), "@example.test")
	actor := &model.User{ID: security.UUID(), UID: security.UID(), Email: &actorEmail, Admin: true, TOTPSecret: "isolated-fixture"}
	target := &model.User{ID: security.UUID(), UID: security.UID(), Email: &targetEmail}
	insert(actor)
	insert(target)
	accountRaw, adminRaw := security.Token(), security.Token()
	csrf := security.Token()

	// 两个浏览器受众必须属于发出票据的管理员
	for audience, raw := range map[string]string{"account": accountRaw, "admin": adminRaw} {
		insert(
			&model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
				ID:        security.Token(),
				UserID:    actor.ID,
				TokenHash: security.Digest(raw),
				CSRF:      csrf,
				Audience:  audience,
				MFA:       true,
				AuthTime:  time.Now(),
				ExpiresAt: time.Now().Add(time.Hour),
			},
		)
	}

	client := &model.Client{
		ID:                 security.Token(),
		Name:               "Isolated SDK conformance",
		Kind:               "public",
		AllowImpersonation: true,
		Redirects:          []string{"https://sdk.example.test/callback"},
		LogoutRedirects:    []string{},
	}
	secret := ""

	if kind == "go confidential" {
		client.Kind = "confidential"
		secret = security.Token()
		client.SecretHash = security.Digest(secret)
	}

	insert(client)
	return &sdkImpersonationFixture{app: app, actor: actor, target: target, accountRaw: accountRaw, adminRaw: adminRaw, csrf: csrf, client: client, secret: secret}
}

// issueTicket 发出与 SDK 凭证质询相关联的浏览器授权票据
func (fixture *sdkImpersonationFixture) issueTicket(t *testing.T, scanner *bufio.Scanner) {
	t.Helper()

	if !scanner.Scan() {
		t.Fatal("SDK proof handshake failed")
	}

	var proof struct {
		Challenge string `json:"code_challenge"`
	}

	if json.Unmarshal(scanner.Bytes(), &proof) != nil || len(proof.Challenge) != 43 {
		t.Fatal("invalid SDK proof")
	}

	// 将一次性票据与 SDK 进程发出的质询绑定
	body, _ := json.Marshal(
		map[string]any{
			"client_id":      fixture.client.ID,
			"scopes":         []string{"openid", "profile"},
			"code_challenge": proof.Challenge,
			"reason":         "Isolated SDK conformance",
		},
	)
	r := httptest.NewRequest("POST", data.StrConcat("http://localhost:8080/api/v1/admin/users/", fixture.target.UID, "/impersonations"), bytes.NewReader(body))
	r.Header.Set("Origin", "http://localhost:3000")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Cerunite-Client", "web")
	r.Header.Set("X-CSRF-Token", fixture.csrf)
	r.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.accountRaw})
	r.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: fixture.adminRaw})
	res, e := fixture.app.Test(r)

	if e != nil {
		t.Fatal(e)
	}

	defer res.Body.Close()

	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&fixture.envelope) != nil || fixture.envelope.Data.Token == "" {
		t.Fatal("fixture administrator could not issue SDK ticket")
	}
}
