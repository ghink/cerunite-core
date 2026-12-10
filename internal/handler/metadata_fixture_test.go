package handler

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/service/policy"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// metadataFixture 保留一个缓存的文档、浏览器会话和凭证密钥
type metadataFixture struct {
	app                                          *fiber.App
	key                                          *rsa.PublicKey
	name                                         string
	u                                            *model.User
	raw, binding                                 string
	session                                      *model.Session
	id, redirect                                 string
	client                                       *model.Client
	reference, verifier, challenge, lastCallback string
}

// newMetadataFixture 解析并依据当前策略版本保存原始文档
func newMetadataFixture(t *testing.T, app *fiber.App, key *rsa.PublicKey, name string) *metadataFixture {
	t.Helper()

	for _, kind := range []string{"cimd-protocol-ip", "api-ip"} {
		cache.R.Del(context.Background(), testutil.Must(cache.Key(data.StrConcat("limit:", kind), "0.0.0.0")))
	}

	email := data.StrConcat(security.UID(), "@example.test")
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, DisplayName: "CIMD user"}
	raw, binding := security.Token(), security.Token()
	session := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(raw),
		CSRF:      security.Token(),
		Audience:  "account",
		Method:    "password",
		AuthTime:  time.Now().UTC().Truncate(time.Microsecond),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	id := data.StrConcat("https://", security.UID(), ".example/metadata")
	redirect := "https://app.example/callback"
	if name == "Go SDK" || name == "TypeScript SDK" {
		redirect = data.StrConcat(redirect, "?tenant=blue&tag=first&tag=second")
	}
	registered := redirect

	if name == "loopback binding" {
		registered = "http://127.0.0.1/cb?app=fixture"
		redirect = "http://127.0.0.1:52341/cb?app=fixture"
	}

	// 在持久化当前策略快照之前，先独立解析文档
	doc, _ := json.Marshal(
		map[string]any{
			"client_id":                             id,
			"client_name":                           "Unreviewed fixture",
			"redirect_uris":                         []string{registered},
			"grant_types":                           []string{"authorization_code", "refresh_token"},
			"token_endpoint_auth_methods_supported": []string{"none"},
		},
	)
	m, err := cimd.Parse(doc, id)

	if err != nil {
		t.Fatal(err)
	}

	client := &model.Client{ID: id, Name: m.Name, Kind: "public", Dynamic: true, Redirects: m.Redirects, AllowedScopes: m.Scopes, LogoutRedirects: []string{}}

	for _, row := range []any{u, session, client} {
		if _, err := database.E.Insert(row); err != nil {
			t.Fatal(err)
		}
	}

	t.Cleanup(func() {
		metadataTestExec(t, "DELETE FROM oidc_clients WHERE id=?", id)
		metadataTestExec(t, "DELETE FROM users WHERE id=?", u.ID)
	})
	var policy int64

	if err := database.E.DB().QueryRow("SELECT version FROM oidc_metadata_policy WHERE id=1").Scan(&policy); err != nil {
		t.Fatal(err)
	}

	metadata, _ := json.Marshal(m)
	reference := data.StrConcat("dc_", security.Token())
	metadataTestExec(t, data.StrConcat(
		"INSERT INTO ", "oidc_client_metadata(client_id,id,version,revision,policy_version,",
		"fingerprint,metadata,fetched_at,expires_at) VALUES(?,?,1,1,?,?,?,now(),now()+interval '1 hour')",
	), id, reference, policy, m.Fingerprint(), string(metadata))
	verifier := security.Token()
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])

	return &metadataFixture{
		app:       app,
		key:       key,
		name:      name,
		u:         u,
		raw:       raw,
		binding:   binding,
		session:   session,
		id:        id,
		redirect:  redirect,
		client:    client,
		reference: reference,
		verifier:  verifier,
		challenge: challenge,
	}
}

// web 使用原始账号和浏览器绑定构建浏览器请求
func (fixture *metadataFixture) web(t *testing.T, method, path string, body any) *http.Request {
	t.Helper()
	var reader io.Reader

	if body != nil {
		b, _ := json.Marshal(body)
		reader = bytes.NewReader(b)
	}

	r := httptest.NewRequest(method, data.StrConcat("http://localhost:8080", path), reader)
	r.Header.Set("Origin", "http://localhost:3000")
	r.Header.Set("X-Cerunite-Client", "web")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", fixture.session.CSRF)
	r.AddCookie(&http.Cookie{Name: "cerunite-account", Value: fixture.raw})
	r.AddCookie(&http.Cookie{Name: "cerunite-browser", Value: fixture.binding})
	return r
}

// send 验证 HTTP 状态，并接收签发方的响应
func (fixture *metadataFixture) send(t *testing.T, r *http.Request, want int) (*http.Response, []byte) {
	t.Helper()
	res, e := fixture.app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	b, e := io.ReadAll(res.Body)
	res.Body.Close()

	if e != nil {
		t.Fatal(e)
	}

	if res.StatusCode != want {
		t.Fatalf("%s %s status=%d want=%d body=%s", r.Method, r.URL.Path, res.StatusCode, want, b)
	}

	return res, b
}

// decode 解码响应 JSON，但不改变其封装结构
func (fixture *metadataFixture) decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var v map[string]any

	if e := json.Unmarshal(b, &v); e != nil {
		t.Fatal(e, string(b))
	}

	return v
}

// parameters 为当前响应模式创建绑定的元数据授权请求
func (fixture *metadataFixture) parameters(t *testing.T) url.Values {
	t.Helper()
	q := url.Values{
		"client_id":             {fixture.id},
		"redirect_uri":          {fixture.redirect},
		"response_type":         {"code"},
		"scope":                 {"openid profile offline_access"},
		"state":                 {security.Token()},
		"code_challenge":        {fixture.challenge},
		"code_challenge_method": {"S256"},
	}

	if fixture.name == "form post" {
		q.Set("response_mode", "form_post")
	}

	return q
}

// begin 开始授权并验证是否需要明确的互动
func (fixture *metadataFixture) begin(t *testing.T, q url.Values) string {
	t.Helper()
	res, _ := fixture.send(t, fixture.web(t, "GET", data.StrConcat("/authorize?", q.Encode()), nil), 302)
	location, e := url.Parse(res.Header.Get("Location"))

	if e != nil {
		t.Fatal(e)
	}

	request := location.Query().Get("request")

	if request == "" {
		t.Fatal("authorisation did not require interaction", location.String())
	}

	return request
}

// approve 验证客户端来源，并在授权同意后保留已验证的回调功能
func (fixture *metadataFixture) approve(t *testing.T, request string) string {
	t.Helper()
	_, b := fixture.send(t, fixture.web(t, "GET", data.StrConcat("/api/v1/oidc/interaction/", request), nil), 200)
	data := fixture.decode(t, b)["data"].(map[string]any)

	if data["dynamic"] != true || data["metadata_host"] != strings.TrimSuffix(strings.TrimPrefix(fixture.id, "https://"), "/metadata") {
		t.Fatal("missing dynamic client origin", data)
	}

	_, b = fixture.send(t, fixture.web(t, "POST", fmt.Sprint("/api/v1/oidc/interaction/", request), map[string]any{"accept": true}), 200)
	callback := fixture.decode(t, b)["data"].(map[string]any)["redirect_uri"].(string)
	// 验证原始的载荷形式或重定向后的回调
	status := 302

	if fixture.name == "form post" {
		status = 200
	}

	res, body := fixture.send(t, fixture.web(t, "GET", strings.TrimPrefix(callback, "http://localhost:8080"), nil), status)

	if fixture.name == "form post" {
		action, fields := metadataForm(t, body)

		if action != fixture.redirect || fields.Get("iss") != "http://localhost:8080" || fields.Get("code") == "" {
			t.Fatal("invalid dynamic form response")
		}

		u, _ := url.Parse(fixture.redirect)
		u.RawQuery = fields.Encode()
		fixture.lastCallback = u.String()
		return fields.Get("code")
	}

	fixture.lastCallback = res.Header.Get("Location")
	location, e := url.Parse(res.Header.Get("Location"))

	if e != nil {
		t.Fatal(e)
	}

	if location.Query().Get("iss") != "http://localhost:8080" || location.Query().Get("code") == "" {
		t.Fatal("missing authorisation issuer or code", location.String())
	}

	return location.Query().Get("code")
}

// form 构建表单编码的令牌请求
func (fixture *metadataFixture) form(t *testing.T, values url.Values) *http.Request {
	t.Helper()
	r := httptest.NewRequest("POST", "http://localhost:8080/oauth/token", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// exchange 将绑定的代码和凭证替换为签发方的令牌
func (fixture *metadataFixture) exchange(t *testing.T, code string) map[string]any {
	t.Helper()
	_, b := fixture.send(
		t,
		fixture.form(
			t,
			url.Values{
				"client_id":     {fixture.id},
				"grant_type":    {"authorization_code"},
				"code":          {code},
				"redirect_uri":  {fixture.redirect},
				"code_verifier": {fixture.verifier},
			},
		),
		200,
	)
	return fixture.decode(t, b)
}

// userinfo 验证持有者个人资料是否仍与测试数据绑定
func (fixture *metadataFixture) userinfo(t *testing.T, token string, want int) {
	t.Helper()
	r := httptest.NewRequest("GET", "http://localhost:8080/userinfo", nil)
	r.Header.Set("Authorization", data.StrConcat("Bearer ", token))
	_, b := fixture.send(t, r, want)

	if want == 200 && fixture.decode(t, b)["sub"] != fixture.u.UID {
		t.Fatal("wrong userinfo subject")
	}
}

// metadataTestExec 只修改用于测试元数据的隔离数据库
func metadataTestExec(t *testing.T, query string, args ...any) {
	t.Helper()

	if _, err := database.E.Exec(append([]any{query}, args...)...); err != nil {
		t.Fatal(err)
	}
}

// enableMetadataTest 更改孤立实例元数据发现策略
func enableMetadataTest(t *testing.T, value bool) {
	t.Helper()
	testutil.ChangeIdentitySettings(t, database.E, func(settings *policy.Settings) {
		settings.ClientIDMetadataEnabled = value
	})
}
