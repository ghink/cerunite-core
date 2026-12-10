package handler

import (
	"bytes"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"golang.org/x/net/html"
)

// testClientMetadata 通过指定的签发方和浏览器路由，验证解析后的客户端元数据
func testClientMetadata(t *testing.T, app *fiber.App, key *rsa.PublicKey) {
	enableMetadataTest(t, true)
	defer enableMetadataTest(t, false)

	for _, name := range []string{
		"complete lifecycle",
		"form post",
		"loopback binding",
		"explicit consent and denial",
		"policy epoch",
		"policy token epoch",
		"client version",

		"token version",
		"protocol gates",
		"machine blocking",
		"PAT revocation",
		"administrator blocking",
		"Go SDK",
		"TypeScript SDK",
	} {
		t.Run(name, func(t *testing.T) {
			resetIssuerQuota(t)
			fixture := newMetadataFixture(t, app, key, name)
			fixture.run(t)
		})
	}
}

// run 保留原始的元数据场景顺序和权限转换
func (fixture *metadataFixture) run(t *testing.T) {
	t.Helper()

	if fixture.name == "protocol gates" {
		fixture.verifyProtocolGates(t)
		return
	}

	if fixture.name == "loopback binding" {
		fixture.verifyLoopback(t)
	}

	if fixture.name == "Go SDK" || fixture.name == "TypeScript SDK" {
		fixture.verifySDK(t)
		return
	}

	// 在发放任何令牌之前，先解决未解决的策略版本和元数据版本问题
	request := fixture.begin(t, fixture.parameters(t))

	if fixture.name == "policy epoch" {
		fixture.verifyPendingPolicy(t, request)
		return
	}

	if fixture.name == "client version" {
		fixture.verifyPendingVersion(t, request)
		return
	}

	tokens, access := fixture.issue(t, request)

	if fixture.name == "machine blocking" {
		fixture.verifyMachineBlocking(t, access)
		return
	}

	if fixture.name == "PAT revocation" {
		fixture.verifyPersonalRevocation(t, access)
		return
	}

	if fixture.name == "token version" {
		fixture.verifyTokenVersion(t, tokens, access)
		return
	}

	if fixture.name == "policy token epoch" {
		fixture.verifyTokenPolicy(t, access)
		return
	}

	if fixture.name == "form post" {
		fixture.verifyFormConsent(t)
	}

	if fixture.name == "explicit consent and denial" {
		fixture.verifyExplicitConsent(t)
		return
	}

	if fixture.name == "administrator blocking" {
		fixture.verifyAdministratorBlocking(t, access)
		return
	}

	fixture.verifyRefreshAndRevocation(t, tokens, access)
}

// issue 验证已签名的数据元数据和客户端身份声明以及初始的限定范围个人资料
func (fixture *metadataFixture) issue(t *testing.T, request string) (map[string]any, string) {
	t.Helper()
	code := fixture.approve(t, request)
	tokens := fixture.exchange(t, code)
	access := tokens["access_token"].(string)
	parsed, e := jwt.ParseSigned(tokens["id_token"].(string), []jose.SignatureAlgorithm{jose.RS256})

	if e != nil {
		t.Fatal(e)
	}

	var claims jwt.Claims

	if e = parsed.Claims(fixture.key, &claims); e != nil || claims.Subject != fixture.u.UID || !claims.Audience.Contains(fixture.id) {
		t.Fatal("invalid dynamic ID token", e)
	}

	fixture.userinfo(t, access, 200)
	return tokens, access
}

// verifyRefreshAndRevocation 验证公共客户端刷新凭据以及精确编码的客户端撤销信息
func (fixture *metadataFixture) verifyRefreshAndRevocation(t *testing.T, tokens map[string]any, access string) {
	t.Helper()
	// 元数据公共客户端甚至无法提供空客户端密钥
	bad := url.Values{"client_id": {fixture.id}, "grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}, "client_secret": {""}}
	fixture.send(t, fixture.form(t, bad), 401)
	_, b := fixture.send(
		t,
		fixture.form(t, url.Values{"client_id": {fixture.id}, "grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}),
		200,
	)
	renewed := fixture.decode(t, b)
	fixture.userinfo(t, renewed["access_token"].(string), 200)
	// URL 标识经编码后仍是单个路由参数
	// 撤销操作必须按完整 URL（包括路径）定位客户端，以免操作未生效
	fixture.send(t, fixture.web(t, "DELETE", data.StrConcat("/api/v1/account/apps/", url.PathEscape(fixture.id)), nil), 200)
	fixture.send(t, fixture.web(t, "DELETE", data.StrConcat("/api/v1/account/apps/", url.PathEscape(fixture.id)), nil), 404)
	fixture.userinfo(t, access, 401)
	fixture.userinfo(t, renewed["access_token"].(string), 401)
}

// verifyProtocolGates 拒绝不支持的请求字段以及私有或禁用的元数据发现
func (fixture *metadataFixture) verifyProtocolGates(t *testing.T) {
	t.Helper()

	for key, value := range map[string]string{
		"response_mode": "fragment",
		"resource":      "https://resource.example",
		"request_uri":   "https://request.example/object",
		"redirect_uri":  "http://localhost.evil.example/cb",
	} {
		q := fixture.parameters(t)
		q.Set(key, value)
		res, body := fixture.send(t, fixture.web(t, "GET", data.StrConcat("/authorize?", q.Encode()), nil), 400)
		if key == "request_uri" && fixture.decode(t, body)["error"] != "request_uri_not_supported" {
			t.Fatal("unsupported referenced request lost its protocol error")
		}

		if res.Header.Get("Location") != "" {
			t.Fatal("invalid metadata request redirected")
		}
	}

	enableMetadataTest(t, false)
	res, _ := fixture.send(t, fixture.web(t, "GET", data.StrConcat("/authorize?", fixture.parameters(t).Encode()), nil), 400)

	if res.Header.Get("Location") != "" {
		t.Fatal("disabled discovery redirected")
	}

	enableMetadataTest(t, true)
	// 即使在开发模式下，也不会进行私有网络发现
	q := fixture.parameters(t)
	q.Set("client_id", "https://127.0.0.1/internal-metadata")
	res, _ = fixture.send(t, fixture.web(t, "GET", data.StrConcat("/authorize?", q.Encode()), nil), 400)

	if res.Header.Get("Location") != "" {
		t.Fatal("private metadata error redirected")
	}
}

// verifyLoopback 尽管允许临时端口，但仍拒绝不同的回环主机
func (fixture *metadataFixture) verifyLoopback(t *testing.T) {
	t.Helper()
	q := fixture.parameters(t)
	q.Set("redirect_uri", "http://localhost:52341/cb?app=fixture")
	fixture.send(t, fixture.web(t, "GET", data.StrConcat("/authorize?", q.Encode()), nil), 400)
}

// verifyPendingPolicy 在元数据策略发生变化后，拒绝待处理的交互操作
func (fixture *metadataFixture) verifyPendingPolicy(t *testing.T, request string) {
	t.Helper()
	enableMetadataTest(t, false)
	fixture.send(t, fixture.web(t, "GET", data.StrConcat("/api/v1/oidc/interaction/", request), nil), 400)
	enableMetadataTest(t, true)
	fixture.send(t, fixture.web(t, "POST", data.StrConcat("/api/v1/oidc/interaction/", request), map[string]bool{"accept": true}), 400)
}

// verifyPendingVersion 在缓存的元数据版本发生变化后拒绝批准
func (fixture *metadataFixture) verifyPendingVersion(t *testing.T, request string) {
	t.Helper()
	metadataTestExec(t, "UPDATE oidc_client_metadata SET version=version+1,revision=revision+1 WHERE client_id=?", fixture.id)
	fixture.send(t, fixture.web(t, "POST", data.StrConcat("/api/v1/oidc/interaction/", request), map[string]bool{"accept": true}), 400)
}

// verifyMachineBlocking 验证机器管理是否使用当前的元数据版本，并撤销访问权限
func (fixture *metadataFixture) verifyMachineBlocking(t *testing.T, access string) {
	t.Helper()
	credential, token := data.StrConcat("mc_", security.Token()), data.StrConcat("mgt_", security.Token())
	metadataTestExec(t, data.StrConcat(
		"INSERT INTO management_credentials(id,name,secret_hash,created_by,expires_at) VALUES(?,'CIMD ",
		"fixture',?,'test',now()+interval '1 day')",
	), credential, security.Digest(security.Token()))
	defer metadataTestExec(t, "DELETE FROM management_credentials WHERE id=?", credential)
	metadataTestExec(
		t,
		"INSERT INTO management_tokens(hash,credential_id,revision,expires_at) VALUES(?,?,1,now()+interval '5 minutes')",
		security.Digest(token),
		credential,
	)

	call := func(method, path string, body any, status int) {
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(method, data.StrConcat("http://localhost:8080/management/v1", path), bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", data.StrConcat("Bearer ", token))
		fixture.send(t, r, status)
	}

	call("GET", "/dynamic-clients", nil, 200)
	call("PATCH", data.StrConcat("/dynamic-clients/", fixture.reference), map[string]any{"version": 1, "blocked": true}, 200)
	fixture.userinfo(t, access, 401)
	call("PATCH", data.StrConcat("/dynamic-clients/", fixture.reference), map[string]any{"version": 1, "blocked": false}, 409)
	call("PATCH", data.StrConcat("/dynamic-clients/", fixture.reference), map[string]any{"version": 2, "blocked": false}, 200)
	fixture.userinfo(t, access, 401)
}

// verifyPersonalRevocation 验证个人令牌并撤销相应的动态客户端授权
func (fixture *metadataFixture) verifyPersonalRevocation(t *testing.T, access string) {
	t.Helper()
	pat := data.StrConcat("pat_", security.Token())
	metadataTestExec(t, data.StrConcat(
		"INSERT INTO personal_tokens(id,user_id,name,token_hash,auth_stamp,expires_at) VALUES(?,?,'CIMD ",
		"fixture',?,?,now()+interval '1 day')",
	), security.Token(), fixture.u.ID, security.Digest(pat), auth.CredentialStamp(fixture.u))
	r := httptest.NewRequest("DELETE", data.StrConcat("http://localhost:8080/personal/v1/apps/", url.PathEscape(fixture.id)), nil)
	r.Header.Set("Authorization", data.StrConcat("Bearer ", pat))
	fixture.send(t, r, 200)
	fixture.userinfo(t, access, 401)
}

// verifyTokenVersion 验证元数据版本变更，同时撤销访问权限和刷新权限
func (fixture *metadataFixture) verifyTokenVersion(t *testing.T, tokens map[string]any, access string) {
	t.Helper()
	metadataTestExec(t, "UPDATE oidc_client_metadata SET version=version+1,revision=revision+1 WHERE client_id=?", fixture.id)
	fixture.userinfo(t, access, 401)
	fixture.send(
		t,
		fixture.form(t, url.Values{"client_id": {fixture.id}, "grant_type": {"refresh_token"}, "refresh_token": {tokens["refresh_token"].(string)}}),
		400,
	)
}

// verifyTokenPolicy 验证禁用和启用发现功能后，已颁发的访问权限无法恢复
func (fixture *metadataFixture) verifyTokenPolicy(t *testing.T, access string) {
	t.Helper()
	enableMetadataTest(t, false)
	fixture.userinfo(t, access, 401)
	enableMetadataTest(t, true)
	fixture.userinfo(t, access, 401)
}

// verifyFormConsent 验证以表单发起的静默元数据客户端请求必须取得新的用户同意
func (fixture *metadataFixture) verifyFormConsent(t *testing.T) {
	t.Helper()
	q := fixture.parameters(t)
	q.Set("prompt", "none")
	_, body := fixture.send(t, fixture.web(t, "GET", data.StrConcat("/authorize?", q.Encode()), nil), 200)
	action, fields := metadataForm(t, body)

	if action != fixture.redirect || fields.Get("error") != "consent_required" || fields.Get("iss") != "http://localhost:8080" {
		t.Fatal("dynamic form error missing issuer")
	}
}

// verifyExplicitConsent 验证授权同意不能被无意识地重复使用，拒绝操作仍会保留签发方的身份
func (fixture *metadataFixture) verifyExplicitConsent(t *testing.T) {
	t.Helper()
	q := fixture.parameters(t)
	q.Set("prompt", "none")
	res, _ := fixture.send(t, fixture.web(t, "GET", data.StrConcat("/authorize?", q.Encode()), nil), 302)
	location, _ := url.Parse(res.Header.Get("Location"))

	if location.Query().Get("error") != "consent_required" || location.Query().Get("iss") != "http://localhost:8080" {
		t.Fatal("dynamic consent silently reused", location)
	}

	pending := fixture.begin(t, fixture.parameters(t))
	_, b := fixture.send(t, fixture.web(t, "POST", data.StrConcat("/api/v1/oidc/interaction/", pending), map[string]bool{"accept": false}), 200)
	destination := fixture.decode(t, b)["data"].(map[string]any)["redirect_uri"].(string)
	res, _ = fixture.send(t, fixture.web(t, "GET", strings.TrimPrefix(destination, "http://localhost:8080"), nil), 302)
	location, _ = url.Parse(res.Header.Get("Location"))

	if location.Query().Get("error") != "access_denied" || location.Query().Get("iss") == "" {
		t.Fatal("denial issuer missing")
	}
}

// verifyAdministratorBlocking 验证浏览器管理员是否使用当前版本，并使已颁发的访问权限失效
func (fixture *metadataFixture) verifyAdministratorBlocking(t *testing.T, access string) {
	t.Helper()
	adminEmail := data.StrConcat(security.UID(), "@example.test")
	actor := &model.User{ID: security.UUID(), UID: security.UID(), Email: &adminEmail, Admin: true}
	adminRaw, accountRaw := security.Token(), security.Token()
	adminSession := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: true},
		ID:        security.Token(),
		UserID:    actor.ID,
		TokenHash: security.Digest(adminRaw),
		CSRF:      security.Token(),
		Audience:  "admin",
		Method:    "passkey",
		MFA:       true,
		AuthTime:  time.Now().UTC(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	for _, row := range []any{
		actor,
		adminSession,
		&model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: true},
			ID:        security.Token(),
			UserID:    actor.ID,
			TokenHash: security.Digest(accountRaw),
			CSRF:      security.Token(),
			Audience:  "account",
			Method:    "passkey",
			MFA:       true,
			AuthTime:  time.Now().UTC(),
			ExpiresAt: time.Now().Add(time.Hour),
		},
	} {
		if _, e := database.E.Insert(row); e != nil {
			t.Fatal(e)
		}
	}

	defer metadataTestExec(t, "DELETE FROM users WHERE id=?", actor.ID)
	// 在检查乐观版本控制时，同时使用管理员受众和管理员受众
	block := func(version int64, value bool, want int) {
		b, _ := json.Marshal(map[string]any{"version": version, "blocked": value})
		r := httptest.NewRequest("PATCH", data.StrConcat("http://localhost:8080/api/v1/admin/dynamic-clients/", fixture.reference), bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://localhost:3000")
		r.Header.Set("X-Cerunite-Client", "web")
		r.Header.Set("X-CSRF-Token", adminSession.CSRF)
		r.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: adminRaw})
		r.AddCookie(&http.Cookie{Name: "cerunite-account", Value: accountRaw})
		fixture.send(t, r, want)
	}
	block(1, true, 200)
	fixture.userinfo(t, access, 401)
	block(1, false, 409)
	block(2, false, 200)
	fixture.userinfo(t, access, 401)
}

// verifySDK 通过原始的浏览器授权同意回调，运行选定的真实 SDK
func (fixture *metadataFixture) verifySDK(t *testing.T) {
	t.Helper()
	testMetadataSDK(t, fixture.app, fixture.u, fixture.client, fixture.name == "TypeScript SDK", func(uri string) string {
		parsed, e := url.Parse(uri)

		if e != nil {
			t.Fatal(e)
		}

		request := fixture.begin(t, parsed.Query())
		fixture.approve(t, request)
		return fixture.lastCallback
	})
}

// metadataForm 提取并验证返回的元数据授权信息
func metadataForm(t *testing.T, body []byte) (string, url.Values) {
	t.Helper()
	root, err := html.Parse(bytes.NewReader(body))

	if err != nil {
		t.Fatal(err)
	}

	values := url.Values{}
	action := ""
	// 在检查唯一性之前，收集表单的 action 和输入字段
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.ElementNode {
			attrs := map[string]string{}

			for _, a := range n.Attr {
				attrs[a.Key] = a.Val
			}

			if n.Data == "form" {
				if action != "" || attrs["method"] != "post" {
					t.Fatal("invalid form structure")
				}

				action = attrs["action"]
			}

			if n.Data == "input" {
				values.Add(attrs["name"], attrs["value"])
			}
		}

		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(root)

	for _, list := range values {
		if len(list) != 1 {
			t.Fatal("duplicate response field")
		}
	}

	return action, values
}
