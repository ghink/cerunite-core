package handler

// 保留上游 JWT 构建方法的拼写
// cspell:ignoreRegExp /\.Serialize\(\)/g

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"go.gh.ink/toolbox/data"
)

// logoutReturnFixture 保留真实的签发方授权及其已注册返回参数
type logoutReturnFixture struct {
	base   *boundaryFixture
	grant  *boundaryGrantFixture
	values url.Values
}

// newLogoutReturnFixture 发出由 return-boundary 测试使用的真实身份提示
func newLogoutReturnFixture(t *testing.T) *logoutReturnFixture {
	t.Helper()
	base := newBoundaryFixture(t)
	grant := newBoundaryGrantFixture(base)
	grant.issue(t)
	return &logoutReturnFixture{base, grant, url.Values{
		"id_token_hint": {grant.idtoken}, "post_logout_redirect_uri": {base.client.LogoutRedirects[0]},
		"state": {"logout + /&=? 回到应用"},
	}}
}

// request 通过任一支持的传输层方式发送相同的返回参数
func (f *logoutReturnFixture) request(t *testing.T, method string, cookies bool) *http.Response {
	t.Helper()
	if method == http.MethodPost {
		response, _ := f.base.request(t, method, "/end_session", strings.NewReader(f.values.Encode()),
			"", "", "application/x-www-form-urlencoded", "", cookies)
		return response
	}
	response, _ := f.base.request(t, method, data.StrConcat("/end_session?", f.values.Encode()), nil, "", "", "", "", cookies)
	return response
}

// logoutAuthoritySnapshot 在不泄露凭据的情况下，捕获持久权限和通知计数
func logoutAuthoritySnapshot(t *testing.T) [6]int {
	t.Helper()
	var state [6]int
	query := `SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM oidc_tokens WHERE revoked),
		(SELECT count(*) FROM oidc_refresh WHERE revoked), (SELECT count(*) FROM oidc_rp_sessions WHERE ended_at IS NOT NULL),
		(SELECT count(*) FROM oidc_logout_jobs), (SELECT count(*) FROM oidc_logout_receipts)`
	if err := database.E.DB().DB.QueryRow(query).Scan(&state[0], &state[1], &state[2], &state[3], &state[4], &state[5]); err != nil {
		t.Fatal(err)
	}
	return state
}

// assertReturn 验证一个无风险的已注册重定向，以及未改变的浏览器权限
func (f *logoutReturnFixture) assertReturn(t *testing.T, method string, cookies bool) {
	t.Helper()
	before := logoutAuthoritySnapshot(t)
	response := f.request(t, method, cookies)
	target, err := url.Parse(f.base.client.LogoutRedirects[0])
	if err != nil {
		t.Fatal(err)
	}
	query := target.Query()
	query.Set("state", f.values.Get("state"))
	target.RawQuery = query.Encode()
	if response.StatusCode != 302 || response.Header.Get("Location") != target.String() {
		t.Fatal("logout did not return to the registered application", response.StatusCode)
	}
	assertLogoutCookiesUnchanged(t, response)
	if before != logoutAuthoritySnapshot(t) {
		t.Fatal("harmless return changed browser authority or queued logout notifications")
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("logout response omitted privacy headers")
	}
}

// assertLogoutCookiesUnchanged 允许创建浏览器绑定，同时保留账号和管理员 Cookie
func assertLogoutCookiesUnchanged(t *testing.T, response *http.Response) {
	t.Helper()
	for _, cookie := range response.Cookies() {
		if cookie.Name == authsvc.CookieName("account") || cookie.Name == authsvc.CookieName("admin") {
			t.Fatal("harmless logout return altered an authentication cookie")
		}
	}
}

// resignHint 在保留真实的签发方签名和密钥标识符的同时，更改选定的声明
func (f *logoutReturnFixture) resignHint(t *testing.T, change func(map[string]any)) {
	t.Helper()
	token, err := jwt.ParseSigned(f.grant.idtoken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := token.UnsafeClaimsWithoutVerification(&claims); err != nil {
		t.Fatal(err)
	}
	change(claims)
	options := (&jose.SignerOptions{}).WithHeader("kid", token.Headers[0].KeyID)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.base.key}, options)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	f.values.Set("id_token_hint", raw)
}

// removeHintVerificationKey 轮换签发方密钥并移除用于验证该提示的旧公钥
func removeHintVerificationKey(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := config.Get().Security.SigningKeyFile
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := oidcsvc.ReloadSigningKeys(); err != nil {
		t.Fatal(err)
	}
}
