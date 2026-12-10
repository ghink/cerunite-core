package handler

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"go.gh.ink/toolbox/data"
)

// boundaryGrantFixture 通过 OIDC 生命周期管理凭证、请求参数以及已颁发的令牌
type boundaryGrantFixture struct {
	parent                  *boundaryFixture
	verifier                string
	params, values          url.Values
	tokens                  map[string]any
	token, idtoken, refresh string
	confidentialTokens      map[string]any
}

// newBoundaryGrantFixture 创建原始的凭证密钥和授权请求
func newBoundaryGrantFixture(parent *boundaryFixture) *boundaryGrantFixture {
	verifier := security.Token()
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	params := url.Values{
		"client_id":             {parent.client.ID},
		"redirect_uri":          {parent.client.Redirects[0]},
		"response_type":         {"code"},
		"scope":                 {"openid profile email offline_access"},
		"state":                 {"{\"returnTo\":\"/订单?筛选=待付款&next=https://shop.example.test/a%2Fb?q=x+y#详情\",\"nonce\":\"a+b/%&=\"}"},
		"nonce":                 {"test-nonce"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"prompt":                {"consent"},
		"ui_locales":            {"fr-FR en-US zh-CN"},
	}
	return &boundaryGrantFixture{parent: parent, verifier: verifier, params: params}
}

// verifyFormPost 验证审核过的表单响应和匿名回调拒绝
func (fixture *boundaryGrantFixture) verifyFormPost(t *testing.T) {
	t.Helper()
	form, _ := url.ParseQuery(fixture.params.Encode())
	form.Set("prompt", "none")
	form.Set("response_mode", "form_post")
	form.Set("state", fixture.params.Get("state"))
	res, b := fixture.parent.request(t, "GET", data.StrConcat("/authorize?", form.Encode()), nil, "", "", "", "", false)

	if res.StatusCode != 200 || !bytes.Contains(b, []byte("login_required")) {
		t.Fatalf("expected form_post login_required, got %d %s", res.StatusCode, b)
	}

	assertFormPostState(t, b, form.Get("state"))
	var record model.Audit

	if ok, e := database.E.Where("event=? AND client_id=?", "oidc.rejected", fixture.parent.client.ID).Desc("id").Get(
		&record,
	); e != nil || !ok || record.Details["error"] != "login_required" {
		t.Fatal("form_post rejection not audited", record, e)
	}

	encoded, _ := json.Marshal(record)

	if bytes.Contains(encoded, []byte(form.Get("state"))) || bytes.Contains(encoded, []byte(fixture.parent.client.Redirects[0])) {
		t.Fatal("protocol audit leaked state or callback")
	}

	res, b = fixture.parent.request(t, "POST", "/authorize", strings.NewReader(form.Encode()), "", "", "application/x-www-form-urlencoded", "", false)

	if res.StatusCode != 200 || !bytes.Contains(b, []byte(`name="error" value="login_required"`)) {
		t.Fatalf("POST authorisation did not honour form_post: %d %s", res.StatusCode, b)
	}

	res, _ = fixture.parent.request(t, "GET", "/authorize/callback?id=invalid", nil, "", "", "", "", false)

	if res.StatusCode != 400 {
		t.Fatal("invalid callback accepted")
	}

	var callbackAudits int64
	var e error

	if callbackAudits, e = database.E.Where("event=? AND details->>'endpoint'=?", "oidc.rejected", "/authorize/callback").Count(
		new(model.Audit),
	); e != nil || callbackAudits != 0 {
		t.Fatal("anonymous callback created rejection audit", callbackAudits, e)
	}

	// 拒绝仍然是一个与浏览器相关的表单响应形式，并且具有自己的审计结果
	form.Set("prompt", "consent")
	res, _ = fixture.parent.request(t, "GET", data.StrConcat("/authorize?", form.Encode()), nil, "", "", "", "", true)
	resume, _ := url.Parse(res.Header.Get("Location"))
	interactionID := resume.Query().Get("request")

	if interactionID == "" {
		t.Fatal("missing consent interaction")
	}

	status, denied := fixture.parent.api(
		t,
		"POST",
		data.StrConcat("/oidc/interaction/", interactionID),
		map[string]bool{"accept": false},
		fixture.parent.accountOrigin,
		fixture.parent.csrf,
	)

	if status != 200 {
		t.Fatal("consent denial failed", denied)
	}

	denialURL, _ := url.Parse(denied["data"].(map[string]any)["redirect_uri"].(string))
	res, b = fixture.parent.request(t, "GET", denialURL.RequestURI(), nil, "", "", "", "", true)

	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || !bytes.Contains(b, []byte(`name="error" value="access_denied"`)) {
		t.Fatal("consent denial did not produce uncached form_post", string(b))
	}

	assertFormPostState(t, b, form.Get("state"))
	record = model.Audit{}

	if ok, e := database.E.Where("event=? AND client_id=?", "oidc.denied", fixture.parent.client.ID).Desc("id").Get(
		&record,
	); e != nil || !ok || record.Outcome != "failure" || record.Details["error"] != "access_denied" {
		t.Fatal("consent denial audit outcome incorrect", record, e)
	}
}

// authorise 验证浏览器授权同意、本地化元数据以及返回的状态和代码
func (fixture *boundaryGrantFixture) authorise(t *testing.T) string {
	t.Helper()
	res, b := fixture.parent.request(t, "GET", data.StrConcat("/authorize?", fixture.params.Encode()), nil, "", "", "", "", true)

	if res.StatusCode != 302 {
		t.Fatalf("authorisation failed %d %s", res.StatusCode, b)
	}

	dest, e := url.Parse(res.Header.Get("Location"))

	if e != nil {
		t.Fatal(e)
	}

	id := dest.Query().Get("request")

	if id == "" {
		t.Fatalf("missing interaction %s", dest)
	}

	res, b = fixture.parent.request(t, "GET", dest.RequestURI(), nil, "", "", "", "", true)
	redirect, _ := url.Parse(res.Header.Get("Location"))

	if redirect.Query().Get("ui_locales") != "fr-FR en-US zh-CN" {
		t.Fatal("OIDC language hint not propagated", redirect)
	}

	if res.StatusCode != 302 || !strings.HasPrefix(res.Header.Get("Location"), data.StrConcat(fixture.parent.accountOrigin, "/authorize")) {
		t.Fatalf("unexpected interaction redirect %s %s", res.Header.Get("Location"), b)
	}

	status, info := fixture.parent.api(t, "GET", data.StrConcat("/oidc/interaction/", id), nil, fixture.parent.accountOrigin, "")

	if status != 200 {
		t.Fatalf("interaction %v", info)
	}

	if _, ok := info["data"].(map[string]any)["scopes"].([]any); !ok {
		t.Fatalf("interaction scopes must be a JSON array: %v", info)
	}

	if info["data"].(map[string]any)["client"].(map[string]any)["branding"].(map[string]any)["display_name"] != "Public fixture" {
		t.Fatal("bound interaction branding missing")
	}

	names := info["data"].(map[string]any)["client"].(map[string]any)["name_i18n"].(map[string]any)

	if names["fr"] != "Mon application" {
		t.Fatal("localised application metadata missing", names)
	}

	// 完成原始的授权同意流程，并确保在回调后状态仍然有效
	status, decision := fixture.parent.api(
		t,
		"POST",
		data.StrConcat("/oidc/interaction/", id),
		map[string]bool{"accept": true},
		fixture.parent.accountOrigin,
		fixture.parent.csrf,
	)

	if status != 200 {
		t.Fatalf("decision failed %v", decision)
	}

	target := decision["data"].(map[string]any)["redirect_uri"].(string)
	callback, _ := url.Parse(target)
	res, b = fixture.parent.request(t, "GET", callback.RequestURI(), nil, "", "", "", "", true)

	if res.StatusCode != 302 {
		t.Fatalf("callback failed %d %s", res.StatusCode, b)
	}

	dest, _ = url.Parse(res.Header.Get("Location"))

	if dest.Query().Get("state") != "{\"returnTo\":\"/订单?筛选=待付款&next=https://shop.example.test/a%2Fb?q=x+y#详情\",\"nonce\":\"a+b/%&=\"}" {
		t.Fatal("state lost")
	}

	code := dest.Query().Get("code")

	if code == "" {
		t.Fatalf("missing code %s", dest)
	}

	// 在中断的重定向后恢复，然后交换原始代码
	repeated, _ := fixture.parent.request(t, "GET", callback.RequestURI(), nil, "", "", "", "", true)
	restart, err := url.Parse(repeated.Header.Get("Location"))
	if err != nil || restart.Query().Get("error") != "interaction_required" || restart.Query().Get("state") != dest.Query().Get("state") ||
		restart.Query().Get("code") != "" {
		t.Fatal("revisiting an issued callback did not request a fresh interaction")
	}

	return code
}

// exchange 通过签发方令牌端点交换提供的授权表单
func (fixture *boundaryGrantFixture) exchange(t *testing.T, values url.Values) (int, map[string]any) {
	t.Helper()
	r, b := fixture.parent.request(t, "POST", "/oauth/token", strings.NewReader(values.Encode()), "", "", "application/x-www-form-urlencoded", "", false)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return r.StatusCode, out
}

// issue 颁发初始的公开客户端授权，并保留其凭据
func (fixture *boundaryGrantFixture) issue(t *testing.T) {
	t.Helper()
	code := fixture.authorise(t)
	fixture.values = url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {fixture.parent.client.ID},
		"code":          {code},
		"redirect_uri":  {fixture.parent.client.Redirects[0]},
		"code_verifier": {fixture.verifier},
	}
	status, tokens := fixture.exchange(t, fixture.values)

	if status != 200 {
		t.Fatalf("token exchange failed: %v", tokens)
	}

	fixture.token = tokens["access_token"].(string)
	fixture.idtoken = tokens["id_token"].(string)
	fixture.refresh = tokens["refresh_token"].(string)
	fixture.tokens = tokens
}

// verifyIdentity 验证签名过的 ID 声明以及具有特定范围的公共资料
func (fixture *boundaryGrantFixture) verifyIdentity(t *testing.T) {
	t.Helper()
	signed, e := jwt.ParseSigned(fixture.idtoken, []jose.SignatureAlgorithm{jose.RS256})

	if e != nil {
		t.Fatal(e)
	}

	claims := map[string]any{}

	if e = signed.Claims(&fixture.parent.key.PublicKey, &claims); e != nil {
		t.Fatal(e)
	}

	if sid, ok := claims["sid"].(string); !ok || len(sid) != 43 {
		t.Fatal("ID token omitted RP sid")
	}

	if claims["sub"] != fixture.parent.u.UID || claims["nonce"] != "test-nonce" || claims["iss"] != "http://localhost:8080" {
		t.Fatalf("invalid identity claims %v", claims)
	}

	if strings.Contains(fmt.Sprint(claims), fixture.parent.u.ID) {
		t.Fatal("UUID leaked in token")
	}

	// 声明范围仅限于个人资料，不包括私人账号字段
	res, b := fixture.parent.request(t, "GET", "/userinfo", nil, "", "", "", fixture.token, false)

	if res.StatusCode != 200 || !bytes.Contains(b, []byte(fixture.parent.email)) {
		t.Fatalf("userinfo failed %s", b)
	}

	var userInfo map[string]any

	if err := json.Unmarshal(b, &userInfo); err != nil {
		t.Fatal(err)
	}

	if userInfo["picture"] != fixture.parent.u.AvatarURL || bytes.Contains(b, []byte("do-not-release")) || bytes.Contains(b, []byte("custom_data")) {
		t.Fatalf("invalid profile claims: %s", b)
	}
}

// verifyReplay 检查代码重用、刷新家族无效以及凭证错误拒绝
func (fixture *boundaryGrantFixture) verifyReplay(t *testing.T) {
	t.Helper()

	status, rotated := fixture.exchange(
		t,
		url.Values{"grant_type": {"refresh_token"}, "client_id": {fixture.parent.client.ID}, "refresh_token": {fixture.refresh}},
	)

	if status != 200 {
		t.Fatalf("refresh failed %v", rotated)
	}

	if status, _ := fixture.exchange(
		t,
		url.Values{"grant_type": {"refresh_token"}, "client_id": {fixture.parent.client.ID}, "refresh_token": {fixture.refresh}},
	); status == 200 {
		t.Fatal("refresh replay accepted")
	}

	res, _ := fixture.parent.request(t, "GET", "/userinfo", nil, "", "", "", rotated["access_token"].(string), false)

	if res.StatusCode == 200 {
		t.Fatal("replayed refresh family remains valid")
	}
	if status, _ := fixture.exchange(t, fixture.values); status == 200 {
		t.Fatal("authorisation code replay accepted")
	}

	code := fixture.authorise(t)
	fixture.values.Set("code", code)
	fixture.values.Set("code_verifier", security.Token())

	if status, _ := fixture.exchange(t, fixture.values); status == 200 {
		t.Fatal("invalid PKCE accepted")
	}
}

// verifySilentConsent 验证现有授权是否允许隐式导航
func (fixture *boundaryGrantFixture) verifySilentConsent(t *testing.T) {
	t.Helper()
	// 现有的授权同意允许进行标准的不需要额外界面决策的操作导航
	fixture.params.Set("prompt", "none")
	res, b := fixture.parent.request(t, "GET", data.StrConcat("/authorize?", fixture.params.Encode()), nil, "", "", "", "", true)

	if res.StatusCode != 302 {
		t.Fatalf("silent authorisation failed: %s", b)
	}

	resume, _ := url.Parse(res.Header.Get("Location"))
	res, _ = fixture.parent.request(t, "GET", resume.RequestURI(), nil, "", "", "", "", true)

	if !strings.Contains(res.Header.Get("Location"), "/authorize/callback?") {
		t.Fatalf("silent authorisation unexpectedly requires consent: %s", res.Header.Get("Location"))
	}

	fixture.params.Set("prompt", "consent")
}

// verifyConfidential 验证已认证的机密交换、内省和刷新撤销操作
func (fixture *boundaryGrantFixture) verifyConfidential(t *testing.T) {
	t.Helper()
	// 机密客户端必须同时使用 HTTP Basic 认证和 PKCE
	fixture.parent.client.ID, fixture.parent.client.Kind, fixture.parent.client.ApplicationType, fixture.parent.client.SecretHash =
		"confidential-fixture", "confidential", "traditional_web", security.Digest("test-client-secret")

	if _, e := database.E.Insert(&fixture.parent.client); e != nil {
		t.Fatal(e)
	}

	fixture.params.Set("client_id", fixture.parent.client.ID)
	code := fixture.authorise(t)
	fixture.values.Set("client_id", fixture.parent.client.ID)
	fixture.values.Set("code", code)
	fixture.values.Set("code_verifier", fixture.verifier)
	fixture.parent.basicClient, fixture.parent.basicSecret = fixture.parent.client.ID, "test-client-secret"
	status, confidentialTokens := fixture.exchange(t, fixture.values)

	if status != 200 {
		t.Fatalf("confidential exchange failed: %v", confidentialTokens)
	}

	form := url.Values{"token": {confidentialTokens["access_token"].(string)}}
	res, b := fixture.parent.request(t, "POST", "/oauth/introspect", strings.NewReader(form.Encode()), "", "", "application/x-www-form-urlencoded", "", false)
	var introspection map[string]any
	_ = json.Unmarshal(b, &introspection)

	if res.StatusCode != 200 || introspection["active"] != true || introspection["sub"] != fixture.parent.u.UID {
		t.Fatalf("introspection failed: %s", b)
	}

	form.Set("token", confidentialTokens["refresh_token"].(string))
	res, b = fixture.parent.request(t, "POST", "/revoke", strings.NewReader(form.Encode()), "", "", "application/x-www-form-urlencoded", "", false)

	if res.StatusCode != 200 {
		t.Fatalf("revocation failed: %s", b)
	}

	if status, _ = fixture.exchange(
		t,
		url.Values{"grant_type": {"refresh_token"}, "refresh_token": {confidentialTokens["refresh_token"].(string)}},
	); status == 200 {
		t.Fatal("revoked refresh token accepted")
	}

	fixture.confidentialTokens = confidentialTokens
}

// verifyTraditional 验证显式关闭 PKCE 的策略会继续核验客户端身份，并限制授权码只能使用一次
func (fixture *boundaryGrantFixture) verifyTraditional(t *testing.T) {
	t.Helper()
	// 传统的网络应用支持带有认证的交易，无论是否使用 S256 加密
	fixture.parent.client.AllowWithoutPKCE = true

	if _, e := database.E.ID(fixture.parent.client.ID).Cols("allow_without_pkce").Update(&fixture.parent.client); e != nil {
		t.Fatal(e)
	}

	savedChallenge := fixture.params.Get("code_challenge")
	fixture.params.Del("code_challenge")
	fixture.params.Del("code_challenge_method")
	code := fixture.authorise(t)
	fixture.values.Set("code", code)
	fixture.values.Del("code_verifier")
	fixture.parent.basicSecret = "incorrect-secret"

	if status, _ := fixture.exchange(t, fixture.values); status == 200 {
		t.Fatal("traditional exchange accepted an incorrect client secret")
	}

	fixture.parent.basicClient, fixture.parent.basicSecret = "", ""
	fixture.values.Set("code", fixture.authorise(t))

	if status, _ := fixture.exchange(t, fixture.values); status == 200 {
		t.Fatal("traditional exchange accepted absent client authentication")
	}

	fixture.parent.basicClient, fixture.parent.basicSecret = fixture.parent.client.ID, "test-client-secret"
	fixture.values.Set("code", fixture.authorise(t))
	status, traditionalTokens := fixture.exchange(t, fixture.values)

	if status != 200 || traditionalTokens["id_token"] == nil || traditionalTokens["refresh_token"] == nil {
		t.Fatalf("traditional exchange failed: %v", traditionalTokens)
	}

	if status, _ := fixture.exchange(t, fixture.values); status == 200 {
		t.Fatal("traditional exchange accepted a replayed code")
	}

	fixture.params.Set("code_challenge", savedChallenge)
	fixture.params.Set("code_challenge_method", "S256")
	fixture.parent.basicClient, fixture.parent.basicSecret = "", ""
}

// verifyLogout 在未完成代码交换之前，验证 RP 浏览器绑定和撤销功能
func (fixture *boundaryGrantFixture) verifyLogout(t *testing.T) {
	t.Helper()
	// 在原始浏览器会话被撤销后，无法交换有效的代码
	code := fixture.authorise(t)
	fixture.values.Set("code", code)
	fixture.values.Set("code_verifier", fixture.verifier)
	fixture.parent.basicClient, fixture.parent.basicSecret = fixture.parent.client.ID, "test-client-secret"
	logout := url.Values{
		"id_token_hint":            {fixture.confidentialTokens["id_token"].(string)},
		"post_logout_redirect_uri": {fixture.parent.client.LogoutRedirects[0]},
		"state":                    {"logout-state"},
	}
	res, _ := fixture.parent.request(t, "GET", data.StrConcat("/end_session?", logout.Encode()), nil, "", "", "", "", false)

	if res.StatusCode != 302 {
		t.Fatal("RP logout did not return harmlessly without a matching browser session")
	}
	assertLogoutCookiesUnchanged(t, res)

	res, b := fixture.parent.request(t, "GET", data.StrConcat("/end_session?", logout.Encode()), nil, "", "", "", "", true)
	logoutTarget, _ := url.Parse(res.Header.Get("Location"))

	if res.StatusCode != 302 || logoutTarget.Query().Get("state") != "logout-state" {
		t.Fatalf("RP logout failed: status=%d location=%s body=%s", res.StatusCode, res.Header.Get("Location"), b)
	}

	expiredCookies := map[string]bool{}

	for _, cookie := range res.Cookies() {
		if cookie.MaxAge < 0 {
			expiredCookies[cookie.Name] = true
		}
	}

	if !expiredCookies[authsvc.CookieName("account")] || !expiredCookies[authsvc.CookieName("admin")] {
		t.Fatal("RP logout did not clear browser cookies")
	}

	if status, _ := fixture.exchange(t, fixture.values); status == 200 {
		t.Fatal("revoked session still exchanged a code")
	}
}
