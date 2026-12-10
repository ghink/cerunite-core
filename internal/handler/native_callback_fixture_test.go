package handler

import (
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// nativeCallbackFixture 保留已注册的应用及其选定的运行时回调
type nativeCallbackFixture struct {
	base                          *boundaryFixture
	console                       *adminUserFixture
	grant                         *boundaryGrantFixture
	registered, requested, logout string
}

// newNativeCallbackFixture 通过真实的控制台边界创建一个原生应用
func newNativeCallbackFixture(t *testing.T, registered, requested string) *nativeCallbackFixture {
	t.Helper()
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	logout := strings.Replace(registered, "/callback", "/logout", 1)
	created := console.call("POST", "/clients", map[string]any{
		"name": "Native application", "kind": "public", "application_type": "native",
		"redirect_uris": []string{registered}, "post_logout_redirect_uris": []string{logout},
		"name_i18n": base.client.NameI18n, "branding": base.client.Branding,
	}, 200)
	var client model.Client

	if found, err := database.E.ID(created["client_id"].(string)).Get(&client); err != nil || !found {
		t.Fatal("registered native application missing", err)
	}

	base.client = client
	grant := newBoundaryGrantFixture(base)
	grant.params.Set("redirect_uri", requested)
	return &nativeCallbackFixture{base, console, grant, registered, requested, logout}
}

// authorise 执行请求创建、授权同意并将内容投递到选定的本地目标地址
func (f *nativeCallbackFixture) authorise(t *testing.T) string {
	t.Helper()
	response, _ := f.base.request(t, "GET", data.StrConcat("/authorize?", f.grant.params.Encode()), nil, "", "", "", "", true)
	entry, err := url.Parse(response.Header.Get("Location"))

	if err != nil || response.StatusCode != 302 || entry.Query().Get("request") == "" {
		t.Fatal("native authorisation did not create an interaction", response.StatusCode)
	}

	id := entry.Query().Get("request")
	status, _ := f.base.api(t, "GET", data.StrConcat("/oidc/interaction/", id), nil, f.base.accountOrigin, "")

	if status != 200 {
		t.Fatal("native interaction could not be inspected", status)
	}

	status, decision := f.base.api(t, "POST", data.StrConcat("/oidc/interaction/", id), map[string]bool{"accept": true}, f.base.accountOrigin, f.base.csrf)

	if status != 200 {
		t.Fatal("native consent was rejected", status)
	}

	callback, _ := url.Parse(decision["data"].(map[string]any)["redirect_uri"].(string))
	response, _ = f.base.request(t, "GET", callback.RequestURI(), nil, "", "", "", "", true)
	destination, err := url.Parse(response.Header.Get("Location"))
	want, _ := url.Parse(f.requested)

	if err != nil || response.StatusCode != 302 || destination.Scheme != want.Scheme || destination.Host != want.Host ||
		destination.EscapedPath() != want.EscapedPath() || destination.Query().Get("state") != f.grant.params.Get("state") ||
		destination.Query().Get("fixed") != want.Query().Get("fixed") || destination.Query().Get("code") == "" {
		t.Fatal("native response lost its callback, code or state", response.StatusCode)
	}

	return destination.Query().Get("code")
}

// tokenForm 将代码交换绑定到请求的精确回调和凭证密钥
func (f *nativeCallbackFixture) tokenForm(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {f.base.client.ID},
		"code": {code}, "redirect_uri": {f.requested}, "code_verifier": {f.grant.verifier}}
}

// issue 验证已签名的身份，并刷新相同的原生授权信息
func (f *nativeCallbackFixture) issue(t *testing.T) {
	t.Helper()
	status, tokens := f.grant.exchange(t, f.tokenForm(f.authorise(t)))

	if status != 200 {
		t.Fatal("native code exchange failed", status)
	}

	f.grant.token = tokens["access_token"].(string)
	f.grant.idtoken = tokens["id_token"].(string)
	f.grant.refresh = tokens["refresh_token"].(string)
	f.grant.verifyIdentity(t)
	status, rotated := f.grant.exchange(t, url.Values{"grant_type": {"refresh_token"},
		"client_id": {f.base.client.ID}, "refresh_token": {f.grant.refresh}})

	if status != 200 || rotated["access_token"] == nil || rotated["refresh_token"] == nil {
		t.Fatal("native refresh failed", status)
	}
}
