package handler

import (
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// TestNativeCallbackLifecycle 注册、发放、刷新并注销每个支持的本地传输层
func TestNativeCallbackLifecycle(t *testing.T) {
	for _, pair := range [][2]string{
		{"http://127.0.0.1:4000/callback?fixed=one", "http://127.0.0.1:45555/callback?fixed=one"},
		{"http://[::1]/callback?fixed=one", "http://[::1]:45555/callback?fixed=one"},
		{"com.example.app:/callback?fixed=one", "com.example.app:/callback?fixed=one"},
	} {
		t.Run(pair[0], func(t *testing.T) {
			f := newNativeCallbackFixture(t, pair[0], pair[1])
			f.console.call("PATCH", data.StrConcat("/clients/", f.base.client.ID), map[string]any{
				"redirect_uris":           []string{pair[0], "https://app.example.test/callback"},
				"frontchannel_logout_uri": "https://app.example.test/logout-notify",
			}, 200)
			f.issue(t)
			f.verifyLogout(t)
		})
	}
}

// verifyLogout 在浏览器撤销后，检查私有的返回链接
func (f *nativeCallbackFixture) verifyLogout(t *testing.T) {
	t.Helper()
	state := strings.Repeat("native-return", 200)
	values := url.Values{"id_token_hint": {f.grant.idtoken}, "post_logout_redirect_uri": {f.logout}, "state": {state}}
	response, _ := f.base.request(t, "GET", data.StrConcat("/end_session?", values.Encode()), nil, "", "", "", "", true)
	receipt, err := url.Parse(response.Header.Get("Location"))

	if err != nil || response.StatusCode != 302 || receipt.Query().Get("ticket") == "" {
		t.Fatal("native logout did not create a committed receipt", response.StatusCode)
	}

	response, body := f.base.request(t, "GET", receipt.RequestURI(), nil, "", "", "", "", true)
	target, _ := url.Parse(f.logout)
	query := target.Query()
	query.Set("state", state)
	target.RawQuery = query.Encode()

	if response.StatusCode != 200 || !strings.Contains(string(body), data.StrConcat(`href="`, strings.ReplaceAll(target.String(), "&", "&amp;"), `"`)) ||
		strings.Contains(string(body), "ZgotmplZ") {
		t.Fatal("native logout lost its manual return link", response.StatusCode)
	}
	response, _ = f.base.request(t, "GET", "/userinfo", nil, "", "", "", f.grant.token, false)
	if response.StatusCode != 401 {
		t.Fatal("native logout retained the issued access token", response.StatusCode)
	}
}

// TestNativeCallbackCategoryPatch 验证合并后的类别更改，但不保留不兼容的回调
func TestNativeCallbackCategoryPatch(t *testing.T) {
	f := newNativeCallbackFixture(t, "com.example.app:/callback", "com.example.app:/callback")
	path := data.StrConcat("/clients/", f.base.client.ID)
	f.console.call("PATCH", path, map[string]any{"name": "Renamed native application"}, 200)
	f.console.call("PATCH", path, map[string]any{"application_type": "spa"}, 400)
	var current model.Client

	if found, err := database.E.ID(f.base.client.ID).Get(&current); err != nil || !found || current.ApplicationType != "native" ||
		current.Redirects[0] != f.registered {
		t.Fatal("rejected category change altered registration", err)
	}

	f.console.call("PATCH", path, map[string]any{"application_type": "spa",
		"redirect_uris": []string{"https://app.example.test/callback"}, "post_logout_redirect_uris": []string{}}, 200)
	f.console.call("PATCH", path, map[string]any{"application_type": "native", "redirect_uris": []string{f.registered}}, 200)

	for _, key := range []string{"frontchannel_logout_uri", "backchannel_logout_uri"} {
		f.console.call("PATCH", path, map[string]any{key: f.registered}, 400)
	}
}

// TestNativeCodeBinding 尽管注册端口具有灵活性，但始终保持 PKCE 和令牌回调的准确性
func TestNativeCodeBinding(t *testing.T) {
	f := newNativeCallbackFixture(t, "http://127.0.0.1:4000/callback", "http://127.0.0.1:45555/callback")

	for _, kind := range []string{"different port", "wrong proof", "removed callback"} {
		t.Run(kind, func(t *testing.T) {
			form := f.tokenForm(f.authorise(t))

			switch kind {
			case "different port":
				form.Set("redirect_uri", f.registered)
			case "wrong proof":
				form.Set("code_verifier", strings.Repeat("a", 43))
			case "removed callback":
				f.console.call("PATCH", data.StrConcat("/clients/", f.base.client.ID),
					map[string]any{"redirect_uris": []string{"http://127.0.0.1:4000/replaced"}}, 200)
			}

			status, result := f.grant.exchange(t, form)

			if status != 400 || result["error"] != "invalid_grant" || result["access_token"] != nil {
				t.Fatal("native grant escaped callback or proof binding", status)
			}
		})
	}
}

// TestNativeAuthorisationRejectsUnregisteredTargets 在协议重定向之前拒绝 URI 替换
func TestNativeAuthorisationRejectsUnregisteredTargets(t *testing.T) {
	f := newNativeCallbackFixture(t, "http://127.0.0.1:4000/call%2Fback?fixed=one", "http://127.0.0.1:45555/call%2Fback?fixed=one")

	for _, callback := range []string{
		"http://[::1]:45555/call%2Fback?fixed=one", "http://localhost:45555/call%2Fback?fixed=one",
		"https://127.0.0.1:45555/call%2Fback?fixed=one", "http://127.0.0.1:45555/call/back?fixed=one",
		"http://127.0.0.1:45555/call%2Fback?fixed=two", "http://user@127.0.0.1:45555/call%2Fback?fixed=one",
		"http://127.0.0.1:45555/call%2Fback?fixed=one#fragment", "com.other.app:/callback",
	} {
		f.grant.params.Set("redirect_uri", callback)
		f.grant.params.Set("response_type", "unsupported")
		response, _ := f.base.request(t, "GET", data.StrConcat("/authorize?", f.grant.params.Encode()), nil, "", "", "", "", true)

		if response.StatusCode != 400 || response.Header.Get("Location") != "" {
			t.Fatal("native validation redirected to an unregistered destination", response.StatusCode)
		}
	}
}
