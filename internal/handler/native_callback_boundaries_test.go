package handler

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"go.gh.ink/toolbox/data"
)

// TestNativeResponseModes 在查询模式下保留私有的回调，并保留 HTTP 形式的响应
func TestNativeResponseModes(t *testing.T) {
	f := newNativeCallbackFixture(t, "com.example.app:/callback", "com.example.app:/callback")
	f.grant.params.Set("response_mode", "form_post")
	response, _ := f.base.request(t, "GET", data.StrConcat("/authorize?", f.grant.params.Encode()), nil, "", "", "", "", true)

	if response.StatusCode != 400 || response.Header.Get("Location") != "" {
		t.Fatal("private callback accepted an HTTP form response", response.StatusCode)
	}

	f.grant.params.Del("response_mode")
	f.grant.params.Del("code_challenge")
	f.grant.params.Del("code_challenge_method")
	response, _ = f.base.request(t, "GET", data.StrConcat("/authorize?", f.grant.params.Encode()), nil, "", "", "", "", true)
	target, err := url.Parse(response.Header.Get("Location"))

	if err != nil || target.Scheme != "com.example.app" || target.Query().Get("error") != "invalid_request" || target.Query().Get("code") != "" {
		t.Fatal("native authorisation accepted missing PKCE or lost its registered error callback")
	}

	f.console.call("PATCH", data.StrConcat("/clients/", f.base.client.ID), map[string]any{
		"redirect_uris": []string{"http://127.0.0.1:4000/callback"}}, 200)
	f.grant = newBoundaryGrantFixture(f.base)
	f.grant.params.Set("redirect_uri", "http://127.0.0.1:45555/callback")
	f.grant.verifyFormPost(t)
}

// TestNativeMachineRegistration 通过机器管理应用相同的类别策略
func TestNativeMachineRegistration(t *testing.T) {
	base := newBoundaryFixture(t)
	machine := newManagementFixture(t, base.app)
	id, secret := machine.create()
	token := machine.issue(id, secret)
	created := machine.api("POST", "/clients", map[string]any{"name": "Native worker", "kind": "public", "application_type": "native",
		"redirect_uris": []string{"com.example.worker:/callback"}}, token, 200).(map[string]any)
	clientID := created["client_id"].(string)
	machine.api("PATCH", data.StrConcat("/clients/", clientID), map[string]any{"application_type": "spa"}, token, 400)
	machine.api("PATCH", data.StrConcat("/clients/", clientID), map[string]any{"redirect_uris": []string{"http://[::1]:4000/callback"}}, token, 200)
	machine.api("PATCH", data.StrConcat("/clients/", clientID), map[string]any{"application_type": "spa"}, token, 200)
}

// TestNativeStoredLoopbackGrant 独立于注册验证，独立检查运行时端口处理
func TestNativeStoredLoopbackGrant(t *testing.T) {
	base := newBoundaryFixture(t)
	registered, requested := "http://127.0.0.1:4000/callback", "http://127.0.0.1:45555/callback"
	encoded, _ := json.Marshal([]string{registered})

	if _, err := database.E.Exec("UPDATE oidc_clients SET application_type='native',redirects=? WHERE id=?", string(encoded), base.client.ID); err != nil {
		t.Fatal(err)
	}

	base.client.ApplicationType, base.client.Redirects = "native", []string{registered}
	grant := newBoundaryGrantFixture(base)
	grant.params.Set("redirect_uri", requested)
	f := &nativeCallbackFixture{base: base, grant: grant, registered: registered, requested: requested}
	f.issue(t)
	grant.params.Set("redirect_uri", strings.Replace(requested, "127.0.0.1", "[::1]", 1))
	grant.params.Set("response_type", "unsupported")
	response, _ := base.request(t, "GET", data.StrConcat("/authorize?", grant.params.Encode()), nil, "", "", "", "", true)

	if response.StatusCode != 400 || response.Header.Get("Location") != "" {
		t.Fatal("stored native callback allowed another loopback address", response.StatusCode)
	}
}

// TestNativeStoredCallbackRejection 检查提供方错误、重定向以及参数来源的模糊性
func TestNativeStoredCallbackRejection(t *testing.T) {
	base := newBoundaryFixture(t)
	encoded, _ := json.Marshal([]string{"http://127.0.0.1:4000/callback"})
	if _, err := database.E.Exec("UPDATE oidc_clients SET application_type='native',redirects=? WHERE id=?", string(encoded), base.client.ID); err != nil {
		t.Fatal(err)
	}
	grant := newBoundaryGrantFixture(base)
	grant.params.Set("redirect_uri", "http://[::1]:45555/callback")
	grant.params.Set("response_type", "unsupported")
	response, _ := base.request(t, "GET", data.StrConcat("/authorize?", grant.params.Encode()), nil, "", "", "", "", true)
	if response.StatusCode != 400 || response.Header.Get("Location") != "" {
		t.Fatal("provider error reached an unregistered loopback address", response.StatusCode)
	}
	grant.params.Set("redirect_uri", "http://127.0.0.1:45555/callback")
	grant.params.Add("redirect_uri", "http://[::1]:45555/callback")
	response, _ = base.request(t, "POST", "/authorize", strings.NewReader(grant.params.Encode()),
		"", "", "application/x-www-form-urlencoded", "", true)
	if response.StatusCode != 400 || response.Header.Get("Location") != "" {
		t.Fatal("duplicate callback parameters bypassed native validation", response.StatusCode)
	}
}
