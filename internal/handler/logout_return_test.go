package handler

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// changeLogoutBrowser 使得已发布的提示不适合撤销当前浏览器会话
func changeLogoutBrowser(t *testing.T, f *logoutReturnFixture, kind string) {
	t.Helper()
	switch kind {
	case "expired browser":
		metadataTestExec(t, "UPDATE sessions SET expires_at=now()-interval '1 minute' WHERE audience='account'")
	case "deleted browser":
		metadataTestExec(t, "DELETE FROM sessions WHERE audience='account'")
	case "mismatched sid":
		f.resignHint(t, func(claims map[string]any) { claims["sid"] = security.Token() })
	case "missing sid":
		f.resignHint(t, func(claims map[string]any) { delete(claims, "sid") })
	case "ended binding":
		metadataTestExec(t, "UPDATE oidc_rp_sessions SET ended_at=now()")
	case "expired binding":
		metadataTestExec(t, "UPDATE oidc_rp_sessions SET expires_at=now()-interval '1 minute'")

	case "different account":
		email := data.StrConcat(security.UID(), "@example.test")
		user := model.User{ID: security.UUID(), UID: security.UID(), Email: &email}
		if _, err := database.E.Insert(&user); err != nil {
			t.Fatal(err)
		}
		metadataTestExec(t, "UPDATE sessions SET user_id=? WHERE audience='account'", user.ID)
	case "client locator":
		f.values.Del("id_token_hint")
		f.values.Set("client_id", f.base.client.ID)
	}
}

// TestLogoutHarmlessReturn 在返回 RP 时保持与浏览器无关的权限不变
func TestLogoutHarmlessReturn(t *testing.T) {
	for _, kind := range []string{"missing browser", "expired browser", "deleted browser", "mismatched sid", "missing sid",
		"ended binding", "expired binding", "different account", "client locator"} {
		t.Run(kind, func(t *testing.T) {
			f := newLogoutReturnFixture(t)
			changeLogoutBrowser(t, f, kind)
			f.assertReturn(t, "GET", kind != "missing browser")
			f.assertReturn(t, "POST", kind != "missing browser")
		})
	}
}

// TestLogoutRemovedSigningKey 在实际签发方密钥轮换之后，仅使用旧的提示作为应用定位器
func TestLogoutRemovedSigningKey(t *testing.T) {
	f := newLogoutReturnFixture(t)
	removeHintVerificationKey(t)
	f.assertReturn(t, "GET", true)
	f.assertReturn(t, "POST", false)
	invalidateLogoutReturn(t, f, "invalid signature")
	f.assertReturn(t, "GET", true)
	f.values.Set("post_logout_redirect_uri", "https://unregistered.example/logout")
	if response := f.request(t, "GET", true); response.StatusCode != 400 || response.Header.Get("Location") != "" {
		t.Fatal("old signing key bypassed callback registration", response.StatusCode)
	}

	// 同样的老方法仍然无法通过严格的授权验证
	params, _ := url.ParseQuery(f.grant.params.Encode())
	params.Set("id_token_hint", f.grant.idtoken)
	params.Set("prompt", "none")
	response, _ := f.base.request(t, "GET", data.StrConcat("/authorize?", params.Encode()), nil, "", "", "", "", true)
	target, err := url.Parse(response.Header.Get("Location"))
	if err != nil || target.Query().Get("code") != "" || response.StatusCode < 400 && target.Query().Get("error") == "" {
		t.Fatal("unverifiable logout locator became authorisation evidence")
	}
}

// TestLogoutReturnTransport 拒绝不支持的方法、形式不明确的来源以及过大的提示，除非进行撤销操作
func TestLogoutReturnTransport(t *testing.T) {
	f := newLogoutReturnFixture(t)
	before := logoutAuthoritySnapshot(t)
	response := f.request(t, "PUT", true)
	if response.StatusCode != 405 || response.Header.Get("Allow") != "GET, POST" {
		t.Fatal("logout accepted an unsupported HTTP method", response.StatusCode)
	}
	f.values.Set("client_id", f.base.client.ID)
	response, _ = f.base.request(t, "POST", data.StrConcat("/end_session?client_id=", f.base.client.ID),
		strings.NewReader(f.values.Encode()), "", "", "application/x-www-form-urlencoded", "", true)
	if response.StatusCode != 400 {
		t.Fatal("logout accepted duplicate parameters across query and form", response.StatusCode)
	}
	f.values.Set("id_token_hint", strings.Repeat("a", 40*1024))
	response = f.request(t, "POST", true)
	if response.StatusCode != 400 || before != logoutAuthoritySnapshot(t) {
		t.Fatal("oversized logout input changed browser authority", response.StatusCode)
	}
}

// TestLogoutExpiredVerifiedHint 只要提示签名仍然可验证，就会继续撤销匹配的浏览器
func TestLogoutExpiredVerifiedHint(t *testing.T) {
	f := newLogoutReturnFixture(t)
	f.resignHint(t, func(claims map[string]any) { claims["exp"] = time.Now().Add(-time.Hour).Unix() })
	response := f.request(t, "POST", true)
	if response.StatusCode != 302 || len(response.Cookies()) < 2 {
		t.Fatal("verified expired hint did not complete browser logout", response.StatusCode)
	}
	state := logoutAuthoritySnapshot(t)
	if state[0] != 0 || state[1] == 0 || state[2] == 0 || state[3] == 0 {
		t.Fatal("verified browser logout did not revoke its durable authority")
	}
}

// invalidateLogoutReturn 构建被拒绝的请求，但不更改其已注册的应用
func invalidateLogoutReturn(t *testing.T, f *logoutReturnFixture, kind string) {
	t.Helper()
	switch kind {
	case "unregistered callback":
		f.values.Set("post_logout_redirect_uri", "https://unregistered.example/logout")
	case "removed callback":
		metadataTestExec(t, "UPDATE oidc_clients SET logout_redirects='[]' WHERE id=?", f.base.client.ID)
	case "disabled application":
		metadataTestExec(t, "UPDATE oidc_clients SET disabled=true WHERE id=?", f.base.client.ID)
	case "conflicting client":
		f.values.Set("client_id", "another-application")
	case "duplicate state":
		f.values.Add("state", "second")
	case "malformed hint":
		f.values.Set("id_token_hint", "malformed")

	case "foreign issuer":
		f.resignHint(t, func(claims map[string]any) { claims["iss"] = "https://foreign.example" })
	case "wrong audience":
		f.resignHint(t, func(claims map[string]any) { claims["aud"] = []string{"other"} })
	case "invalid signature":
		parts := strings.Split(f.grant.idtoken, ".")
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		signature[0] ^= 1
		parts[2] = base64.RawURLEncoding.EncodeToString(signature)
		f.values.Set("id_token_hint", strings.Join(parts, "."))
	}
}

// TestLogoutReturnRejectsInvalidRequests 在提示或返回地址验证失败时保留权限
func TestLogoutReturnRejectsInvalidRequests(t *testing.T) {
	for _, kind := range []string{"unregistered callback", "removed callback", "disabled application", "conflicting client",
		"duplicate state", "malformed hint", "foreign issuer", "wrong audience", "invalid signature"} {
		t.Run(kind, func(t *testing.T) {
			f := newLogoutReturnFixture(t)
			invalidateLogoutReturn(t, f, kind)
			before := logoutAuthoritySnapshot(t)
			response := f.request(t, "GET", true)
			if response.StatusCode < 400 || response.Header.Get("Location") != "" || len(response.Cookies()) != 0 {
				t.Fatal("invalid logout request redirected or changed browser cookies", response.StatusCode)
			}
			if before != logoutAuthoritySnapshot(t) {
				t.Fatal("invalid logout request changed durable authority")
			}
		})
	}
}
