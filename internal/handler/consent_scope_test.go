package handler

import (
	"encoding/json"
	"net/url"
	"slices"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"go.gh.ink/toolbox/data"
)

// TestChangedBrowserConsentRequiresNewRequest 在注册权限变更后，验证提示信息和提交内容
func TestChangedBrowserConsentRequiresNewRequest(t *testing.T) {
	for _, change := range []string{"callback", "scope"} {
		t.Run(change, func(t *testing.T) {
			fixture := newBoundaryFixture(t)
			params := newBoundaryGrantFixture(fixture).params
			params.Set("scope", "openid profile")
			response, _ := fixture.request(t, "GET", data.StrConcat("/authorize?", params.Encode()), nil, "", "", "", "", true)
			resume, err := url.Parse(response.Header.Get("Location"))
			if err != nil || resume.Query().Get("request") == "" {
				t.Fatal("missing consent request")
			}
			path := data.StrConcat("/oidc/interaction/", resume.Query().Get("request"))
			if change == "callback" {
				metadataTestExec(t, "UPDATE oidc_clients SET redirects='[]' WHERE id=?", fixture.client.ID)
			} else {
				metadataTestExec(t, `UPDATE oidc_clients SET allowed_scopes='["openid"]' WHERE id=?`, fixture.client.ID)
			}

			status, result := fixture.api(t, "POST", path, map[string]bool{"accept": true}, fixture.accountOrigin, fixture.csrf)
			if status != 400 || result["error_code"] != "authorisation_request_expired" {
				t.Fatal("changed application requested sign-in on submission", status, result["error_code"])
			}
			status, result = fixture.api(t, "GET", path, nil, fixture.accountOrigin, "")
			if status != 400 || result["error_code"] != "authorisation_request_expired" {
				t.Fatal("changed application still displayed the old prompt", status, result["error_code"])
			}
		})
	}
}

// assertConsentScopeSet 检查持久化的权限，无需依赖插入顺序
func assertConsentScopeSet(t *testing.T, userID, clientID string, expected []string) {
	t.Helper()
	var raw string
	if err := database.E.DB().DB.QueryRow("SELECT scopes::text FROM consents WHERE user_id=$1 AND client_id=$2", userID, clientID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var scopes []string
	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		t.Fatal(err)
	}
	slices.Sort(scopes)
	if !slices.Equal(scopes, expected) {
		t.Fatal("consent scope authority was replaced or duplicated", scopes)
	}
}

// TestBrowserConsentScopesAccumulate 在不扩大个人访问权限的情况下，保留更广泛的授权同意
func TestBrowserConsentScopesAccumulate(t *testing.T) {
	base := newBoundaryFixture(t)
	grant := newBoundaryGrantFixture(base)
	grant.issue(t)
	grant.params.Set("scope", "openid offline_access")
	grant.issue(t)
	assertConsentScopeSet(t, base.u.ID, base.client.ID, []string{"email", "offline_access", "openid", "profile"})
	response, body := base.request(t, "GET", "/userinfo", nil, "", "", "", grant.token, false)
	var claims map[string]any
	if json.Unmarshal(body, &claims) != nil || response.StatusCode != 200 || claims["email"] != nil || claims["name"] != nil {
		t.Fatal("accumulated consent widened the current access grant")
	}
	grant.params.Set("scope", "openid offline_access phone")
	grant.issue(t)
	assertConsentScopeSet(t, base.u.ID, base.client.ID, []string{"email", "offline_access", "openid", "phone", "profile"})
}

// TestDeviceConsentScopesAccumulate 在批准更广泛的设备请求和更具体的设备请求时，保持浏览器的授权同意
func TestDeviceConsentScopesAccumulate(t *testing.T) {
	base := newBoundaryFixture(t)
	enableDeviceTest(t, true)
	t.Cleanup(func() { enableDeviceTest(t, false); resetDeviceRate(t) })
	resetDeviceRate(t)
	f := newDeviceFixture(t, base.app, &base.key.PublicKey, "consent scopes")
	metadataTestExec(t, "INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,?::jsonb)", f.user.ID, f.client.ID, `["openid","address"]`)
	for _, scope := range []string{"openid profile email offline_access", "openid"} {
		values := url.Values{"client_id": {f.client.ID}, "scope": {scope}}
		pending := f.request(t, f.formRequest(t, "/device_authorization", values), 200)
		id := f.claim(t, pending)
		f.decide(t, id, true, 200)
		assertConsentScopeSet(t, f.user.ID, f.client.ID, []string{"address", "email", "offline_access", "openid", "profile"})
	}
}
