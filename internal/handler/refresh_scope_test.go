package handler

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// verifyRefreshScopeClaims 检查作用域过滤，同时不包括凭据或身份声明在失败中
func verifyRefreshScopeClaims(t *testing.T, claims map[string]any, scopes []string) {
	t.Helper()
	if claims["sub"] == nil {
		t.Fatal("scoped response omitted its subject")
	}
	for name, scope := range map[string]string{"email": "email", "name": "profile", "picture": "profile"} {
		if claims[name] != nil && !slices.Contains(scopes, scope) {
			t.Fatal("response leaked a claim outside the selected scope", name)
		}
	}
}

// verifyRefreshScopeTokens 验证已签名身份声明并应用持久化的访问过滤规则
func verifyRefreshScopeTokens(t *testing.T, base *boundaryFixture, tokens map[string]any, scopes []string) string {
	t.Helper()
	returned, ok := tokens["scope"].(string)
	if !ok || !slices.Equal(strings.Fields(returned), scopes) {
		t.Fatal("token response did not use the selected scope")
	}
	signed, err := jwt.ParseSigned(tokens["id_token"].(string), []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal("could not parse the identity token")
	}
	claims := map[string]any{}
	if err := signed.Claims(&base.key.PublicKey, &claims); err != nil {
		t.Fatal("could not verify the identity token")
	}
	verifyRefreshScopeClaims(t, claims, scopes)
	sid, ok := claims["sid"].(string)
	if !ok || sid == "" {
		t.Fatal("identity token omitted its application session")
	}

	// 通过真实的用户信息端点来使用持久化的访问凭证
	response, body := base.request(t, "GET", "/userinfo", nil, "", "", "", tokens["access_token"].(string), false)
	if response.StatusCode != 200 {
		t.Fatal("scoped access token was rejected", response.StatusCode)
	}
	claims = map[string]any{}
	if err := json.Unmarshal(body, &claims); err != nil {
		t.Fatal("could not decode the scoped user information")
	}
	verifyRefreshScopeClaims(t, claims, scopes)
	if slices.Contains(scopes, "email") && claims["email"] == nil {
		t.Fatal("restored email scope did not restore user information")
	}
	if slices.Contains(scopes, "profile") && claims["name"] == nil {
		t.Fatal("restored profile scope did not restore user information")
	}
	return sid
}

// verifyRefreshScopeAuthority 在替换刷新记录中验证原始作用域证据
func verifyRefreshScopeAuthority(t *testing.T, tokens map[string]any, original []string) {
	t.Helper()
	var raw string
	query := "SELECT data::text FROM oidc_refresh WHERE hash=$1"
	if err := database.E.DB().DB.QueryRow(query, security.Digest(tokens["refresh_token"].(string))).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var stored struct{ Scopes []string }
	if err := json.Unmarshal([]byte(raw), &stored); err != nil || !slices.Equal(stored.Scopes, original) {
		t.Fatal("replacement refresh credential lost original scope authority")
	}
}

// runRefreshScopeRotation 通过选定的作用域形式，反复缩小授权并恢复其权限
func runRefreshScopeRotation(
	t *testing.T, base *boundaryFixture, fixture *metadataFixture, values url.Values, original []string, restore string,
) {
	t.Helper()
	var sid string
	for _, selected := range []string{"openid", "profile"} {
		values.Set("scope", selected)
		body := metadataTokenResponse(t, fixture, fixture.form(t, values), 200)
		tokens := fixture.decode(t, body)
		current := verifyRefreshScopeTokens(t, base, tokens, []string{selected})
		if sid != "" && current != sid {
			t.Fatal("narrowed identity token changed the application session")
		}
		sid = current
		values.Set("refresh_token", tokens["refresh_token"].(string))

		// 无效的 scopes 不得使用替代的刷新凭据
		for _, invalid := range []string{"openid outside_original", ""} {
			values.Set("scope", invalid)
			body = metadataTokenResponse(t, fixture, fixture.form(t, values), 400)
			if fixture.decode(t, body)["error"] != "invalid_scope" {
				t.Fatal("scope escalation or explicit empty scope did not return invalid_scope")
			}
		}

		values.Del("scope")
		if restore == "explicit" {
			values.Set("scope", strings.Join(original, " "))
		}
		body = metadataTokenResponse(t, fixture, fixture.form(t, values), 200)
		tokens = fixture.decode(t, body)
		if verifyRefreshScopeTokens(t, base, tokens, original) != sid {
			t.Fatal("restored identity token changed the application session")
		}
		verifyRefreshScopeAuthority(t, tokens, original)
		values.Set("refresh_token", tokens["refresh_token"].(string))
	}
}

// TestStaticRefreshScopeRestoration 在浏览器授权轮换过程中，保持原始的作用域不变
func TestStaticRefreshScopeRestoration(t *testing.T) {
	base := newBoundaryFixture(t)
	for _, restore := range []string{"omitted", "explicit"} {
		t.Run(restore, func(t *testing.T) {
			grant := newBoundaryGrantFixture(base)
			grant.issue(t)
			fixture := &metadataFixture{app: base.app}
			values := url.Values{"grant_type": {"refresh_token"}, "client_id": {base.client.ID}, "refresh_token": {grant.refresh}}
			runRefreshScopeRotation(t, base, fixture, values, strings.Fields(grant.params.Get("scope")), restore)
		})
	}
}

// TestDynamicRefreshScopeRestoration 在保留动态元数据验证的同时，保持原有的作用域
func TestDynamicRefreshScopeRestoration(t *testing.T) {
	base := newBoundaryFixture(t)
	enableMetadataTest(t, true)
	defer enableMetadataTest(t, false)
	for _, restore := range []string{"omitted", "explicit"} {
		t.Run(restore, func(t *testing.T) {
			fixture := newMetadataFixture(t, base.app, &base.key.PublicKey, "refresh scope")
			values := metadataGrantValues(t, fixture, "refresh_token")
			runRefreshScopeRotation(t, base, fixture, values, strings.Fields(fixture.parameters(t).Get("scope")), restore)
		})
	}
}

// TestRefreshScopePolicyWithdrawal 在消耗减少后的请求之前，先对比原始权限和当前策略
func TestRefreshScopePolicyWithdrawal(t *testing.T) {
	base := newBoundaryFixture(t)
	grant := newBoundaryGrantFixture(base)
	grant.issue(t)
	fixture := &metadataFixture{app: base.app}
	values := url.Values{
		"grant_type": {"refresh_token"}, "client_id": {base.client.ID}, "refresh_token": {grant.refresh}, "scope": {"openid"},
	}
	metadataTestExec(t, "UPDATE oidc_clients SET allowed_scopes=? WHERE id=?", `["openid"]`, base.client.ID)
	body := metadataTokenResponse(t, fixture, fixture.form(t, values), 400)
	if fixture.decode(t, body)["error"] != "invalid_scope" {
		t.Fatal("narrow request bypassed withdrawal of original application authority")
	}

	metadataTestExec(t, "UPDATE oidc_clients SET allowed_scopes=? WHERE id=?", `["openid","profile","email","offline_access"]`, base.client.ID)
	body = metadataTokenResponse(t, fixture, fixture.form(t, values), 200)
	tokens := fixture.decode(t, body)
	verifyRefreshScopeTokens(t, base, tokens, []string{"openid"})
	verifyRefreshScopeAuthority(t, tokens, strings.Fields(grant.params.Get("scope")))
}
