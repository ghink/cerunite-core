package handler

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestUserinfoFormBearer 通过已注册的路由，为标头和表单凭据返回相同的主体
func TestUserinfoFormBearer(t *testing.T) {
	base := newBoundaryFixture(t)
	grant := newBoundaryGrantFixture(base)
	grant.issue(t)
	form := url.Values{"access_token": {grant.token}}
	header, headerBody := base.request(t, "POST", "/userinfo", nil, "", "", "", grant.token, false)
	post, postBody := base.request(t, "POST", "/userinfo", strings.NewReader(form.Encode()), "", "", "application/x-www-form-urlencoded", "", false)
	var first, second map[string]any
	if header.StatusCode != 200 || post.StatusCode != 200 || json.Unmarshal(headerBody, &first) != nil || json.Unmarshal(postBody, &second) != nil {
		t.Fatal("user information was unavailable", header.StatusCode, post.StatusCode)
	}
	if first["sub"] == nil || first["sub"] == "" || first["sub"] != second["sub"] {
		t.Fatal("user information subjects differed")
	}
}

// assertUserinfoRejection 验证公开的 Bearer 认证失败响应会隐藏凭据和响应正文
func assertUserinfoRejection(t *testing.T, base *boundaryFixture, token string, status int, code string) {
	t.Helper()
	response, body := base.request(t, "GET", "/userinfo", nil, "", "", "", token, false)
	var failure map[string]any
	if json.Unmarshal(body, &failure) != nil || response.StatusCode != status || failure["error"] != code {
		t.Fatal("user-information rejection changed its public contract", response.StatusCode)
	}
	if status == 401 && (response.Header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` ||
		response.Header.Get("Cache-Control") != "no-store") {
		t.Fatal("invalid bearer response omitted its challenge or cache restriction")
	}
}

// invalidateUserinfoGrant 更改现有访问凭据的一个权威来源
func invalidateUserinfoGrant(t *testing.T, base *boundaryFixture, grant *boundaryGrantFixture, kind string) {
	t.Helper()
	switch kind {
	case "expired":
		metadataTestExec(t, "UPDATE oidc_tokens SET expires_at=now()-interval '1 minute' WHERE client_id=?", base.client.ID)
	case "revoked":
		metadataTestExec(t, "UPDATE oidc_tokens SET revoked=true WHERE client_id=?", base.client.ID)
	case "deleted":
		metadataTestExec(t, "DELETE FROM oidc_tokens WHERE client_id=?", base.client.ID)
	case "family revoked":
		query := "INSERT INTO oidc_family_revocations(family) SELECT family FROM oidc_refresh WHERE hash=?"
		metadataTestExec(t, query, security.Digest(grant.refresh))
	case "account disabled":
		metadataTestExec(t, "UPDATE users SET disabled=true WHERE uid=?", base.u.UID)
	case "application disabled":
		metadataTestExec(t, "UPDATE oidc_clients SET disabled=true WHERE id=?", base.client.ID)
	}
}

// TestUserinfoInvalidBearerStatus 通过 HTTP 边界验证已过期的、被撤销的以及结构无效的凭据
func TestUserinfoInvalidBearerStatus(t *testing.T) {
	for _, kind := range []string{"expired", "revoked", "deleted", "family revoked", "account disabled", "application disabled"} {
		t.Run(kind, func(t *testing.T) {
			base := newBoundaryFixture(t)
			grant := newBoundaryGrantFixture(base)
			grant.issue(t)
			invalidateUserinfoGrant(t, base, grant, kind)
			assertUserinfoRejection(t, base, grant.token, 401, "invalid_token")
		})
	}

	// 分离凭据命名空间，畸形输入不得获取成功用户信息
	base := newBoundaryFixture(t)
	for _, kind := range []string{"malformed", "management", "personal"} {
		t.Run(kind, func(t *testing.T) {
			token := "invalid-bearer-value"
			if kind == "management" {
				token = data.StrConcat("mgt_", security.Token())
			} else if kind == "personal" {
				token = data.StrConcat("pat_", security.Token())
			}
			assertUserinfoRejection(t, base, token, 401, "invalid_token")
		})
	}
}

// TestUserinfoOriginDenialStaysForbidden 区分来源策略拒绝与 Bearer 凭据过期
func TestUserinfoOriginDenialStaysForbidden(t *testing.T) {
	base := newBoundaryFixture(t)
	grant := newBoundaryGrantFixture(base)
	grant.issue(t)
	response, body := base.request(t, "GET", "/userinfo", nil, "https://unregistered.example", "", "", grant.token, false)
	var failure map[string]any
	if json.Unmarshal(body, &failure) != nil || response.StatusCode != 403 || failure["error"] != "access_denied" {
		t.Fatal("origin policy was misclassified as an invalid bearer")
	}
	if response.Header.Get("WWW-Authenticate") != "" {
		t.Fatal("origin policy incorrectly requested replacement credentials")
	}
}

// requireRefreshAuthentication 在颁发有效的刷新授权后更改应用策略
func requireRefreshAuthentication(t *testing.T, base *boundaryFixture, grant *boundaryGrantFixture, kind string) {
	t.Helper()
	if kind == "MFA" {
		metadataTestExec(t, "UPDATE oidc_clients SET require_mfa=true WHERE id=?", base.client.ID)
		return
	}
	metadataTestExec(t, "UPDATE oidc_clients SET max_session_age_seconds=1 WHERE id=?", base.client.ID)
	query := "UPDATE oidc_refresh SET data=jsonb_set(data::jsonb,'{auth_time}',to_jsonb($1::text))::text WHERE hash=$2"
	_, err := database.E.DB().DB.Exec(query, time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), security.Digest(grant.refresh))
	if err != nil {
		t.Fatal(err)
	}
}

// TestRefreshAuthenticationFailureIsTerminal 刷新后的身份验证结果不再符合当前策略时返回 invalid_grant
func TestRefreshAuthenticationFailureIsTerminal(t *testing.T) {
	for _, kind := range []string{"MFA", "authentication age"} {
		t.Run(kind, func(t *testing.T) {
			base := newBoundaryFixture(t)
			grant := newBoundaryGrantFixture(base)
			grant.issue(t)
			requireRefreshAuthentication(t, base, grant, kind)
			values := url.Values{"grant_type": {"refresh_token"}, "client_id": {base.client.ID}, "refresh_token": {grant.refresh}}
			status, response := grant.exchange(t, values)
			if status != 400 || response["error"] != "invalid_grant" {
				t.Fatal("refresh authentication policy did not return terminal invalid_grant", status)
			}

			var used bool
			query := "SELECT used FROM oidc_refresh WHERE hash=$1"
			if err := database.E.DB().DB.QueryRow(query, security.Digest(grant.refresh)).Scan(&used); err != nil || used {
				t.Fatal("policy rejection consumed a refresh credential", err)
			}
		})
	}
}
