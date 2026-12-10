package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"go.gh.ink/toolbox/data"
)

// TestStoredCallbackQuery 在提供方响应之前，拒绝冲突的旧注册信息
func TestStoredCallbackQuery(t *testing.T) {
	fixture := newBoundaryFixture(t)
	address := "https://app.example.test/callback?state=checkout"
	registered, err := json.Marshal([]string{address})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.E.Exec("UPDATE oidc_clients SET redirects=? WHERE id=?", string(registered), fixture.client.ID); err != nil {
		t.Fatal(err)
	}

	grant := newBoundaryGrantFixture(fixture)
	grant.params.Set("redirect_uri", address)
	grant.params.Set("response_type", "unsupported")
	response, _ := fixture.request(t, "GET", data.StrConcat("/authorize?", grant.params.Encode()), nil, "", "", "", "", true)
	if response.StatusCode != http.StatusBadRequest || response.Header.Get("Location") != "" {
		t.Fatal("conflicting registration received an authorisation response", response.StatusCode)
	}
}

// pendingCallback 完成浏览器中的授权确认，此步不签发授权码
func pendingCallback(t *testing.T, fixture *boundaryFixture, state string) string {
	t.Helper()
	grant := newBoundaryGrantFixture(fixture)
	grant.params.Set("state", state)
	response, _ := fixture.request(t, "GET", data.StrConcat("/authorize?", grant.params.Encode()), nil, "", "", "", "", true)

	if response.StatusCode != 302 {
		t.Fatal("authorisation did not start", response.StatusCode)
	}

	target, err := url.Parse(response.Header.Get("Location"))

	if err != nil || target.Query().Get("request") == "" {
		t.Fatal("authorisation request missing", err)
	}

	id := target.Query().Get("request")
	response, _ = fixture.request(t, "GET", target.RequestURI(), nil, "", "", "", "", true)

	if response.StatusCode != 302 {
		t.Fatal("browser resume failed", response.StatusCode)
	}

	status, _ := fixture.api(t, "POST", data.StrConcat("/oidc/interaction/", id), map[string]bool{"accept": true}, fixture.accountOrigin, fixture.csrf)

	if status != 200 {
		t.Fatal("browser consent failed", status)
	}

	return id
}

// secondCallbackBrowser 在建立独立的浏览器绑定时，共享已登录的账号
func secondCallbackBrowser(fixture *boundaryFixture) *boundaryFixture {
	return &boundaryFixture{
		app: fixture.app, u: fixture.u, csrf: fixture.csrf, client: fixture.client, accountOrigin: fixture.accountOrigin,
		cookies: map[string]*http.Cookie{authsvc.CookieName("account"): fixture.cookies[authsvc.CookieName("account")]},
	}
}

// TestAuthorisationCallbackMethods 在浏览器请求收到代码之前，拒绝表单的覆盖
func TestAuthorisationCallbackMethods(t *testing.T) {
	fixture := newBoundaryFixture(t)
	first := pendingCallback(t, fixture, "first-browser")
	second := pendingCallback(t, secondCallbackBrowser(fixture), "second-browser")

	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} {
		t.Run(method, func(t *testing.T) {
			response, _ := fixture.request(t, method, data.StrConcat("/authorize/callback?id=", first), strings.NewReader(data.StrConcat("id=", second)),
				"", "", "application/x-www-form-urlencoded", "", true)

			if response.StatusCode != 405 || response.Header.Get("Allow") != "GET" || response.Header.Get("Location") != "" {
				t.Fatal("callback accepted a non-GET method", response.StatusCode)
			}
		})
	}

	// 不允许选择含糊不清或格式错误的查询
	for _, query := range []string{data.StrConcat("id=", first, "&id=", second), data.StrConcat("id=", first, "&bad=%ZZ"), ""} {
		response, _ := fixture.request(t, "GET", data.StrConcat("/authorize/callback?", query), strings.NewReader(data.StrConcat("id=", second)),
			"", "", "application/x-www-form-urlencoded", "", true)

		if response.StatusCode != 400 || response.Header.Get("Location") != "" {
			t.Fatal("invalid callback query accepted", response.StatusCode)
		}
	}

	var count int

	if err := database.E.DB().QueryRow("SELECT count(*) FROM oidc_codes").Scan(&count); err != nil || count != 0 {
		t.Fatal("rejected callback issued an authorisation code", err)
	}
}

// TestAuthorisationCallbackUsesVerifiedRequest 在发出浏览器请求时忽略预先解析的表单状态
func TestAuthorisationCallbackUsesVerifiedRequest(t *testing.T) {
	fixture := newBoundaryFixture(t)
	first := pendingCallback(t, fixture, "first-browser")
	second := pendingCallback(t, secondCallbackBrowser(fixture), "second-browser")
	request := httptest.NewRequest("GET", data.StrConcat("http://localhost:8080/authorize/callback?id=", first), strings.NewReader(data.StrConcat("id=", second)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Form = url.Values{"id": {second}}
	request.PostForm = url.Values{"id": {second}}
	request.AddCookie(fixture.cookies[authsvc.CookieName("account")])
	binding := fixture.cookies[authsvc.CookieName("browser")].Value
	request = request.WithContext(oidcsvc.WithBrowser(context.Background(), nil, nil, binding))
	response := httptest.NewRecorder()
	oidcsvc.Handler().ServeHTTP(response, request)
	target, err := url.Parse(response.Header().Get("Location"))

	if err != nil || response.Code != 302 || target.Query().Get("state") != "first-browser" || target.Query().Get("code") == "" {
		t.Fatal("callback issued from unverified form authority", response.Code)
	}

	var requestID string

	if err := database.E.DB().QueryRow("SELECT request_id FROM oidc_codes WHERE hash=$1", security.Digest(target.Query().Get("code"))).Scan(
		&requestID,
	); err != nil || requestID != first {
		t.Fatal("stored code belongs to the unverified request", err)
	}
	if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("direct callback response exposed code caching or referrer propagation")
	}
}

// TestAuthorisationRequestLookupRequiresBrowser 防止直接提供方查找绕过浏览器权限
func TestAuthorisationRequestLookupRequiresBrowser(t *testing.T) {
	fixture := newBoundaryFixture(t)
	first := pendingCallback(t, fixture, "first-browser")
	second := pendingCallback(t, secondCallbackBrowser(fixture), "second-browser")
	binding := fixture.cookies[authsvc.CookieName("browser")].Value
	ctx := oidcsvc.WithBrowser(context.Background(), nil, fixture.u, binding)

	if _, err := oidcsvc.S.AuthRequestByID(ctx, first); err != nil {
		t.Fatal("matching browser lookup failed", err)
	}

	for _, tc := range []struct {
		id, binding string
		user        *model.User
	}{
		{second, binding, fixture.u}, {first, "", fixture.u}, {first, binding, nil}, {first, binding, &model.User{UID: "another-user"}},
	} {
		ctx = oidcsvc.WithBrowser(context.Background(), nil, tc.user, tc.binding)

		if _, err := oidcsvc.S.AuthRequestByID(ctx, tc.id); err == nil {
			t.Fatal("unbound provider request lookup accepted")
		}
	}
}
