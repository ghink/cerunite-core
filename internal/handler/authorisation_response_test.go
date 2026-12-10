package handler

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestBrowserConsentUsesCurrentAge 通过新的登录操作来遵循更严格的应用策略
func TestBrowserConsentUsesCurrentAge(t *testing.T) {
	fixture := newBoundaryFixture(t)
	if _, err := database.E.Exec("UPDATE sessions SET auth_time=clock_timestamp()-interval '2 minutes' WHERE user_id=?", fixture.u.ID); err != nil {
		t.Fatal(err)
	}
	parameters := newBoundaryGrantFixture(fixture).params
	parameters.Set("login_hint", "visitor@example.test")
	response, _ := fixture.request(t, "GET", data.StrConcat("/authorize?", parameters.Encode()), nil, "", "", "", "", true)
	resume, err := url.Parse(response.Header.Get("Location"))
	if err != nil || response.StatusCode != http.StatusFound || resume.Query().Get("request") == "" {
		t.Fatal("missing consent continuation", response.StatusCode)
	}

	// 在浏览器保留待处理请求时，收紧应用策略
	path := data.StrConcat("/oidc/interaction/", resume.Query().Get("request"))
	if _, err := database.E.Exec("UPDATE oidc_clients SET max_session_age_seconds=30 WHERE id=?", fixture.client.ID); err != nil {
		t.Fatal(err)
	}
	status, prompt := fixture.api(t, "GET", path, nil, fixture.accountOrigin, "")
	if status != http.StatusOK || prompt["data"].(map[string]any)["reauthenticate"] != true {
		t.Fatal("the prompt missed the tighter session age", status)
	}
	if prompt["data"].(map[string]any)["login_hint"] != "visitor@example.test" || resume.Query().Has("login_hint") {
		t.Fatal("the identifier suggestion did not stay in the bound interaction")
	}

	// 确认新登录能够完成原始请求
	if _, err := database.E.Exec("UPDATE sessions SET auth_time=clock_timestamp() WHERE user_id=?", fixture.u.ID); err != nil {
		t.Fatal(err)
	}
	status, prompt = fixture.api(t, "GET", path, nil, fixture.accountOrigin, "")
	if status != http.StatusOK || prompt["data"].(map[string]any)["reauthenticate"] != false {
		t.Fatal("the prompt rejected fresh sign-in", status)
	}
	status, _ = fixture.api(t, "POST", path, map[string]bool{"accept": true}, fixture.accountOrigin, fixture.csrf)
	if status != http.StatusOK {
		t.Fatal("fresh sign-in could not complete consent", status)
	}
}

// registerURLFixture 添加一个静态应用，该应用的标识符需要签发方的响应
func registerURLFixture(t *testing.T, fixture *boundaryFixture) {
	t.Helper()
	fixture.client.ID = data.StrConcat("https://app.example.test/registration/", security.UID())
	if _, err := database.E.Insert(&fixture.client); err != nil {
		t.Fatal(err)
	}
}

// decideFixtureConsent 提交浏览器决策并返回其继续地址
func decideFixtureConsent(t *testing.T, fixture *boundaryFixture, parameters url.Values, accept bool) string {
	t.Helper()
	response, _ := fixture.request(t, "GET", data.StrConcat("/authorize?", parameters.Encode()), nil, "", "", "", "", true)
	resume, err := url.Parse(response.Header.Get("Location"))
	if err != nil || response.StatusCode != http.StatusFound || resume.Query().Get("request") == "" || resume.Query().Has("iss") {
		t.Fatal("authorisation did not return an internal consent continuation", response.StatusCode)
	}
	status, result := fixture.api(
		t, "POST", data.StrConcat("/oidc/interaction/", resume.Query().Get("request")), map[string]bool{"accept": accept}, fixture.accountOrigin, fixture.csrf,
	)
	if status != http.StatusOK {
		t.Fatal("consent decision failed", status)
	}
	status, view := fixture.api(t, "GET", data.StrConcat("/oidc/interaction/", resume.Query().Get("request")), nil, fixture.accountOrigin, "")
	if status != http.StatusBadRequest || view["error_code"] != "interaction_consumed" {
		t.Fatal("the browser could reload a decided interaction", status, view)
	}
	return result["data"].(map[string]any)["redirect_uri"].(string)
}

// relyingPartyFields 读取针对已注册客户端的表单或查询响应
func relyingPartyFields(t *testing.T, response *http.Response, body []byte, callback, mode string) url.Values {
	t.Helper()
	if mode == "form_post" {
		if response.StatusCode != http.StatusOK {
			t.Fatal("expected a form response", response.StatusCode)
		}
		action, fields := metadataForm(t, body)
		if action != callback {
			t.Fatal("wrong form destination")
		}
		return fields
	}
	destination, err := url.Parse(response.Header.Get("Location"))
	if err != nil || response.StatusCode != http.StatusFound || strings.SplitN(destination.String(), "?", 2)[0] != callback {
		t.Fatal("expected a redirect to the registered callback", response.StatusCode)
	}
	return destination.Query()
}

// TestStaticURLAuthorisationResponses 在两种模式下，将初始错误和授权同意的决策绑定到签发方
func TestStaticURLAuthorisationResponses(t *testing.T) {
	fixture := newBoundaryFixture(t)
	registerURLFixture(t, fixture)
	const issuer = "http://localhost:8080"
	for _, mode := range []string{"query", "form_post"} {
		t.Run(mode, func(t *testing.T) {
			parameters := newBoundaryGrantFixture(fixture).params
			callback, state := parameters.Get("redirect_uri"), parameters.Get("state")
			parameters.Set("response_mode", mode)
			parameters.Set("prompt", "none")
			response, body := fixture.request(t, "GET", data.StrConcat("/authorize?", parameters.Encode()), nil, "", "", "", "", false)
			fields := relyingPartyFields(t, response, body, callback, mode)
			if fields.Get("error") != "login_required" || fields.Get("state") != state || fields.Get("iss") != issuer {
				t.Fatal("initial error did not preserve state and issuer")
			}

			parameters.Set("request_uri", "https://client.example/request")
			response, body = fixture.request(t, "GET", data.StrConcat("/authorize?", parameters.Encode()), nil, "", "", "", "", false)
			fields = relyingPartyFields(t, response, body, callback, mode)
			if fields.Get("error") != "request_uri_not_supported" || fields.Get("state") != state || fields.Get("iss") != issuer {
				t.Fatal("referenced request lost its protocol error or callback binding")
			}
			parameters.Del("request_uri")

			for _, prompt := range []string{"login none", "consent none"} {
				parameters.Set("prompt", prompt)
				response, body = fixture.request(t, "GET", data.StrConcat("/authorize?", parameters.Encode()), nil, "", "", "", "", false)
				fields := relyingPartyFields(t, response, body, callback, mode)
				if fields.Get("error") != "invalid_request" {
					t.Fatal("prompt none accepted another value", prompt, fields.Get("error"))
				}
			}

			// 同时提供具有相同签发方和状态的两种决策结果
			parameters.Set("prompt", "consent")
			for _, accept := range []bool{true, false} {
				next := decideFixtureConsent(t, fixture, parameters, accept)
				response, body = fixture.request(t, "GET", strings.TrimPrefix(next, issuer), nil, "", "", "", "", true)
				fields = relyingPartyFields(t, response, body, callback, mode)
				if fields.Get("state") != state || fields.Get("iss") != issuer ||
					accept && (fields.Get("code") == "" || fields.Has("error")) ||
					!accept && (fields.Get("error") != "access_denied" || fields.Has("code")) {
					t.Fatal("consent result did not preserve code or error, state and issuer")
				}
			}
		})
	}
}

// TestCodePersistenceFailureReturnsToRelyingParty 通过两种回调模式检查存储失败报告
func TestCodePersistenceFailureReturnsToRelyingParty(t *testing.T) {
	fixture := newBoundaryFixture(t)
	registerURLFixture(t, fixture)
	const issuer = "http://localhost:8080"
	if _, err := database.E.Exec("ALTER TABLE oidc_codes RENAME TO suspended_codes"); err != nil {
		t.Fatal(err)
	}

	for _, mode := range []string{"query", "form_post"} {
		t.Run(mode, func(t *testing.T) {
			parameters := newBoundaryGrantFixture(fixture).params
			parameters.Set("response_mode", mode)
			next := decideFixtureConsent(t, fixture, parameters, true)
			response, body := fixture.request(t, "GET", strings.TrimPrefix(next, issuer), nil, "", "", "", "", true)
			fields := relyingPartyFields(t, response, body, parameters.Get("redirect_uri"), mode)
			if fields.Get("state") != parameters.Get("state") || fields.Get("iss") != issuer ||
				fields.Get("error") != "server_error" || fields.Has("code") || fields.Has("error_description") {
				t.Fatal("storage outage did not return a safe protocol error")
			}
		})
	}
}

// TestStaticURLClientSDKs 完成每个真实 SDK 的登录和轮换操作
func TestStaticURLClientSDKs(t *testing.T) {
	fixture := newBoundaryFixture(t)
	for _, sdk := range []string{"Go", "TypeScript"} {
		t.Run(sdk, func(t *testing.T) {
			registerURLFixture(t, fixture)
			testMetadataSDK(t, fixture.app, fixture.u, &fixture.client, sdk == "TypeScript", func(address string) string {
				parameters, err := url.Parse(address)
				if err != nil {
					t.Fatal(err)
				}
				next := decideFixtureConsent(t, fixture, parameters.Query(), true)
				response, body := fixture.request(t, "GET", strings.TrimPrefix(next, "http://localhost:8080"), nil, "", "", "", "", true)
				fields := relyingPartyFields(t, response, body, parameters.Query().Get("redirect_uri"), "query")
				if fields.Get("code") == "" {
					t.Fatal("SDK callback is missing the issued code")
				}
				return response.Header.Get("Location")
			})
		})
	}
}
