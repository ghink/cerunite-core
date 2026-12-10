package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// navigationRequest 提交一个浏览器或 API 请求，但不跟随其恢复链接
func navigationRequest(t *testing.T, app *fiber.App, path, accept, locale, mode string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest("GET", data.StrConcat("http://localhost:8080", path), nil)
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Language", locale)
	req.Header.Set("Sec-Fetch-Mode", mode)
	response, err := app.Test(req)

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)

	if err != nil {
		t.Fatal(err)
	}

	return response, string(body)
}

// assertNavigationPage 检查本地恢复、安全展示以及是否存在由应用程序控制的标记
func assertNavigationPage(t *testing.T, response *http.Response, body, locale, brand string) {
	t.Helper()

	if response.StatusCode < 400 || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") {
		t.Fatal("browser failure did not render an HTML error document", response.StatusCode, body)
	}

	if response.Header.Get("Content-Language") != locale || !strings.Contains(body, brand) ||
		!strings.Contains(body, data.StrConcat(`href="`, config.Get().URLs.Account, `/login"`)) {
		t.Fatal("browser failure lost its localised brand or trusted recovery link", body)
	}

	if response.Header.Get("Location") != "" || response.Header.Get("Cache-Control") != "no-store" ||
		response.Header.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(response.Header.Get("Content-Security-Policy"), "style-src 'nonce-") {
		t.Fatal("browser failure lost its safe navigation and cache boundary")
	}

	if strings.Contains(body, "PRIVATE_INPUT") || strings.Contains(body, "untrusted.example") ||
		strings.Count(body, "<script") != 0 || strings.Count(body, "<style") != 1 || strings.Contains(body, "<iframe") {
		t.Fatal("error page reflected request input or loaded unrelated content", body)
	}
}

// TestBrowserProtocolFailuresAreLocalised 将每个浏览器协议失败以运营商品牌和安全的恢复方式呈现
func TestBrowserProtocolFailuresAreLocalised(t *testing.T) {
	base := newBoundaryFixture(t)
	metadataTestExec(t, `INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb)
		ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`,
		`{"brand_name":"Base brand","brand_name_i18n":{"en":"Example <script>brand</script>","zh-CN":"示例品牌"}}`)

	for _, locale := range []string{"en", "zh-CN"} {
		for _, path := range []string{
			"/authorize?client_id=https://untrusted.example/metadata&state=PRIVATE_INPUT",
			"/authorize/callback?id=PRIVATE_INPUT", "/oidc/resume?request=PRIVATE_INPUT", "/oidc/deny?request=PRIVATE_INPUT",
			"/end_session?client_id=PRIVATE_INPUT", "/logout/complete?ticket=PRIVATE_INPUT",
		} {
			t.Run(data.StrConcat(locale, path), func(t *testing.T) {
				response, body := navigationRequest(t, base.app, path, "text/html,application/xhtml+xml,*/*;q=0.8", locale, "navigate")
				brand := "示例品牌"

				if locale == "en" {
					brand = "Example &lt;script&gt;brand&lt;/script&gt;"
				}

				assertNavigationPage(t, response, body, locale, brand)
			})
		}
	}

	response, body := navigationRequest(t, base.app, "/authorize/callback?id=PRIVATE_INPUT&ui_locales=en", "text/html", "zh-CN", "navigate")
	assertNavigationPage(t, response, body, "en", "Example &lt;script&gt;brand&lt;/script&gt;")
}

// TestProtocolAPIFailuresRemainJSON 确保显式的 API 请求和机器端点与浏览器展示独立
func TestProtocolAPIFailuresRemainJSON(t *testing.T) {
	base := newBoundaryFixture(t)

	for _, input := range []struct {
		path, accept, mode string
	}{
		{"/authorize/callback?id=missing", "application/json", "navigate"},
		{"/oidc/resume?request=missing", "*/*", ""},
		{"/oidc/deny?request=missing", "", ""},
		{"/end_session?client_id=missing", "text/html;q=0,application/json", "navigate"},
		{"/logout/complete", "text/html;q=0.4,application/json;q=0.9", "navigate"},
		{"/authorize/callback?id=missing", "text/html", "cors"},
		{"/userinfo", "text/html", "navigate"},
	} {
		response, body := navigationRequest(t, base.app, input.path, input.accept, "en", input.mode)

		if response.StatusCode < 400 || !strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") ||
			!json.Valid([]byte(body)) || strings.Contains(body, "<!doctype") {
			t.Fatal("API failure was converted into browser navigation", input, response.StatusCode, body)
		}
		if input.path == "/userinfo" {
			var challenge map[string]any
			if json.Unmarshal([]byte(body), &challenge) != nil || len(challenge) != 0 || response.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("missing credentials acquired an invalid-token error instead of a plain bearer challenge", body)
			}
		}
	}
}

// TestHTMLPreferenceRejectsDisabledAndMalformedRanges 在浏览器边界处检查显式表示偏好
func TestHTMLPreferenceRejectsDisabledAndMalformedRanges(t *testing.T) {
	for _, accept := range []string{"", "*/*", "text/html;q=0", "text/html;q=NaN", "text/html;q=2", "text/html;q=-1", "text/html;q=0.1,application/json"} {
		if prefersHTML(accept) {
			t.Fatal("disabled or lower-priority HTML range became a browser page", accept)
		}
	}

	for _, accept := range []string{"text/html", "text/html,application/json", "text/html;q=0.9,application/json;q=0.8", "TEXT/HTML"} {
		if !prefersHTML(accept) {
			t.Fatal("explicit preferred HTML representation was ignored", accept)
		}
	}
}

// TestBrowserFormFailureKeepsLanguageAndMethodBoundary 遵守表单语言提示，同时不削弱回调传输规则
func TestBrowserFormFailureKeepsLanguageAndMethodBoundary(t *testing.T) {
	base := newBoundaryFixture(t)
	for _, path := range []string{"/authorize", "/authorize/callback"} {
		form := url.Values{"client_id": {"https://untrusted.example/metadata"}, "ui_locales": {"en"}}
		body := strings.NewReader(form.Encode())
		req := httptest.NewRequest("POST", data.StrConcat("http://localhost:8080", path), body)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Accept-Language", "zh-CN")
		response, err := base.app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}

		locale := "en"
		if path == "/authorize/callback" {
			locale = "zh-CN"
			if response.StatusCode != 405 || response.Header.Get("Allow") != "GET" {
				t.Fatal("browser presentation weakened the query-only callback boundary", response.StatusCode)
			}
		}
		assertNavigationPage(t, response, string(encoded), locale, "Cerunite")
	}
}
