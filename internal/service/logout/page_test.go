package logout

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/transport/browserpage"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// receiptPageRequest 通过浏览器页面处理程序消耗一个回执
func receiptPageRequest(t *testing.T, fixture *browserReceiptFixture, ticket string) (*http.Response, string) {
	t.Helper()
	app := testutil.App()
	app.Get("/logout/complete", func(c fiber.Ctx) error { return renderReceiptForTest(c, fixture.engine) })
	req := httptest.NewRequest("GET", data.StrConcat("https://api.example.com/logout/complete?ticket=", ticket), nil)
	req.AddCookie(&http.Cookie{Name: "browser", Value: fixture.binding})
	req.Header.Set("Accept", "text/html")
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

// TestLogoutPageUsesLocalisedBrand 在渲染转义品牌和受 nonce 保护的样式时，保留通知延迟
func TestLogoutPageUsesLocalisedBrand(t *testing.T) {
	fixture := newBrowserReceiptFixture(t)

	if _, err := fixture.engine.Exec(`INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb)`,
		`{"brand_name":"Example <script>brand</script>","brand_name_i18n":{"zh-CN":"示例品牌"}}`); err != nil {
		t.Fatal(err)
	}

	for _, locale := range []string{"en", "zh-CN"} {
		subject, source := security.UID(), security.Token()
		clients := fixture.seed(t, subject, source, 1)
		ticket := fixture.mint(t, subject, source, "https://rp0.example.com/out?static=1", clients[0].ID)

		if _, err := fixture.engine.Exec("UPDATE oidc_logout_receipts SET locale=? WHERE hash=?", locale, security.Digest(ticket)); err != nil {
			t.Fatal(err)
		}

		response, body := receiptPageRequest(t, fixture, ticket)
		brand := "示例品牌"

		if locale == "en" {
			brand = "Example &lt;script&gt;brand&lt;/script&gt;"
		}

		if response.StatusCode != 200 || response.Header.Get("Content-Language") != locale || !strings.Contains(body, brand) ||
			strings.Contains(body, "Passport") || !strings.Contains(response.Header.Get("Content-Security-Policy"), "style-src 'nonce-") {
			t.Fatal("logout page did not render localised operator branding", response.StatusCode, body)
		}

		if strings.Count(body, "<script") != 1 || strings.Count(body, "<iframe") != 1 || strings.Count(body, "<style") != 1 ||
			!strings.Contains(body, "setTimeout(finish, 3000)") || strings.Contains(body, "addEventListener('load'") {
			t.Fatal("logout presentation changed notification timing or admitted markup", body)
		}
	}
}

// TestLogoutBrandFailurePreservesReceipt 在演示存储恢复后，保持一次性导航可用
func TestLogoutBrandFailurePreservesReceipt(t *testing.T) {
	fixture := newBrowserReceiptFixture(t)
	subject, source := security.UID(), security.Token()
	clients := fixture.seed(t, subject, source, 1)
	ticket := fixture.mint(t, subject, source, "https://rp0.example.com/out?static=1", clients[0].ID)

	if _, err := fixture.engine.Exec("ALTER TABLE instance_settings RENAME TO unavailable_settings"); err != nil {
		t.Fatal(err)
	}

	response, _ := receiptPageRequest(t, fixture, ticket)

	if response.StatusCode != 503 {
		t.Fatal("unavailable branding was not a retryable page failure", response.StatusCode)
	}

	if _, err := fixture.engine.Exec("ALTER TABLE unavailable_settings RENAME TO instance_settings"); err != nil {
		t.Fatal(err)
	}

	response, _ = receiptPageRequest(t, fixture, ticket)

	if response.StatusCode != 200 {
		t.Fatal("branding failure consumed the logout receipt", response.StatusCode)
	}
}

// renderReceiptForTest 通过共享页面渲染器输出使用案例
func renderReceiptForTest(c fiber.Ctx, engine *xorm.Engine) error {
	view, err := CompletePage(c.Context(), engine, c.Query("ticket"), c.Cookies("browser"))
	if err != nil {
		return err
	}
	return browserpage.Render(c, fiber.StatusOK, view)
}
