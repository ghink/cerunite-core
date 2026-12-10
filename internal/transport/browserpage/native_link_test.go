package browserpage

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// TestNativeNavigationLink 允许使用私有应用方案，同时保留不安全 URL 过滤器
func TestNativeNavigationLink(t *testing.T) {
	for _, item := range []struct{ target, expected string }{
		{"com.example.app:/logout?state=a%2Bb&fixed=one", "com.example.app:/logout?state=a%2Bb&amp;fixed=one"},
		{"javascript:alert(1)", "#ZgotmplZ"}, {"data:text/html,hello", "#ZgotmplZ"}, {"file:///tmp/target", "#ZgotmplZ"},
	} {
		app := testutil.App()
		app.Get("/", func(c fiber.Ctx) error {
			return Render(c, 200, Page{Locale: "en", Next: item.target, Action: "Continue"})
		})
		response, err := app.Test(httptest.NewRequest("GET", "/", nil))

		if err != nil {
			t.Fatal(err)
		}

		body, err := io.ReadAll(response.Body)
		response.Body.Close()

		if err != nil || !strings.Contains(string(body), data.StrConcat(`href="`, item.expected, `"`)) {
			t.Fatal("navigation changed callback escaping or the unsafe URL filter", err)
		}
	}
}
