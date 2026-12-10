package platformauth

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
)

// TestWechatLaunchEscapesDisplayValues 验证平台元数据时，不得在引用页面中插入标记
func TestWechatLaunchEscapesDisplayValues(t *testing.T) {
	app := testutil.App()
	app.Get("/", func(c fiber.Ctx) error {
		return wechatLaunchPage(c, "https://mp.weixin.qq.com/cgi-bin/componentloginpage?pre_auth_code=fixture&component_appid=fixture",
			identity.DelegationSubject{Name: `<script>alert(1)</script>`, AppID: `"><img src=x>`})
	})
	response, err := app.Test(httptest.NewRequest("GET", "/", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()

	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if strings.Contains(body, "%!") {
		t.Fatal("launch page contains a formatting error")
	}
	if response.StatusCode != 200 || strings.Contains(body, "<script>") || strings.Contains(body, "<img") ||
		!strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, "&amp;component_appid=") {
		t.Fatal("launch page did not escape its data")
	}
}

// TestWechatLaunchRejectsUntrustedTargets 验证提供方无法将启动页面转换为任意重定向
func TestWechatLaunchRejectsUntrustedTargets(t *testing.T) {
	for _, target := range []string{"http://mp.weixin.qq.com/cgi-bin/componentloginpage", "https://evil.example/cgi-bin/componentloginpage",
		"https://mp.weixin.qq.com/other", "https://user@mp.weixin.qq.com/cgi-bin/componentloginpage",
		"https://mp.weixin.qq.com/cgi-bin/componentloginpage#fragment"} {
		app := testutil.App()
		app.Get("/", func(c fiber.Ctx) error { return wechatLaunchPage(c, target, identity.DelegationSubject{}) })
		response, err := app.Test(httptest.NewRequest("GET", "/", nil))
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode == 200 {
			t.Fatal("untrusted authorisation target accepted", target)
		}
	}
}
