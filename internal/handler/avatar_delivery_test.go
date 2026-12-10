package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
)

// TestAvatarDeliveryFollowsTheDownloadForm 验证头像响应按下载方式设置缓存策略，直接返回的 PNG 可缓存，地址重定向禁止缓存
func TestAvatarDeliveryFollowsTheDownloadForm(t *testing.T) {
	app := testutil.App()
	downloads := map[string]media.Download{
		"/bytes":    {Body: []byte("image")},
		"/redirect": {Redirect: "https://cdn.example.com/avatars/object.png"},
		"/empty":    {},
	}
	app.Get("/*", func(c fiber.Ctx) error { return deliverAvatar(c, downloads[c.Path()]) })

	// 通过公共缓存生命周期传递存储的字节
	request := httptest.NewRequest(http.MethodGet, "/bytes", nil)
	request.Header.Set("Range", "bytes=0-1")
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 || string(body) != "image" || response.Header.Get("Content-Type") != "image/png" ||
		response.Header.Get("Cache-Control") != "public, max-age=300" {
		t.Fatal("stored bytes were not delivered as a cached PNG", response.StatusCode)
	}

	// 重定向到直接下载，无需缓存签名地址
	response, err = app.Test(httptest.NewRequest(http.MethodGet, "/redirect", nil))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 302 || response.Header.Get("Location") != downloads["/redirect"].Redirect ||
		response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("direct download was not an uncached redirect", response.StatusCode)
	}

	// 拒绝下载不包含任何表格的文件
	response, err = app.Test(httptest.NewRequest(http.MethodGet, "/empty", nil))
	if err != nil || response.StatusCode != 503 {
		t.Fatal("empty download was delivered", err)
	}
	response.Body.Close()
}
