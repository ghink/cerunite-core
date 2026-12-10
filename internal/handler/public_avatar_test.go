package handler

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// TestPublicAvatarReadServesOnlyActiveObjects 验证已注册的路由和存储边界
func TestPublicAvatarReadServesOnlyActiveObjects(t *testing.T) {
	fixture := newBoundaryFixture(t)
	id := seedPublicAvatar(t, fixture)
	header, body := readPublicAvatar(t, fixture.app, id, http.StatusOK)
	if body != "fixture image" || header.Get("Content-Type") != "image/png" || header.Get("Cache-Control") != "public, max-age=300" {
		t.Fatal("active avatar did not produce the complete cached image")
	}
	if header.Get("Cross-Origin-Resource-Policy") != "cross-origin" || header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("avatar lost its public resource and referrer policies")
	}
	if header.Get("Content-Range") != "" || header.Get("Last-Modified") != "" || header.Get("ETag") != "" {
		t.Fatal("avatar gained a range or cache validator")
	}

	_, err := database.E.Exec("UPDATE media_assets SET state='retired',retired_at=clock_timestamp() WHERE id=?", id)
	if err != nil {
		t.Fatal(err)
	}
	readPublicAvatar(t, fixture.app, id, http.StatusNotFound)
	readPublicAvatar(t, fixture.app, "invalid", http.StatusNotFound)

	// 即使应用程序没有附加存储，被拒绝的请求也应该能够完成
	fixture.app.State().Set(runtimeKey, Runtime{Cache: cache.Store{Redis: testutil.RateLimitRedis(t, 241, nil)}})
	header, _ = readPublicAvatar(t, fixture.app, id, http.StatusTooManyRequests)
	if header.Get("Retry-After") != "60" {
		t.Fatal("public avatar quota did not return its retry delay")
	}
}

// seedPublicAvatar 创建存储的图像以及路由读取的活跃元数据
func seedPublicAvatar(t *testing.T, fixture *boundaryFixture) string {
	t.Helper()
	if err := media.Init(); err != nil {
		t.Fatal("initialise fixture storage", err)
	}
	connector := testutil.Connector(t, "local", map[string]any{}, map[string]string{})
	id := security.UID()
	key := data.StrConcat(connector.ID, "/", id, ".png")
	store, err := media.Open(connector)
	if err != nil {
		t.Fatal("open fixture storage", err)
	}
	if err := errors.Join(store.Create(t.Context(), key, []byte("fixture image")), store.Close()); err != nil {
		t.Fatal("store fixture image", err)
	}

	url := data.StrConcat("http://localhost:8080/media/avatars/", id)
	const statement = "INSERT INTO media_assets(id,user_id,connector_id,object_key,url,state) VALUES(?,?,?,?,?,'active')"
	if _, err := database.E.Exec(statement, id, fixture.u.ID, connector.ID, key, url); err != nil {
		t.Fatal("insert active avatar fixture", err)
	}
	return id
}

// readPublicAvatar 在没有凭据的情况下获取路由，并发送一个部分范围请求
func readPublicAvatar(t *testing.T, app *fiber.App, id string, want int) (http.Header, string) {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, data.StrConcat("/media/avatars/", id), nil)
	request.Header.Set("Range", "bytes=0-1")
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != want {
		t.Fatalf("avatar returned %d expected %d", response.StatusCode, want)
	}
	return response.Header, string(body)
}
