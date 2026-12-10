package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// deletionBrowser 为一名操作者保留账号和可选的管理员受众
type deletionBrowser struct {
	user    *model.User
	cookies []*http.Cookie
	csrf    string
	session *model.Session
}

// deletionFixture 保留原有的四个操作者和当前审核的请求
type deletionFixture struct {
	t                                  *testing.T
	app                                *fiber.App
	user, other, reviewer, secondAdmin deletionBrowser
	approve                            map[string]any
	id                                 string
}

// newDeletionFixture 在独立的签发方中创建独立的用户和审核者权限
func newDeletionFixture(t *testing.T, app *fiber.App) *deletionFixture {
	t.Helper()
	// 将此场景的请求预算与前面的浏览器流程分离
	if err := cache.R.Del(context.Background(), testutil.Must(cache.Key("limit:api-ip", "0.0.0.0"))).Err(); err != nil {
		t.Fatal(err)
	}

	fixture := &deletionFixture{t: t, app: app}
	fixture.user, fixture.other, fixture.reviewer, fixture.secondAdmin = fixture.create(false), fixture.create(false), fixture.create(true), fixture.create(true)
	fixture.approve = map[string]any{"decision": "approve", "confirm_uid": fixture.user.user.UID}
	return fixture
}

// create 创建一名操作者，并注册隔离的删除历史记录和账号清理功能
func (fixture *deletionFixture) create(admin bool) deletionBrowser {
	t := fixture.t
	t.Helper()
	email := data.StrConcat(security.UID(), "@deletion.example.test")
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Admin: admin, DisplayName: "Deletion test"}

	if admin {
		u.TOTPSecret = "test-only-factor"
	}

	if _, err := database.E.Insert(u); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		database.E.Where("user_uid = ?", u.UID).Delete(new(model.AccountDeletionRequest))
		database.E.ID(u.ID).Delete(new(model.User))
	})
	raw := security.Token()
	s := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPasskey, UserVerified: admin},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(raw),
		CSRF:      security.Token(),
		Audience:  "account",
		MFA:       admin,
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, err := database.E.Insert(s); err != nil {
		t.Fatal(err)
	}

	// 验证只有审核人员可以在账号会话以外保留管理会话
	b := deletionBrowser{u, []*http.Cookie{{Name: "cerunite-account", Value: raw}}, s.CSRF, s}

	if admin {
		raw = security.Token()
		a := *s
		a.ID, a.TokenHash, a.CSRF, a.Audience = security.Token(), security.Digest(raw), security.Token(), "admin"

		if _, err := database.E.Insert(&a); err != nil {
			t.Fatal(err)
		}

		b.cookies = append(b.cookies, &http.Cookie{Name: "cerunite-admin", Value: raw})
		b.csrf, b.session = a.CSRF, &a
	}

	return b
}

// send 在允许并发错误报告的同时，验证浏览器的权限和预期状态
func (fixture *deletionFixture) send(method, path string, body any, b deletionBrowser, expected int) (map[string]any, int) {
	t := fixture.t
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, data.StrConcat("http://localhost:8080/api/v1", path), bytes.NewReader(raw))
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("X-CSRF-Token", b.csrf)

	for _, cookie := range b.cookies {
		req.AddCookie(cookie)
	}

	response, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Error(err)
		return nil, 0
	}

	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)

	if expected >= 0 && response.StatusCode != expected {
		t.Errorf("%s %s got %d want %d: %s", method, path, response.StatusCode, expected, data)
	}

	var envelope struct {
		Data map[string]any `json:"data"`
	}

	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Error(err)
	}

	return envelope.Data, response.StatusCode
}

// apply 提交已确认的删除请求，用于所选账号
func (fixture *deletionFixture) apply(b deletionBrowser) string {
	t := fixture.t
	t.Helper()
	data, status := fixture.send("POST", "/account/deletion-request", map[string]any{"confirm_uid": b.user.UID}, b, 200)

	if status != 200 {
		t.Fatal("could not request deletion")
	}

	return data["request"].(map[string]any)["id"].(string)
}

// deletionReviewPath 检查某个用户的确切待删除请求
func deletionReviewPath(uid, id string) string {
	return data.StrConcat("/admin/users/", uid, "/deletion-requests/", id, "/review")
}

// deletionWithdrawPath 处理由所属账号发起的撤销请求
func deletionWithdrawPath(id string) string {
	return data.StrConcat("/account/deletion-request/", id, "/withdraw")
}
