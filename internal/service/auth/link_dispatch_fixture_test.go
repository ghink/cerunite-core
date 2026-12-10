package auth

import (
	"context"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/valyala/fasthttp"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// linkFixtureBrowser 提供一个有效的测试用浏览器绑定
const linkFixtureBrowser = "fixture-browser-proof-with-at-least-thirty-two-characters"

// newLinkDispatchFixture 准备一个独立的账号和一个没有外部投递的发送方
func newLinkDispatchFixture(t *testing.T) *model.User {
	t.Helper()
	previousE, previousR := database.E, cache.R

	if err := security.Init("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 2); err != nil {
		t.Fatal(err)
	}

	database.E = testutil.PostgreSQL(t)
	cache.R = testutil.RateLimitRedis(t, 1, nil)
	t.Cleanup(func() { database.E, cache.R = previousE, previousR })
	testutil.Connector(t, "smtp", map[string]any{"host": "127.0.0.1", "port": 2525, "from": "accounts@example.test", "tls": "starttls"}, nil)
	email := "link-owner@example.test"
	user := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Profile: map[string]any{}}

	if _, err := database.E.Insert(user); err != nil {
		t.Fatal(err)
	}

	return user
}

// queueLinkFixture 持续发送一个真正的、与 HTTP 无关的请求，并仅返回其队列标识符
func queueLinkFixture(t *testing.T, email, purpose string) int64 {
	t.Helper()
	app := testutil.App()
	c := app.AcquireCtx(new(fasthttp.RequestCtx))
	defer app.ReleaseCtx(c)
	c.SetContext(repository.WithAuditContext(context.Background(), repository.AuditContext{RequestID: "fixture-request"}))

	if err := enqueueLinkRequest(c.Context(), email, purpose, "", BrowserAuthentication{Browser: linkFixtureBrowser, Address: c.IP()}); err != nil {
		t.Fatal(err)
	}

	var id int64
	var sealed string

	if err := database.E.DB().QueryRow("SELECT id,payload FROM auth_link_requests ORDER BY id DESC LIMIT 1").Scan(&id, &sealed); err != nil {
		t.Fatal(err)
	}

	if strings.Contains(sealed, email) || strings.Contains(sealed, "fixture-browser-proof") {
		t.Fatal("queued request retained clear-text input")
	}

	return id
}

// assertLinkState 检查凭据签发产生的持久化结果，并隐藏消息载荷
func assertLinkState(t *testing.T, requests, links, deliveries, audits int) {
	t.Helper()

	for _, check := range []struct {
		table, condition string
		want             int
	}{
		{"auth_link_requests", "true", requests}, {"one_time_links", "true", links},
		{"delivery_jobs", "kind='email'", deliveries}, {"audits", "event='auth.link_requested'", audits},
	} {
		var count int

		if err := database.E.DB().QueryRow(data.StrConcat("SELECT count(*) FROM ", check.table, " WHERE ", check.condition)).Scan(&count); err != nil ||
			count != check.want {
			t.Fatal("unexpected durable link effects", check.table, count, check.want, err)
		}
	}
}

// editLinkRequest 解密一个测试数据请求，并仅存储重新密封的替换内容
func editLinkRequest(t *testing.T, id int64, update func(*linkRequest)) {
	t.Helper()
	var sealed string

	if err := database.E.DB().QueryRow("SELECT payload FROM auth_link_requests WHERE id=$1", id).Scan(&sealed); err != nil {
		t.Fatal(err)
	}

	request, err := decodeLinkRequest(sealed)

	if err != nil {
		t.Fatal(err)
	}

	update(request)
	raw, err := json.Marshal(request)

	if err != nil {
		t.Fatal(err)
	}

	sealed, err = security.Seal(string(raw))

	if err != nil {
		t.Fatal(err)
	}

	if _, err = database.E.Exec("UPDATE auth_link_requests SET payload=? WHERE id=?", sealed, id); err != nil {
		t.Fatal(err)
	}
}
