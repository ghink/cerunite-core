package handler

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/handler/platformauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// callbackFixture 为微信回调路由提供一个存储的组件连接器
type callbackFixture struct {
	t           *testing.T
	app         *fiber.App
	component   testutil.WechatCallbackCredentials
	connectorID string
	remoteIP    string
}

// newCallbackFixture 存储组件连接器并注册回调路由
func newCallbackFixture(t *testing.T) *callbackFixture {
	t.Helper()
	newBoundaryFixture(t)
	credentials := testutil.WechatCallbackCredentials{AppID: "wxcomponent", Token: "callback-secret", Key: bytes.Repeat([]byte{31}, 32)}
	f := &callbackFixture{t: t, app: testutil.App(), component: credentials}
	r := testutil.Connector(t, "wechat", map[string]any{"component_app_id": f.component.AppID}, map[string]string{
		"component_secret": "component-secret", "callback_token": f.component.Token,
		"encoding_aes_key": base64.RawStdEncoding.EncodeToString(f.component.Key),
	})
	f.connectorID = r.ID
	f.app.Use(func(c fiber.Ctx) error { f.remoteIP = c.IP(); return c.Next() })
	f.app.Get("/platforms/wechat/events", platformauth.WechatCallback)
	f.app.Post("/platforms/wechat/events", platformauth.WechatCallback)
	return f
}

// send 提交一个回调请求，并返回其状态、内容和策略
func (f *callbackFixture) send(method, query, body string) (int, string, string) {
	f.t.Helper()
	req := httptest.NewRequest(method, data.StrConcat("/platforms/wechat/events?", query), strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "text/xml")
	}
	response, err := f.app.Test(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	if response.StatusCode == http.StatusOK && response.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		f.t.Fatal("callback success is not plaintext")
	}
	return response.StatusCode, string(raw), response.Header.Get("Cache-Control")
}

// TestWechatCallbackHTTP 验证 URL、去重事件、签名、限流以及禁用功能
func TestWechatCallbackHTTP(t *testing.T) {
	f := newCallbackFixture(t)
	client := cache.R
	now := time.Now().UTC().Truncate(time.Second)
	query, _ := f.component.Sign(t, "verified-echo", f.component.AppID, now)
	if status, body, policy := f.send("GET", query.Encode(), ""); status != 200 || body != "verified-echo" || policy != "no-store" {
		t.Fatal("signed URL verification failed")
	}

	// 两次交付相同的签名票据
	plain := testutil.WechatEventXML(f.component.AppID, now, "component_verify_ticket", "<ComponentVerifyTicket>http-ticket-secret</ComponentVerifyTicket>")
	query, raw := f.component.Sign(t, plain, f.component.AppID, now)
	for range 2 {
		if status, body, _ := f.send("POST", query.Encode(), string(raw)); status != 200 || body != "success" {
			t.Fatal("signed event not acknowledged")
		}
	}
	var receipts int
	if err := database.E.DB().DB.QueryRow("SELECT count(*) FROM platform_event_receipts").Scan(&receipts); err != nil || receipts != 1 {
		t.Fatal("duplicate HTTP delivery changed state twice", err)
	}

	query.Set("msg_signature", strings.Repeat("0", 40))
	if status, _, _ := f.send("POST", query.Encode(), string(raw)); status != 400 {
		t.Fatal("unsigned event accepted")
	}

	// 耗尽源地址资源
	key, err := cache.Key("limit:wechat-callback-ip", f.remoteIP)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Set(t.Context(), key, "300", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Del(t.Context(), key).Err() }()
	if status, _, _ := f.send("POST", "", string(raw)); status != 429 {
		t.Fatal("callback rate limit bypassed")
	}

	if _, err := database.E.Exec("UPDATE connectors SET enabled=false WHERE id=?", f.connectorID); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := f.send("GET", query.Encode(), ""); status != 404 {
		t.Fatal("unconfigured connector was exposed")
	}
}

// TestWechatCallbackReportsUnavailableConfiguration 验证无法读取的连接器凭据是否未被作为缺失的路由提供
func TestWechatCallbackReportsUnavailableConfiguration(t *testing.T) {
	f := newCallbackFixture(t)
	if _, err := database.E.Exec("UPDATE connectors SET sealed_secrets='unreadable-credentials' WHERE id=?", f.connectorID); err != nil {
		t.Fatal(err)
	}
	query, _ := f.component.Sign(t, "verified-echo", f.component.AppID, time.Now().UTC())
	if status, body, _ := f.send("GET", query.Encode(), ""); status != http.StatusServiceUnavailable || strings.Contains(body, "unreadable-credentials") {
		t.Fatal("unreadable platform configuration was not reported as unavailable", status)
	}

	if _, err := database.E.Exec("DELETE FROM connectors WHERE id=?", f.connectorID); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := f.send("GET", query.Encode(), ""); status != http.StatusNotFound {
		t.Fatal("absent platform configuration must remain an unknown route", status)
	}
}
