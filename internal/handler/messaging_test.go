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

	"git.ghink.net/ghink/cerunite-core/internal/handler/browserauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testMessageAssignments 执行发送方实例和应用程序配置
func testMessageAssignments(t *testing.T, app *fiber.App, ad func(string, string, any, int) map[string]any) {
	previous := database.E.DB().Stats().MaxOpenConnections
	database.E.SetMaxOpenConns(1)
	defer database.E.SetMaxOpenConns(previous)
	original := ad("GET", "/settings", nil, 200)

	first := ad("POST", "/connectors", map[string]any{"kind": "smtp", "name": "First sender", "enabled": true,
		"configuration": map[string]any{"host": "mail.example.test", "port": 587, "tls": "starttls", "from": "one@example.test"}}, 200)
	second := ad("POST", "/connectors", map[string]any{"kind": "smtp", "name": "Second sender", "enabled": true, "configuration": first["configuration"]}, 200)
	firstID, secondID := first["id"].(string), second["id"].(string)
	defer func() {
		ad("PATCH", "/settings", original, 200)
		database.E.In("id", []string{firstID, secondID}).Delete(new(connector.Record))
	}()
	routes := map[string]any{"email": map[string]string{"default": firstID, "reset": secondID}, "sms": map[string]string{}}
	saved := ad("PATCH", "/settings", map[string]any{"message_routes": routes}, 200)
	if saved["message_routes"].(map[string]any)["email"].(map[string]any)["reset"] != secondID {
		t.Fatal("purpose assignment missing")
	}

	for _, invalid := range []any{map[string]any{"sms": map[string]string{"login": firstID}}, map[string]any{"email": map[string]string{"other": firstID}},
		map[string]any{"email": map[string]string{"login": security.UID()}}} {
		ad("PATCH", "/settings", map[string]any{"message_routes": invalid}, 400)
	}
	application := ad("POST", "/clients", map[string]any{"name": "Message client", "kind": "public", "application_type": "spa",
		"redirect_uris": []string{"http://localhost:4088/callback"},
		"messaging":     map[string]any{"routes": map[string]any{"email": map[string]string{"default": secondID}}}}, 200)
	id := application["client_id"].(string)
	defer database.E.ID(id).Delete(new(model.Client))
	for _, purpose := range []string{"login", "reset", "contact", "register"} {
		actual, err := connector.DeliveryID(context.Background(), "email", purpose, id)
		if err != nil || actual != secondID {
			t.Fatal("application sender precedence", purpose, err)
		}
	}
	ad("PATCH", data.StrConcat("/clients/", id), map[string]any{"name": "Message client", "kind": "public", "application_type": "spa",
		"redirect_uris": []string{"http://localhost:4088/callback"},
		"messaging":     map[string]any{"routes": map[string]any{"email": map[string]string{"security": secondID}}}}, 400)

	ad("PATCH", data.StrConcat("/clients/", id), map[string]any{"name": "Message client", "kind": "public", "application_type": "spa",
		"redirect_uris": []string{"http://localhost:4088/callback"},
		"messaging": map[string]any{"code_mail_templates": map[string]any{
			"ja": map[string]string{"subject": "Test", "body": "Missing verification placeholder"}}}}, 400)
	ad("PATCH", data.StrConcat("/connectors/", secondID), map[string]any{"kind": "smtp", "name": "Second sender", "enabled": false, "revision": 1,
		"configuration": second["configuration"]}, 409)
	// 在投递过程中，无效的遗留赋值仍然必须失败关闭
	if _, err := database.E.Exec("UPDATE connectors SET enabled=false,revision=2 WHERE id=?", secondID); err != nil {
		t.Fatal(err)
	}
	if available, err := connector.DeliveryAvailable(context.Background(), "email", "login", id); err != nil || available {
		t.Fatal("disabled application sender fell back")
	}
	ad("DELETE", data.StrConcat("/connectors/", secondID), map[string]any{"revision": 2}, 409)
	ad("PATCH", data.StrConcat("/clients/", id), map[string]any{"name": "Message client", "kind": "public", "application_type": "spa",
		"redirect_uris": []string{"http://localhost:4088/callback"}, "messaging": map[string]any{"routes": map[string]any{"email": map[string]string{}}}}, 200)
	actual, err := connector.DeliveryID(context.Background(), "email", "login", id)

	if err != nil || actual != firstID {
		t.Fatal("cleared override did not inherit", err)
	}
	ad("PATCH", "/settings", map[string]any{"message_routes": map[string]any{"email": map[string]string{"default": firstID}}}, 200)
	ad("DELETE", data.StrConcat("/connectors/", secondID), map[string]any{"revision": 2}, 200)
	ad("PATCH", "/settings", map[string]any{"message_routes": map[string]any{"email": map[string]string{"login": firstID}}}, 200)
	req := httptest.NewRequest("GET", "http://localhost:8080/api/v1/public/config", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-Cerunite-Client", "web")
	response, err := app.Test(req)

	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var config struct {
		Data struct {
			EmailEnabled bool                       `json:"email_enabled"`
			Delivery     map[string]map[string]bool `json:"message_delivery"`
		}
	}
	if err = json.NewDecoder(response.Body).Decode(&config); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 200 || !config.Data.EmailEnabled || !config.Data.Delivery["email"]["login"] || config.Data.Delivery["email"]["reset"] {
		t.Fatal("purpose-only sender availability incorrect")
	}
	testMessageSource(t, id)
}

// testMessageSource 验证与浏览器相关的应用选择以用于身份验证消息
func testMessageSource(t *testing.T, clientID string) {
	browser, requestID := security.Token(), security.Token()
	raw, _ := json.Marshal(map[string]any{"Binding": security.Digest(browser), "Auth": map[string]string{"client_id": clientID}})
	if _, err := database.E.Exec("INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,?)", requestID, string(raw), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	defer database.E.Exec("DELETE FROM oidc_requests WHERE id=?", requestID)
	app := testutil.App()
	app.Use(func(c fiber.Ctx) error {
		c.SetContext(repository.WithAuditContext(c.Context(), repository.AuditContext{}))
		return c.Next()
	})
	app.Post("/source", browserauth.Source, func(c fiber.Ctx) error {
		return c.SendString(auth.CurrentSourceApplication(c.Context()).ID)
	})

	// 在选择源应用之前，需要匹配浏览器凭证
	for _, item := range []struct {
		request, browser, spoof string
		status                  int
		client                  string
	}{
		{requestID, browser, "", 200, clientID}, {requestID, security.Token(), "", 400, ""},
		{requestID, "", "", 400, ""}, {security.Token(), browser, "", 400, ""},
		{"", browser, clientID, 200, ""},
	} {
		body, _ := json.Marshal(map[string]string{"request_id": item.request, "client_id": item.spoof})
		req := httptest.NewRequest("POST", "/source", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")

		if item.browser != "" {
			req.AddCookie(&http.Cookie{Name: auth.CookieName("browser"), Value: item.browser})
		}
		res, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != item.status || item.status == 200 && string(out) != item.client {
			t.Fatal("untrusted application message context", res.StatusCode)
		}
	}

	if _, err := database.E.Exec("UPDATE oidc_requests SET expires_at=now()-interval '1 second' WHERE id=?", requestID); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/source", bytes.NewBufferString(data.StrConcat(`{"request_id":"`, requestID, `"}`)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName("browser"), Value: browser})
	res, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 400 {
		t.Fatal("expired source accepted")
	}
}
