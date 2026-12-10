package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"

	"github.com/gofiber/fiber/v3"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/toolbox/data"
	"golang.org/x/net/html"
)

// testFormPostDenial 验证拒绝是否通过一种自动的转义形式到达已注册的回调
func testFormPostDenial(t *testing.T, app *fiber.App, client model.Client) {
	binding := security.Token()
	request := oidc.Request{ID: security.Token(), Binding: security.Digest(binding), Auth: protocol.AuthRequest{ClientID: client.ID,
		RedirectURI: client.Redirects[0], State: `"><script>private-state</script>`, ResponseMode: protocol.ResponseModeFormPost}}
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.E.Exec("INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,?)", request.ID, string(encoded),
		time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	page := httptest.NewRequest("GET", data.StrConcat("http://localhost:8080/oidc/deny?request=", url.QueryEscape(request.ID), "&ui_locales=en"), nil)
	page.AddCookie(&http.Cookie{Name: auth.CookieName("browser"), Value: binding})
	response, err := app.Test(page)

	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || !strings.Contains(string(body), "document.getElementById('authorisation-response').submit()") ||
		!strings.Contains(string(body), `<button type="submit">Continue to application</button>`) || strings.Contains(string(body),
		`<script>private-state</script>`) {
		t.Fatal("denial failed automatic submission or safe fallback", response.StatusCode, string(body), err)
	}
	fields := formPostFields(t, string(body))
	if fields.Get("error") != "access_denied" || fields.Get("state") != request.Auth.State || fields.Has("iss") || fields.Has("code") ||
		!strings.Contains(response.Header.Get("Content-Security-Policy"), "script-src 'nonce-") {
		t.Fatal("denial changed its protocol fields or security headers", fields, response.Header)
	}
}

// formPostFields 从生成的隐藏表单输入中读取协议值
func formPostFields(t *testing.T, body string) url.Values {
	t.Helper()
	fields := url.Values{}
	parser := html.NewTokenizer(strings.NewReader(body))
	for {
		kind := parser.Next()
		if kind == html.ErrorToken {
			return fields
		}
		if kind != html.StartTagToken && kind != html.SelfClosingTagToken {
			continue
		}
		tag := parser.Token()

		if tag.Data != "input" {
			continue
		}
		name, value := "", ""
		for _, attribute := range tag.Attr {
			if attribute.Key == "name" {
				name = attribute.Val
			}
			if attribute.Key == "value" {
				value = attribute.Val
			}
		}
		fields.Add(name, value)
	}
}
