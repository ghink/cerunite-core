package handler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	authsvc "git.ghink.net/ghink/cerunite-core/internal/service/auth"
	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"github.com/gofiber/fiber/v3"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/toolbox/data"
	"golang.org/x/net/html"
)

// testFrontchannelNavigation 执行与浏览器相关的前端注销导航操作
func testFrontchannelNavigation(t *testing.T, app *fiber.App) {
	for _, mode := range []string{"logout", "current-device", "all-devices", "rp"} {
		t.Run(mode, func(t *testing.T) {
			fixture := newFrontchannelFixture(t, app)
			fixture.link = fixture.logout(t, mode)
			body := fixture.navigate(t)
			fixture.verifyPage(t, mode, body)
			fixture.verifyRevocation(t, mode)
		})
	}
}

// frontchannelFixture 在注销时保留浏览器绑定和两种设备授权信息
type frontchannelFixture struct {
	app                            *fiber.App
	u                              *model.User
	current                        *model.Session
	client                         *model.Client
	raw, binding                   string
	authorisation                  *oidcsvc.Request
	access, otherAccess, sid, link string
}

// newFrontchannelFixture 创建浏览器会话及其各自的依赖方授权信息
func newFrontchannelFixture(t *testing.T, app *fiber.App) *frontchannelFixture {
	t.Helper()
	ctx := context.Background()
	email := data.StrConcat(security.UID(), "@example.test")
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email}

	if _, err := database.E.Insert(u); err != nil {
		t.Fatal(err)
	}

	raw, binding := security.Token(), security.Token()
	current := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(raw),
		CSRF:      security.Token(),
		Audience:  "account",
		AuthTime:  time.Now(),
		Method:    "password",
		ExpiresAt: time.Now().Add(time.Hour),
	}

	// 第二个浏览器设备必须保留其自己的依赖方注销标识符
	other := *current
	other.ID = security.Token()
	other.TokenHash = security.Digest(security.Token())
	client := &model.Client{
		ID:                                security.Token(),
		Name:                              "Front-channel integration",
		Kind:                              "public",
		Redirects:                         []string{"https://rp.example.com/callback"},
		LogoutRedirects:                   []string{"https://rp.example.com/out"},
		FrontchannelLogoutURI:             "https://rp.example.com/front?static=keep",
		FrontchannelLogoutSessionRequired: true,
	}

	for _, value := range []any{current, &other, client} {
		if _, err := database.E.Insert(value); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := database.E.Exec("INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,?)", u.ID, client.ID, `["openid"]`); err != nil {
		t.Fatal(err)
	}

	r := &oidcsvc.Request{
		ID:        security.Token(),
		Subject:   u.UID,
		SessionID: current.ID,
		AuthTime:  current.AuthTime,
		AMR:       []string{"pwd"},
		Proof:     current.Proof,
		Complete:  true,
		Auth:      protocol.AuthRequest{ClientID: client.ID, RedirectURI: client.Redirects[0], Scopes: []string{"openid"}},
	}
	access, _, err := oidcsvc.S.CreateAccessToken(ctx, r)

	if err != nil {
		t.Fatal(err)
	}

	sid := r.LogoutSessionID
	otherRequest := *r
	otherRequest.SessionID = other.ID
	otherAccess, _, err := oidcsvc.S.CreateAccessToken(ctx, &otherRequest)

	if err != nil {
		t.Fatal(err)
	}

	return &frontchannelFixture{
		app:           app,
		u:             u,
		current:       current,
		client:        client,
		raw:           raw,
		binding:       binding,
		authorisation: r,
		access:        access,
		otherAccess:   otherAccess,
		sid:           sid,
	}
}

// logout 获取并验证所选注销路由的浏览器回执
func (fixture *frontchannelFixture) logout(t *testing.T, mode string) string {
	t.Helper()
	ctx := context.Background()
	cfg := config.Get()
	method, path := "POST", "/api/v1/auth/logout"

	switch mode {
	case "current-device":
		method, path = "DELETE", data.StrConcat("/api/v1/account/sessions/", fixture.current.ID)
	case "all-devices":
		path = "/api/v1/account/logout-all"
	case "rp":
		hint, e := op.CreateIDToken(ctx, cfg.URLs.API, fixture.authorisation, 10*time.Minute, fixture.access, "", oidcsvc.S, &oidcsvc.Client{Model: *fixture.client})
		if e != nil {
			t.Fatal(e)
		}
		method, path = "GET", data.StrConcat("/end_session?", url.Values{
			"id_token_hint":            {hint},
			"post_logout_redirect_uri": {fixture.client.LogoutRedirects[0]},
			"state":                    {"front-state"},
			"ui_locales":               {"en"},
		}.Encode())
	}

	// 在每条注销路由中保持相同的账号权限和浏览器绑定
	req := httptest.NewRequest(method, data.StrConcat(cfg.URLs.API, path), nil)
	req.Header.Set("Origin", cfg.URLs.Account)
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("X-CSRF-Token", fixture.current.CSRF)
	req.Header.Set("Accept-Language", "en")
	req.AddCookie(&http.Cookie{Name: authsvc.CookieName("account"), Value: fixture.raw})
	req.AddCookie(&http.Cookie{Name: authsvc.CookieName("browser"), Value: fixture.binding})
	res, err := fixture.app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Fatal(err)
	}

	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	link := ""

	if mode == "rp" {
		if res.StatusCode != 302 {
			t.Fatal("RP logout failed", res.StatusCode, string(body))
		}

		link = res.Header.Get("Location")
	} else {
		var envelope struct {
			Data struct {
				URL string `json:"logout_url"`
			} `json:"data"`
		}

		if res.StatusCode != 200 || json.Unmarshal(body, &envelope) != nil {
			t.Fatal("API logout failed", res.StatusCode)
		}

		link = envelope.Data.URL
	}

	parsed, err := url.Parse(link)

	if err != nil || data.StrConcat(parsed.Scheme, "://", parsed.Host) != cfg.URLs.API || parsed.Path != "/logout/complete" || len(
		parsed.Query().Get("ticket"),
	) != 43 || strings.Contains(link, fixture.current.ID) || strings.Contains(link, fixture.u.UID) {
		t.Fatal("invalid logout receipt navigation")
	}

	return link
}

// request 加载选定的浏览器绑定到回执中
func (fixture *frontchannelFixture) request(t *testing.T, cookie, extra string) (*http.Response, []byte) {
	t.Helper()
	r := httptest.NewRequest("GET", data.StrConcat(fixture.link, extra), nil)
	r.AddCookie(&http.Cookie{Name: authsvc.CookieName("browser"), Value: cookie})
	out, e := fixture.app.Test(r, fiber.TestConfig{Timeout: 10 * time.Second})

	if e != nil {
		t.Fatal(e)
	}

	b, _ := io.ReadAll(out.Body)
	out.Body.Close()
	return out, b
}

// navigate 在加载回执之前，拒绝外部绑定和不可信的返回目标
func (fixture *frontchannelFixture) navigate(t *testing.T) []byte {
	t.Helper()
	invalid, _ := fixture.request(t, security.Token(), "")

	if invalid.StatusCode != 400 {
		t.Fatal("another browser consumed receipt")
	}

	invalid, _ = fixture.request(t, fixture.binding, "&return=https://evil.example.com")

	if invalid.StatusCode != 400 {
		t.Fatal("request-supplied return URL accepted")
	}

	valid, body := fixture.request(t, fixture.binding, "")

	if valid.StatusCode != 200 || valid.Header.Get("Content-Language") != "en" {
		t.Fatal("receipt page failed", valid.StatusCode)
	}

	return body
}

// verifyPage 验证前通道目的地和已验证的最终导航
func (fixture *frontchannelFixture) verifyPage(t *testing.T, mode string, body []byte) {
	t.Helper()
	cfg := config.Get()
	document, err := html.Parse(strings.NewReader(string(body)))

	if err != nil {
		t.Fatal(err)
	}

	// 在不执行页面的情况下，检查渲染的导航
	frames := []string{}
	next := ""
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.ElementNode {
			for _, a := range n.Attr {
				if n.Data == "iframe" && a.Key == "src" {
					frames = append(frames, a.Val)
				}

				if n.Data == "a" && a.Key == "href" {
					next = a.Val
				}
			}
		}

		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)

	if len(frames) != 1 {
		t.Fatal("other devices leaked into browser notifications", len(frames))
	}

	target, _ := url.Parse(frames[0])

	if target.Host != "rp.example.com" || target.Query().Get(
		"sid",
	) != fixture.sid || target.Query().Get("iss") != cfg.URLs.API || target.Query().Get("static") != "keep" {
		t.Fatal("invalid front-channel notification")
	}

	if mode == "rp" {
		v, _ := url.Parse(next)

		if data.StrConcat(v.Scheme, "://", v.Host, v.Path) != fixture.client.LogoutRedirects[0] || v.Query().Get("state") != "front-state" {
			t.Fatal("verified RP return/state lost")
		}
	} else if next != data.StrConcat(cfg.URLs.Account, "/login") {
		t.Fatal("API return target changed")
	}
}

// verifyRevocation 验证重放行为以及精确的撤销范围
func (fixture *frontchannelFixture) verifyRevocation(t *testing.T, mode string) {
	t.Helper()
	repeated, _ := fixture.request(t, fixture.binding, "")

	if repeated.StatusCode != 400 {
		t.Fatal("receipt replay succeeded")
	}

	for _, token := range []struct {
		id       string
		expected bool
	}{{fixture.access, true}, {fixture.otherAccess, mode == "all-devices"}} {
		var revoked bool

		if err := database.E.DB().DB.QueryRow("SELECT revoked FROM oidc_tokens WHERE id=$1", token.id).Scan(&revoked); err != nil || revoked != token.expected {
			t.Fatal("incorrect device revocation scope", err)
		}
	}
}
