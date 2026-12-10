package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// 仅使用隔离的 API/PostgreSQL/Redis 测试数据，从不使用演示账号
func testSessionLocations(t *testing.T, app *fiber.App) {
	if err := geolocation.Default.Load("../infra/geolocation/testdata/GeoIP2-City-Test.mmdb"); err != nil {
		t.Fatal(err)
	}

	defer geolocation.Default.Close()
	insert := func(v any) {
		t.Helper()

		if _, err := database.E.Insert(v); err != nil {
			t.Fatal(err)
		}
	}
	userEmail, otherEmail, adminEmail := "geo-user@example.test", "geo-other@example.test", "geo-admin@example.test"
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &userEmail}
	insert(u)
	other := &model.User{ID: security.UUID(), UID: security.UID(), Email: &otherEmail}
	insert(other)
	admin := &model.User{ID: security.UUID(), UID: security.UID(), Admin: true, Email: &adminEmail}
	insert(admin)
	session := func(user *model.User, audience, ip string) (*model.Session, string) {
		raw := security.Token()

		s := &model.Session{
			Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
			ID:        security.Token(),
			UserID:    user.ID,
			TokenHash: security.Digest(raw),
			CSRF:      security.Token(),
			Audience:  audience,
			IP:        ip,
			MFA:       true,
			AuthTime:  time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		}
		insert(s)
		return s, raw
	}

	current, raw := session(u, "account", "81.2.69.142")
	native, _ := session(u, "native", "2001:218::")
	private, _ := session(u, "account", "127.0.0.1")
	foreign, _ := session(other, "account", "81.2.69.142")
	_, accountRaw := session(admin, "account", "127.0.0.1")
	_, adminRaw := session(admin, "admin", "127.0.0.1")
	call := func(path string, cookies []*http.Cookie, status int) []byte {
		return callSessionLocation(t, app, path, cookies, status)
	}

	accountCookie := []*http.Cookie{{Name: "cerunite-account", Value: raw}}
	adminCookies := []*http.Cookie{{Name: "cerunite-account", Value: accountRaw}, {Name: "cerunite-admin", Value: adminRaw}}
	check := func(body []byte) {
		t.Helper()
		rows := locatedSessions(t, body)
		if len(rows) != 3 {
			t.Fatal("session list scope changed")
		}

		// 仅解析属于所选账号的存储地址
		for _, s := range rows {
			switch s.ID {
			case current.ID:
				if s.Location == nil || s.Location.CountryCode != "GB" {
					t.Fatal("stored IPv4 not resolved or forwarding header used")
				}
			case native.ID:
				if s.Location == nil || s.Location.CountryCode != "JP" {
					t.Fatal("native IPv6 region missing")
				}
			case private.ID:
				if s.Location != nil {
					t.Fatal("private IP assigned a region")
				}
			default:
				t.Fatal("foreign session exposed")
			}
		}

		for _, secret := range []string{"token_hash", "csrf", "user_id", raw, adminRaw, foreign.ID, "Attacker supplied place"} {
			if strings.Contains(string(body), secret) {
				t.Fatal("private or foreign session data exposed")
			}
		}
	}
	call("/account/sessions", nil, 401)
	check(call("/account/sessions", accountCookie, 200))
	path := data.StrConcat("/admin/users/", u.UID, "/sessions")
	call(path, accountCookie, 401)
	call(path, adminCookies[1:], 401)
	check(call(path, adminCookies, 200))

	if err := geolocation.Default.Close(); err != nil {
		t.Fatal(err)
	}

	var disabled map[string]any

	if err := json.Unmarshal(call("/account/sessions", accountCookie, 200), &disabled); err != nil {
		t.Fatal(err)
	}

	for _, s := range disabled["data"].(map[string]any)["items"].([]any) {
		if s.(map[string]any)["location"] != nil {
			t.Fatal("disabled geolocation broke fallback")
		}
	}
}

// locatedSession 仅保留此处使用的公共会话位置字段
type locatedSession struct {
	ID       string                `json:"id"`
	Location *geolocation.Location `json:"location"`
}

// locatedSessions 从分页响应中解码会话行
func locatedSessions(t *testing.T, body []byte) []locatedSession {
	t.Helper()
	var response struct {
		Data struct {
			Items []locatedSession `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(err)
	}
	return response.Data.Items
}

// callSessionLocation 请求带有不受信任的位置头的信息存储会话位置
func callSessionLocation(t *testing.T, app *fiber.App, path string, cookies []*http.Cookie, status int) []byte {

	t.Helper()
	req := httptest.NewRequest("GET", data.StrConcat("http://localhost:8080/api/v1", path), nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("X-Forwarded-For", "2001:218::")
	req.Header.Set("X-Location", "Attacker supplied place")

	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}

	res, err := app.Test(req, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Fatal(err)
	}

	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)

	if err != nil {
		t.Fatal(err)
	}

	if res.StatusCode != status {
		t.Fatalf("session list status %d expected %d", res.StatusCode, status)
	}

	return body

}
