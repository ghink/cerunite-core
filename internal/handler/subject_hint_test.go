package handler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testSubjectHintBoundary 验证一个已签名身份提示无法授权另一个浏览器账号
func testSubjectHintBoundary(t *testing.T, app *fiber.App, client model.Client, hint string) {
	t.Helper()
	email := data.StrConcat(security.UID(), "@example.test")
	// 将账号提示与用于授权的浏览器凭证绑定
	u := model.User{ID: security.UUID(), UID: security.UID(), Email: &email}

	if _, err := database.E.Insert(&u); err != nil {
		t.Fatal(err)
	}

	raw := security.Token()
	session := model.Session{
		Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID:        security.Token(),
		UserID:    u.ID,
		TokenHash: security.Digest(raw),
		CSRF:      security.Token(),
		Audience:  "account",
		Method:    "password",
		AuthTime:  time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, err := database.E.Insert(&session); err != nil {
		t.Fatal(err)
	}

	if _, err := database.E.Exec("INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,?)", u.ID, client.ID, `["openid"]`); err != nil {
		t.Fatal(err)
	}

	params := url.Values{
		"client_id":             {client.ID},
		"redirect_uri":          {client.Redirects[0]},
		"scope":                 {"openid"},
		"response_type":         {"code"},
		"code_challenge":        {security.Token()},
		"code_challenge_method": {"S256"},
		"prompt":                {"none"},
		"id_token_hint":         {hint},
		"state":                 {"subject-hint"},
	}
	request := httptest.NewRequest("GET", data.StrConcat("http://localhost:8080/authorize?", params.Encode()), nil)
	request.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: raw})
	response, err := app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()
	location, err := url.Parse(response.Header.Get("Location"))

	if err != nil || response.StatusCode != http.StatusFound || location.Query().Get(
		"error",
	) != "login_required" || location.Query().Get("state") != "subject-hint" || location.Query().Get("code") != "" {
		t.Fatal("different browser account received a positive authorisation response", response.StatusCode)
	}
}
