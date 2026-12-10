package handler

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/gofiber/fiber/v3"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/toolbox/data"
)

// testSupportTokenDeadline 通过生产中的 GoFiber 桥接，验证初始和更新的 ID 令牌生命周期
func testSupportTokenDeadline(t *testing.T, app *fiber.App, publicKey *rsa.PublicKey) {
	t.Helper()
	deadline := time.Now().UTC().Add(90 * time.Second).Truncate(time.Microsecond)

	// 在更长的浏览器会话期间，使用自己的临时支持访问权限，并设定一个明确的截止日期
	email := data.StrConcat(security.UID(), "@example.test")
	user := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, TemporaryPasswordHash: "fixture-hash", TemporaryPasswordExpiresAt: &deadline}
	session := &model.Session{
		Proof:        model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, TemporaryPassword: true},
		ID:           security.Token(),
		UserID:       user.ID,
		TokenHash:    security.Digest(security.Token()),
		CSRF:         security.Token(),
		Audience:     "account",
		Method:       "temporary-password",
		SupportStamp: auth.SupportStamp(user),
		AuthTime:     time.Now().UTC(),
		ExpiresAt:    deadline,
	}

	client := &model.Client{
		ID:              security.Token(),
		Name:            "Support fixture",
		Kind:            "public",
		Redirects:       []string{"http://localhost:4000/callback"},
		LogoutRedirects: []string{},
	}

	for _, value := range []any{user, session, client} {
		if _, err := database.E.Insert(value); err != nil {
			t.Fatal(err)
		}
	}

	t.Cleanup(func() {
		_, _ = database.E.Delete(client)
		_, _ = database.E.Delete(user)
	})

	if _, err := database.E.Exec("INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,?)", user.ID, client.ID, `["openid","offline_access"]`); err != nil {
		t.Fatal(err)
	}

	verifier := security.Token()
	hash := sha256.Sum256([]byte(verifier))
	request := &oidcsvc.Request{
		ID: security.Token(),
		Auth: protocol.AuthRequest{
			ClientID:            client.ID,
			RedirectURI:         client.Redirects[0],
			ResponseType:        protocol.ResponseTypeCode,
			Scopes:              []string{"openid", "offline_access"},
			CodeChallenge:       base64.RawURLEncoding.EncodeToString(hash[:]),
			CodeChallengeMethod: protocol.CodeChallengeMethodS256,
		},
	}
	request.Authenticate(session, user)

	code := saveSupportFixtureCode(t, request, deadline)
	tokens := supportTokenExchange(
		t,
		app,
		url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {client.ID},
			"code":          {code},
			"redirect_uri":  {client.Redirects[0]},
			"code_verifier": {verifier},
		},
	)
	assertSupportIDDeadline(t, tokens, publicKey, deadline)

	refreshed := supportTokenExchange(
		t,
		app,
		url.Values{"grant_type": {"refresh_token"}, "client_id": {client.ID}, "refresh_token": {tokens["refresh_token"].(string)}},
	)
	assertSupportIDDeadline(t, refreshed, publicKey, deadline)
	ordinary := *session
	ordinary.Proof = model.NewAuthenticationProof(model.FactorPassword)
	ordinary.ID, ordinary.TokenHash, ordinary.SupportStamp, ordinary.Method = security.Token(), security.Digest(security.Token()), "", "password"
	ordinary.ExpiresAt = time.Now().Add(time.Hour)

	if _, err := database.E.Insert(&ordinary); err != nil {
		t.Fatal(err)
	}

	ordinaryRequest := *request
	ordinaryRequest.ID = security.Token()
	ordinaryRequest.Authenticate(&ordinary, user)
	ordinaryCode := saveSupportFixtureCode(t, &ordinaryRequest, deadline)
	ordinaryTokens := supportTokenExchange(
		t,
		app,
		url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {client.ID},
			"code":          {ordinaryCode},
			"redirect_uri":  {client.Redirects[0]},
			"code_verifier": {verifier},
		},
	)
	normalClaims := supportIDClaims(t, ordinaryTokens, publicKey)

	if normalClaims.Expiry == nil || !normalClaims.Expiry.Time().After(time.Now().Add(9*time.Minute)) {
		t.Fatal("independent original authentication inherited a support lifetime")
	}
}

// supportTokenExchange 通过已注册的 HTTP 适配器发送一个真实令牌请求
func supportTokenExchange(t *testing.T, app *fiber.App, values url.Values) map[string]any {
	t.Helper()
	request := httptest.NewRequest("POST", "http://localhost:8080/oauth/token", strings.NewReader(values.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := app.Test(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("support token exchange failed", response.StatusCode)
	}
	var tokens map[string]any
	if err := json.NewDecoder(response.Body).Decode(&tokens); err != nil {
		t.Fatal(err)
	}
	return tokens
}

// assertSupportIDDeadline 验证已签名断言仍在其原始支持生命周期内
func assertSupportIDDeadline(t *testing.T, tokens map[string]any, key *rsa.PublicKey, deadline time.Time) {
	t.Helper()
	claims := supportIDClaims(t, tokens, key)
	if claims.Expiry == nil || claims.Expiry.Time().After(deadline) || !claims.Expiry.Time().After(time.Now()) {
		t.Fatal("signed identity assertion escaped the support deadline")
	}
}

// supportIDClaims 验证一个已签署的断言，并返回其已注册的声明
func supportIDClaims(t *testing.T, tokens map[string]any, key *rsa.PublicKey) jwt.Claims {
	t.Helper()
	signed, err := jwt.ParseSigned(tokens["id_token"].(string), []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var claims jwt.Claims
	if err := signed.Claims(key, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// saveSupportFixtureCode 持续一个完整的授权请求及其一次性代码
func saveSupportFixtureCode(t *testing.T, request *oidcsvc.Request, deadline time.Time) string {
	t.Helper()
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.E.Exec("INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,?)", request.ID, string(encoded), deadline); err != nil {
		t.Fatal(err)
	}
	code := security.Token()
	if err = oidcsvc.S.SaveAuthCode(context.Background(), request.ID, code); err != nil {
		t.Fatal(err)
	}
	return code
}
