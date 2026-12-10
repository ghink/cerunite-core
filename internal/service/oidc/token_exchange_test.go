package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/json"
)

// configureTokenExchangeIssuer 使用独立的签名密钥安装一个真实提供方
func configureTokenExchangeIssuer(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "signing.pem")
	if err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	settings := config.Get()
	before := settings.Security.SigningKeyFile
	previousProvider, previousStorage := Provider, S
	t.Cleanup(func() {
		Provider, S = previousProvider, previousStorage
		settings.Security.SigningKeyFile = before
	})
	settings.Security.SigningKeyFile = file
	if err = Init(); err != nil {
		t.Fatal(err)
	}
}

// requestRefreshToken 通过标准的签发方端点交换凭据
func requestRefreshToken(t *testing.T, client, credential string) *httptest.ResponseRecorder {
	t.Helper()
	return requestStandardTokens(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {client}, "refresh_token": {credential}})
}

// requestStandardTokens 通过配置的签发方发送标准授权信息
func requestStandardTokens(t *testing.T, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://localhost:8080/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://app.example.com")
	result := httptest.NewRecorder()
	Handler().ServeHTTP(result, req)
	return result
}

// TestCodeRollsBackWhenSigningFails 验证原始代码在未经提交的情况下仍能正常运行
func TestCodeRollsBackWhenSigningFails(t *testing.T) {
	f := newIssuanceFixture(t)
	configureTokenExchangeIssuer(t)
	f.engine.SetMaxOpenConns(1)
	grant := newGrantFixture(t, f.engine)
	verifier, code := security.Token(), security.Token()
	grant.request.Auth.ResponseType = protocol.ResponseTypeCode
	grant.request.Auth.CodeChallenge = protocol.NewSHACodeChallenge(verifier)
	grant.request.Auth.CodeChallengeMethod = protocol.CodeChallengeMethodS256
	raw, err := json.Marshal(&grant.request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.engine.Exec("INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,now()+interval '5 minutes')", grant.request.ID, string(raw)); err != nil {
		t.Fatal(err)
	}
	if err = S.SaveAuthCode(f.ctx, grant.request.ID, code); err != nil {
		t.Fatal(err)
	}

	// 回滚已准备的凭据，并重试相同的验证授权
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "client_id": {grant.client.ID},
		"redirect_uri": {grant.request.Auth.RedirectURI}, "code_verifier": {verifier}}
	keys := S.keys.Swap(nil)
	failed := requestStandardTokens(t, form)
	S.keys.Store(keys)
	if failed.Code < 500 {
		t.Fatal("signing failure did not reach the response boundary", failed.Code)
	}
	row := f.engine.DB().QueryRow("SELECT (SELECT count(*) FROM oidc_code_redemptions WHERE hash=$1)+(SELECT count(*) FROM oidc_tokens WHERE subject=$2)",
		security.Digest(code), grant.user.UID)
	var artefacts int
	if err = row.Scan(&artefacts); err != nil || artefacts != 0 {
		t.Fatal("failed signing committed a redemption or access token", err)
	}
	if response := requestStandardTokens(t, form); response.Code != http.StatusOK {
		t.Fatal("rolled-back code could not be exchanged", response.Code)
	}
}

// TestRefreshRollsBackWhenSigningFails 验证失败的响应可以允许使用旧的凭据进行重试
func TestRefreshRollsBackWhenSigningFails(t *testing.T) {
	fixture := newIssuanceFixture(t)
	configureTokenExchangeIssuer(t)
	fixture.engine.SetMaxOpenConns(1)
	grant := newGrantFixture(t, fixture.engine)
	_, refresh, _, err := S.CreateAccessAndRefreshTokens(fixture.ctx, &grant.request, "")
	if err != nil {
		t.Fatal(err)
	}

	// 在持久化完成后中断签名操作，以便准备替代凭据
	keys := S.keys.Swap(nil)
	failure := requestRefreshToken(t, grant.client.ID, refresh)
	S.keys.Store(keys)
	if failure.Code != http.StatusServiceUnavailable || !strings.Contains(failure.Body.String(), `"error":"temporarily_unavailable"`) {
		t.Fatal("rolled-back refresh did not signal a temporary refusal", failure.Code)
	}
	if failure.Header().Get("Access-Control-Allow-Origin") != "*" || failure.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("refresh response lost the protocol transport headers")
	}

	var used bool
	row := fixture.engine.DB().QueryRow("SELECT used FROM oidc_refresh WHERE hash=$1", security.Digest(refresh))
	if err = row.Scan(&used); err != nil || used {
		t.Fatal("failed signing consumed the refresh credential", err)
	}
	var access int
	row = fixture.engine.DB().QueryRow("SELECT count(*) FROM oidc_tokens WHERE subject=$1", grant.user.UID)
	if err = row.Scan(&access); err != nil || access != 1 {
		t.Fatal("failed signing persisted replacement access credentials", access, err)
	}

	// 通过相同的端点重试，同时声明共享唯一的数据库连接
	response := requestRefreshToken(t, grant.client.ID, refresh)
	var tokens protocol.AccessTokenResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &tokens) != nil ||
		tokens.RefreshToken == "" || tokens.RefreshToken == refresh || tokens.IDToken == "" {
		t.Fatal("refresh did not recover through the original credential", response.Code)
	}
}
