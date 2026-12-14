package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// browserSDKBridge 通过回环监听器暴露隔离的应用程序
func browserSDKBridge(t *testing.T, app *fiber.App) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response, err := app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})
		if err != nil {
			http.Error(w, "test bridge unavailable", http.StatusServiceUnavailable)
			return
		}
		defer response.Body.Close()
		for key, values := range response.Header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	}))
	t.Cleanup(server.Close)
	return server
}

// testBrowserSDK 验证浏览器 API 操作与隔离数据库之间的关系
func testBrowserSDK(t *testing.T, app *fiber.App) {
	t.Helper()
	node := testenv.Probe(t, true, "browser API SDK conformance")

	email := data.StrConcat(security.UID(), "@example.test")
	user := &model.User{Email: &email, ID: security.UUID(), UID: security.UID(), DisplayName: "API fixture", Admin: true}

	if _, err := database.E.Insert(user); err != nil {
		t.Fatal(err)
	}

	// 为每个受众提供已登录的浏览器
	fixture := map[string]string{"uid": user.UID}
	var cookies strings.Builder

	for _, audience := range []string{"account", "admin"} {
		raw := security.Token()
		session := &model.Session{
			Proof:     model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
			ID:        security.Token(),
			UserID:    user.ID,
			TokenHash: security.Digest(raw),
			CSRF:      security.Token(),
			Audience:  audience,
			MFA:       true,
			AuthTime:  time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		}

		if _, err := database.E.Insert(session); err != nil {
			t.Fatal(err)
		}

		fixture[data.StrConcat(audience, "_csrf")] = session.CSRF
		fmt.Fprintf(&cookies, "%s=%s; ", auth.CookieName(audience), raw)
	}

	fixture["cookies"] = cookies.String()
	fixture["origin"] = browserSDKBridge(t, app).URL
	input, err := json.Marshal(fixture)

	if err != nil {
		t.Fatal(err)
	}

	probe, err := filepath.Abs("../../../cerunite-sdk-ts/test/api-issuer-probe.mjs")

	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, node, probe)
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()

	if err != nil {
		t.Fatal("browser API SDK probe failed")
	}

	var result struct {
		Success bool `json:"success"`
	}

	if json.Unmarshal(output, &result) != nil || !result.Success {
		t.Fatal("browser API SDK result invalid")
	}
}
