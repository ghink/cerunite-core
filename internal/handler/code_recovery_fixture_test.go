package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// newCodeGateway 通过真实的本地短信连接器获取验证码
func newCodeGateway(t *testing.T) <-chan string {
	t.Helper()
	codes := make(chan string, 20)
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message notify.SMS

		if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
			t.Error("invalid verification delivery", err)
			w.WriteHeader(400)
			return
		}

		codes <- message.TemplateParameters["code"]
		w.WriteHeader(204)
	}))
	t.Cleanup(gateway.Close)
	testutil.Connector(t, "sms", map[string]any{"endpoint": gateway.URL}, map[string]string{"signing_secret": "fixture-signing-secret"})
	return codes
}

// newCodeBrowser 创建一个与隔离应用关联的空浏览器
func newCodeBrowser(t *testing.T, app *fiber.App) *credentialBrowser {
	t.Helper()
	return &credentialBrowser{t: t, app: app, cookies: map[string]*http.Cookie{}}
}

// codeRecoveryUser 创建带有可选附加登录标识符的电话账号
func codeRecoveryUser(t *testing.T, phone string, aliases bool) *model.User {
	t.Helper()
	hash, err := security.HashPassword("Original-password-2026!")

	if err != nil {
		t.Fatal(err)
	}

	user := &model.User{ID: security.UUID(), UID: security.UID(), Phone: &phone, PasswordHash: hash}

	if aliases {
		email, username := data.StrConcat(security.UID(), "@example.test"), data.StrConcat("account_", security.UID())
		user.Email, user.Username = &email, &username
	}

	if _, err := database.E.Insert(user); err != nil {
		t.Fatal(err)
	}

	return user
}

// deliveredCode 请求实际的短信投递，并将捕获到的代码与返回的质询值进行绑定
func deliveredCode(t *testing.T, browser *credentialBrowser, codes <-chan string, identifier, purpose string) map[string]any {
	t.Helper()
	result := verificationRequest(t, browser, "en", "/auth/code", map[string]any{"identifier": identifier, "purpose": purpose}, 200)

	select {
	case code := <-codes:
		if len(code) != 6 {
			t.Fatal("verification delivery omitted its code")
		}
		return map[string]any{"challenge_id": result.Data["challenge_id"], "code": code}
	case <-time.After(2 * time.Second):
		t.Fatal("verification delivery did not arrive")
		return nil
	}
}

// assertCodePasswordLocks 检查每个当前标识符，但不打印账号联系人信息
func assertCodePasswordLocks(t *testing.T, user *model.User, locked bool) {
	t.Helper()

	for _, identifier := range []*string{user.Email, user.Phone, user.Username} {
		if identifier == nil {
			continue
		}

		ttl, err := policy.Locked(context.Background(), *identifier)

		if err != nil || (ttl > 0) != locked {
			t.Fatal("unexpected password lock after contact recovery", locked, err)
		}
	}
}

// clearDeliveryCooldown 仅使固定数据目的地的重新发送窗口失效
func clearDeliveryCooldown(t *testing.T, identifier string) {
	t.Helper()

	if err := cache.R.Del(context.Background(), testutil.Must(cache.Key("limit:code-destination", security.Digest(identifier)))).Err(); err != nil {
		t.Fatal(err)
	}
}
