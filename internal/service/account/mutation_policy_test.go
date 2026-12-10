package account_test

import (
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/handler/browserauth"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// TestUnavailableFactorMutationsLeaveProofAndAuditUntouched 验证确定性拒绝能够保留账号状态
func TestUnavailableFactorMutationsLeaveProofAndAuditUntouched(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	previous := database.E
	database.E = engine
	t.Cleanup(func() { database.E = previous })
	if err := security.Init(base64.StdEncoding.EncodeToString(make([]byte, 32)), 1); err != nil {
		t.Fatal(err)
	}
	uid := security.UID()
	email := data.StrConcat(uid, "@example.test")
	user := &model.User{ID: security.UUID(), UID: uid, Email: &email, Admin: true, TOTPSecret: "retained-secret", DisplayName: "Administrator"}

	if _, err := engine.Insert(user); err != nil {
		t.Fatal(err)
	}

	// 将最近的浏览器凭证与存储的管理员绑定
	now := time.Now().UTC().Truncate(time.Microsecond)
	session := &model.Session{ID: security.Token(), UserID: user.ID, TokenHash: security.Token(), CSRF: security.Token(), Audience: "account",
		AuthTime: now, ExpiresAt: now.Add(time.Hour), Proof: model.NewAuthenticationProof(model.FactorPassword)}
	if _, err := engine.Insert(session); err != nil {
		t.Fatal(err)
	}
	const code = "unused-recovery-value"
	recovery := &model.RecoveryCode{UserID: user.ID, Hash: testutil.Must(security.MAC(data.StrConcat("recovery:", user.ID, ":", code)))}
	if _, err := engine.Insert(recovery); err != nil {
		t.Fatal(err)
	}

	app := testutil.App()
	app.Use(func(c fiber.Ctx) error { browsertransport.BindAuthority(c, session, user); return c.Next() })
	app.Post("/totp/disable", browserauth.DisableAccountTOTP)
	app.Delete("/passkey/:id", browserauth.DeleteAccountPasskey)
	for _, test := range []struct {
		method, path, body string
		status             int
	}{
		{"POST", "/totp/disable", data.StrConcat(`{"code":"`, code, `"}`), 409},
		{"DELETE", "/passkey/unknown", "", 404},
	} {
		req := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
		req.Header.Set("Content-Type", "application/json")
		response, err := app.Test(req)

		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != test.status {
			t.Fatalf("%s returned %d, want %d", test.path, response.StatusCode, test.status)
		}
	}
	// 会话续期后必须重新核验写入权限，即使会话标识符没有变化
	if _, err := engine.Exec("UPDATE sessions SET token_hash=? WHERE id=?", security.Token(), session.ID); err != nil {
		t.Fatal(err)
	}

	response, err := app.Test(httptest.NewRequest("DELETE", "/passkey/unknown", nil))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatalf("superseded credential authority returned %d", response.StatusCode)
	}

	if exists, err := engine.ID(recovery.Hash).Exist(new(model.RecoveryCode)); err != nil || !exists {
		t.Fatalf("recovery code was consumed: %v", err)
	}
	if count, err := engine.Count(new(model.Audit)); err != nil || count != 0 {
		t.Fatalf("rejected changes produced %d audit records: %v", count, err)
	}
}
