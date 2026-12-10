package admin

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql/driver"
	"encoding/pem"
	"errors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	oidcsvc "git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/lib/pq"
	"github.com/valyala/fasthttp"
	"go.gh.ink/toolbox/data"
)

// writeReloadKey 将独立的 RSA 签名密钥写入测试数据文件中
func writeReloadKey(t *testing.T, path string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), 0600); err != nil {
		t.Fatal(err)
	}
}

// reloadConfiguration 准备一个独立的签名配置和存储快照
func reloadConfiguration(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	private := filepath.Join(dir, "signer.pem")
	writeReloadKey(t, private)
	cfg := data.StrConcat(
		"urls:\n  api: https://api.example.com\n  account: https://account.example.com\nsecurity:\n  rp_id: example.com\n  encryption_key: ",
		"MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=\n  signing_key_file: ", private, "\n",
	)
	path := filepath.Join(dir, "config.yaml")

	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}

	oldStorage := oidcsvc.S
	t.Cleanup(func() { oidcsvc.S = oldStorage })
	oidcsvc.S = &oidcsvc.Storage{}

	if err := oidcsvc.ReloadSigningKeys(); err != nil {
		t.Fatal(err)
	}

	return private
}

// TestSigningKeyReloadRequiresCommittedAuthorisation 验证审计和提交操作，保留活跃的签名者
func TestSigningKeyReloadRequiresCommittedAuthorisation(t *testing.T) {
	for _, phase := range []string{"audit", "commit", "success"} {
		t.Run(phase, func(t *testing.T) {
			private := reloadConfiguration(t)
			initial := oidcsvc.SigningKeyInfo()["active_kid"]

			// 在测试重新加载是否能够发布关键文件之前，请先替换该文件
			writeReloadKey(t, private)
			now := time.Now().UTC().Truncate(time.Microsecond)
			cause := &pq.Error{Code: "08006", Message: "private database diagnostics"}
			audits := 0
			oldDB := database.E
			t.Cleanup(func() { database.E = oldDB })

			database.E = testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
					switch {
					case strings.HasPrefix(query, "INSERT INTO audits"):
						audits++
						if phase == "audit" {
							return nil, cause
						}
						return testutil.SQLRows([]string{"id", "created_at"}, []driver.Value{int64(1), now}), nil

					case strings.Contains(query, "security_notice_events"):
						return testutil.SQLRows([]string{"settings", "email", "phone", "locale", "zone"}), nil
					case query == data.StrConcat("SELECT ", database.WallClockMicros):
						return testutil.SQLRows([]string{"clock"}, []driver.Value{now.UnixMicro()}), nil
					case strings.Contains(query, "users"):
						return testutil.SQLRows([]string{"id", "admin"}, []driver.Value{"user", true}), nil

					case strings.Contains(query, "audience='account'"):
						return testutil.SQLRows(
							[]string{"id", "user_id", "audience", "expires_at", "authentication"},
							[]driver.Value{"account-session", "user", "account", now.Add(time.Hour), `{"version":1,"primary":"password"}`},
						), nil
					default:
						return testutil.SQLRows(
							[]string{"id", "user_id", "audience", "auth_time", "expires_at", "authentication"},
							[]driver.Value{"session", "user", "admin", now, now.Add(time.Hour), `{"version":1,"primary":"password","second":"totp"}`},
						), nil
					}
				},
				Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {

					return driver.RowsAffected(1), nil
				},
				Commit: func() error {
					if phase == "commit" {
						return cause
					}

					return nil
				},
			})
			database.E.SetTZDatabase(time.UTC)
			database.E.SetTZLocation(time.UTC)
			app := testutil.App()
			c := app.AcquireCtx(new(fasthttp.RequestCtx))
			defer app.ReleaseCtx(c)
			browsertransport.BindAuthority(
				c,
				&model.Session{
					Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
					ID:    "session",

					Audience: "admin",
					MFA:      true,
					AuthTime: now,
				},
				&model.User{ID: "user", Admin: true},
			)
			_, err := ReloadSigningKeys(c.Context(), database.E, connectionAuthority(c))
			changed := oidcsvc.SigningKeyInfo()["active_kid"] != initial

			if audits != 1 || changed != (phase == "success") || (err == nil) != (phase == "success") {
				t.Fatal("signing snapshot does not follow durable authorisation", phase, changed, err)
			}

			if err != nil {
				var typed *pq.Error

				if !errors.Is(err, cause) || !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.As(err, &typed) || strings.Contains(err.Error(), "private") {
					t.Fatal("reload diagnostics were lost or exposed", err)
				}
				if status, _, _ := httpfault.Classify(err); status != http.StatusServiceUnavailable {
					t.Fatal("storage failure was mapped to the wrong status", status)
				}
			}
		})
	}
}
