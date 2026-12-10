package auth

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestReadAuthStampIncludesSupportState 验证活跃和已过期支持设置的完整修订情况
func TestReadAuthStampIncludesSupportState(t *testing.T) {
	now := time.Now().UTC()
	future, past := now.Add(time.Hour), now.Add(-time.Hour)

	// 将会话指纹与已保存的普通指纹和支持权威指纹进行比较
	for name, u := range map[string]model.User{
		"ordinary account":           {},
		"temporary password":         {TemporaryPasswordHash: "hash", TemporaryPasswordExpiresAt: &future},
		"expired temporary password": {TemporaryPasswordHash: "hash", TemporaryPasswordExpiresAt: &past},
		"TOTP pause":                 {TOTPPausedUntil: &future},
		"expired TOTP pause":         {TOTPPausedUntil: &past},
	} {
		t.Run(name, func(t *testing.T) {
			u.PasswordHash = "original"
			engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
				values := map[string]driver.Value{"password_hash": u.PasswordHash, "totp_secret": u.TOTPSecret, "email": nil, "phone": nil,
					"admin": u.Admin, "disabled": u.Disabled, "username": nil, "must_change_password": u.MustChangePassword,
					"temporary_password_hash": u.TemporaryPasswordHash, "temporary_password_expires_at": nil, "totp_paused_until": nil}

				if u.TemporaryPasswordExpiresAt != nil {
					values["temporary_password_expires_at"] = *u.TemporaryPasswordExpiresAt
				}
				if u.TOTPPausedUntil != nil {
					values["totp_paused_until"] = *u.TOTPPausedUntil
				}
				selected := strings.Split(strings.Split(strings.TrimPrefix(query, "SELECT "), " FROM users")[0], ",")
				row := make([]driver.Value, len(selected))
				for i := range selected {
					selected[i] = strings.TrimSpace(selected[i])
					row[i] = values[selected[i]]
				}
				return testutil.SQLRows(selected, row), nil
			}})
			tx, err := engine.DB().DB.Begin()

			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			stamp, err := ReadAuthStamp(context.Background(), tx, "fixture")
			if err != nil || stamp != AuthStamp(&u) {
				t.Fatalf("stored authentication revision differs: %v", err)
			}
		})
	}
}
