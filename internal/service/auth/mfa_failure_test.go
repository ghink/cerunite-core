package auth

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/lib/pq"
)

// TestFactorVerificationPreservesFailures 保留数据库中的原因，并拒绝未提交的因素结果
func TestFactorVerificationPreservesFailures(t *testing.T) {
	oldDatabase := database.E
	t.Cleanup(func() { database.E = oldDatabase })
	if err := security.Init("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 2); err != nil {
		t.Fatal(err)
	}

	for _, stage := range []string{"read", "consume", "audit", "commit"} {
		t.Run(stage, func(t *testing.T) {
			cause := &pq.Error{Code: "08006", Message: "private database diagnostics"}
			u := &model.User{ID: "account", UID: "account12345", TOTPSecret: "enrolled"}
			database.E = testutil.SQLEngine(t, factorFailureFixture(t, u, stage, cause))
			valid, err := VerifyMFA(context.Background(), u, "recovery-value")
			var original *pq.Error

			if valid || !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.Is(err, cause) ||
				!errors.As(err, &original) || original != cause {
				t.Fatal("factor dependency failure was not preserved", err)
			}
		})
	}
}

// factorFailureFixture 提供当前权限并注入一个有限的持久性故障
func factorFailureFixture(t *testing.T, user *model.User, stage string, cause error) testutil.SQLFixture {
	// 在提供所需的验证行时注入选定的故障
	return testutil.SQLFixture{
		Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
			if stage == "read" {
				return nil, cause
			}

			switch {
			case strings.HasPrefix(query, "INSERT INTO audits"):
				if stage == "audit" {
					return nil, cause
				}
				return testutil.SQLRows([]string{"id", "created_at"}, []driver.Value{int64(1), time.Now()}), nil
			case strings.Contains(strings.ReplaceAll(query, `"`, ""), "FROM users "):
				return testutil.SQLRows([]string{"id", "totp_secret"}, []driver.Value{user.ID, user.TOTPSecret}), nil
			case strings.Contains(query, "instance_settings"):
				return testutil.SQLRows([]string{"value"}), nil
			case strings.Contains(query, "auth_verification_attempts"):
				return testutil.SQLRows([]string{"credential_stamp", "failures", "epoch", "locked_until"},
					[]driver.Value{security.Digest(user.TOTPSecret), int64(0), int64(0), nil}), nil
			case strings.Contains(query, "recovery_codes"):
				return testutil.SQLRows([]string{"count"}, []driver.Value{int64(1)}), nil

			default:
				t.Error("unexpected factor query")
				return nil, driver.ErrSkip
			}
		},
		Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
			if stage == "consume" && strings.Contains(query, "recovery_codes") {
				return nil, cause
			}

			return driver.RowsAffected(1), nil
		},
		Commit: func() error {
			if stage == "commit" {
				return cause
			}

			return nil
		},
	}
}
