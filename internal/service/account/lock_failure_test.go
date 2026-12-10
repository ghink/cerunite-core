package account

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	"xorm.io/xorm"
)

// TestAccountMutationPreservesLockFailure 验证账号操作是否保留了事务失败的原因
func TestAccountMutationPreservesLockFailure(t *testing.T) {
	for name, operation := range map[string]func(context.Context, *xorm.Engine, Authority, string) error{
		"remove avatar": func(ctx context.Context, engine *xorm.Engine, a Authority, _ string) error {
			return ClearAvatar(ctx, engine, a)
		},
		"delete passkey":    DeletePasskey,
		"withdraw deletion": WithdrawDeletion,
	} {
		t.Run(name, func(t *testing.T) {
			upstream := &pq.Error{Code: "08006", Message: "private database connection details"}
			engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, upstream }})
			a := Authority{
				Session: &model.Session{
					Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword}, ID: "session", Audience: "account", AuthTime: time.Now(),
				},
				User: &model.User{ID: "user"},
			}
			err := operation(t.Context(), engine, a, "target")
			var typed *pq.Error

			if !errors.Is(err, upstream) || !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.As(err, &typed) || typed != upstream {
				t.Fatal("storage failure was replaced by expired verification", err)
			}
		})
	}
}
