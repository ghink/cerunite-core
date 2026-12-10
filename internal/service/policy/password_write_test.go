package policy_test

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestPasswordWriteRevalidatesChangedSettings 检查策略优先级以及账号证据和哈希的复用情况
func TestPasswordWriteRevalidatesChangedSettings(t *testing.T) {
	for _, tc := range []struct {
		name, initial, changed string
		want                   error
		writes                 int
	}{
		{"already denied", `{"min_length":64}`, `{}`, apperrors.ErrPasswordLength, 0},
		{"stronger minimum", `{}`, `{"min_length":64}`, apperrors.ErrPasswordLength, 1},
		{"unchanged requirements", `{}`, `{}`, nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			revision, settings := int64(0), tc.initial
			engine := testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
					return testutil.SQLRows([]string{"value", "revision"}, []driver.Value{settings, revision}), nil
				},
				Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
					return driver.RowsAffected(1), nil
				},
			})

			// 在首次写入并记录时更改策略，以检查哪些断言会被重复执行
			ctx := database.WithEngine(t.Context(), engine)
			checks, calls, firstHash := 0, 0, ""
			checkAccount := func() error {
				checks++
				return nil
			}
			err := policy.WithPassword(ctx, "FixturePassphrase29!", &model.User{}, checkAccount, func(candidate policy.PasswordWrite) error {
				calls++
				if calls == 1 {
					revision, settings, firstHash = 1, tc.changed, candidate.Hash
				} else if candidate.Hash != firstHash {
					t.Fatal("changed revision repeated password hashing")
				}
				return database.Transact(ctx, engine, candidate.Hold)
			})

			if !errors.Is(err, tc.want) || calls != tc.writes || checks != min(1, tc.writes) {
				t.Fatal("unexpected password write outcome", checks, calls, err)
			}
		})
	}
}
