package oidc

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
)

// TestNativeTokenFailuresPreserveCauses 区分两种情况下缺失权限和数据库故障：在两种路径上
func TestNativeTokenFailuresPreserveCauses(t *testing.T) {
	previous := database.E
	t.Cleanup(func() { database.E = previous })
	cause := &pq.Error{Code: "08006", Message: "private native diagnostics"}

	for _, scenario := range []string{"outage", "absent", "mismatch", "valid"} {
		t.Run(scenario, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Microsecond)

			// 返回选定的身份查找结果，同时固定令牌输入
			database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
				if scenario == "outage" {
					return nil, cause
				}

				if scenario == "absent" {
					return testutil.SQLRows([]string{"identity", "authentication", "auth_time"}), nil
				}

				value := "identity"

				if scenario == "mismatch" {
					value = "other"
				}

				return testutil.SQLRows([]string{"identity", "authentication", "auth_time"}, []driver.Value{value, `{"version":1,"primary":"wechat"}`, now}), nil
			}})
			tx, err := database.E.DB().DB.Begin()

			if err != nil {
				t.Fatal(err)
			}

			defer tx.Rollback()
			data := &TokenData{Subject: "identity", Proof: model.NewAuthenticationProof(model.FactorWeChat), AuthTime: now}

			for _, failure := range []error{lockNativeGrant(context.Background(), tx, data, "identity"), checkNativeAccess(context.Background(), data)} {
				if scenario == "valid" {
					if failure != nil {
						t.Fatal("valid authority rejected", failure)
					}

					continue
				}

				if scenario == "outage" {
					var original *pq.Error

					if !errors.Is(failure, apperrors.ErrServiceUnavailable) || !errors.Is(failure, cause) || !errors.As(failure, &original) || original != cause {
						t.Fatal("native outage lost its cause", failure)
					}

					assertRevocationFailure(t, protocolFailure(failure, "oidc.native.test"), cause)
				} else {
					var invalid *protocol.Error

					if !errors.As(failure, &invalid) || invalid.ErrorType != protocol.InvalidGrant {
						t.Fatal("invalid authority lost its protocol classification", failure)
					}
				}
			}
		})
	}
}
