package repository_test

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// TestConsentMergeRetainsFailure 通过两个适配器保留共享服务类别和数据库原因
func TestConsentMergeRetainsFailure(t *testing.T) {
	for _, adapter := range []string{"SQL", "ORM"} {
		t.Run(adapter, func(t *testing.T) {
			cause := &pq.Error{Code: "08006", Message: "private database diagnostic"}
			engine := testutil.SQLEngine(t, testutil.SQLFixture{
				Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) { return nil, cause },
			})
			var failure error

			if adapter == "SQL" {
				tx, err := engine.DB().DB.BeginTx(context.Background(), nil)

				if err != nil {
					t.Fatal(err)
				}

				defer tx.Rollback()
				failure = repository.MergeConsent(context.Background(), tx, "account", "application", []string{"openid"})
			} else {
				tx := engine.NewSession()
				defer tx.Close()

				if err := tx.Begin(); err != nil {
					t.Fatal(err)
				}

				failure = repository.MergeConsent(context.Background(), database.TransactionOf(tx), "account", "application", []string{"openid"})
			}

			var original *pq.Error

			if !errors.Is(failure, apperrors.ErrServiceUnavailable) || !errors.Is(failure, cause) ||
				!errors.As(failure, &original) || original != cause {
				t.Fatal("consent adapter lost its failure category or structured database cause")
			}
		})
	}
}
