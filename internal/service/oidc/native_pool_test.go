package oidc

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestNativeCreationReadsPolicyInTransaction 验证原生注册，使用已持有的数据库连接
func TestNativeCreationReadsPolicyInTransaction(t *testing.T) {
	locked, readPolicy, readClient := false, false, false
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
			locked = strings.Contains(query, "pg_advisory_xact_lock_shared")
			return driver.RowsAffected(1), nil
		},
		Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
			switch {
			case locked && strings.Contains(query, "instance_settings"):
				readPolicy = true
				return testutil.SQLRows([]string{"value"}, []driver.Value{`{"registration":false}`}), nil
			case readPolicy && strings.Contains(query, "oidc_clients"):
				readClient = true
				return testutil.SQLRows([]string{"id"}), nil
			}
			t.Fatal("expected the held identity policy before reading native resources", query)
			return nil, nil
		},
	})

	engine.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(database.WithEngine(t.Context(), engine), time.Second)
	defer cancel()
	tx := engine.NewSession().Context(ctx)
	defer tx.Close()

	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	flow := &nativeAssociationFlow{
		native: &nativeRequest{}, request: &Request{}, association: &nativeAssociation{Stage: "confirm_create"},
		input: nativeflow.AssociationInput{Action: "confirm_create"},
	}
	if err := flow.applyAssociation(ctx, tx); !errors.Is(err, apperrors.ErrNativeLoginExpired) || !readClient {
		t.Fatal("native client check did not follow the policy read on the held connection", err)
	}
}
