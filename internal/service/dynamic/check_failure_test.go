package dynamic

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// TestCheckPreservesStorageFailures 验证动态版本验证，同时不丢弃数据库
func TestCheckPreservesStorageFailures(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private database diagnostics"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause }})
	previous := database.E
	database.E = engine
	defer func() { database.E = previous }()
	err := Check(context.Background(), "https://client.example/metadata", 1, 1)
	var typed *pq.Error
	if !errors.Is(err, cause) || !errors.As(err, &typed) || typed != cause || errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
		t.Fatal("dynamic version validation discarded its database cause", err)
	}
}
