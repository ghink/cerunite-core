package policy_test

import (
	"context"
	"database/sql/driver"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestPolicyUsesCurrentTransaction 验证调用者持有的唯一连接是否能够成功读取设置
func TestPolicyUsesCurrentTransaction(t *testing.T) {
	engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
		return testutil.SQLRows([]string{"value"}, []driver.Value{`{"brand_name":"Transaction brand","registration":false}`}), nil
	}})
	previous := database.E
	database.E = engine
	defer func() { database.E = previous }()
	engine.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	tx := engine.NewSession().Context(ctx)
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	for _, read := range []func(context.Context) (policy.Settings, error){
		func(ctx context.Context) (policy.Settings, error) { return policy.GetIn(ctx, tx) },
		func(ctx context.Context) (policy.Settings, error) { return policy.ForApplicationIn(ctx, tx, "") },
	} {
		settings, err := read(ctx)
		if err != nil || settings.BrandName != "Transaction brand" || settings.Registration {
			t.Fatal("settings did not use the current transaction", err)
		}
	}
}
