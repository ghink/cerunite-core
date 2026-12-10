package policy_test

import (
	"context"
	"database/sql/driver"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestPolicyRequestSnapshotRetainsSettings 验证一个请求视图和一个实时事务读取
func TestPolicyRequestSnapshotRetainsSettings(t *testing.T) {
	reads := 0
	raw := `{"brand_name":"First","block_words":["example"],"message_routes":{"email":{"default":"one"}}}`
	engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
		reads++
		return testutil.SQLRows([]string{"value"}, []driver.Value{raw}), nil
	}})
	previous := database.E
	database.E = engine
	t.Cleanup(func() { database.E = previous })

	ctx := policy.WithRequestSnapshot(context.Background())
	settings, err := policy.Get(ctx)
	if err != nil || settings.BrandName != "First" {
		t.Fatal("initial policy snapshot unavailable", err)
	}
	settings.BlockWords[0] = "changed"
	settings.MessageRoutes.Email["default"] = "changed"
	raw = `{"brand_name":"Second"}`

	again, err := policy.Get(ctx)
	if err != nil || reads != 1 || again.BrandName != "First" || again.BlockWords[0] != "example" ||
		again.MessageRoutes.Email["default"] != "one" {
		t.Fatal("request policy snapshot was replaced or mutated", err)
	}
	tx := engine.NewSession().Context(ctx)
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	current, err := policy.GetIn(ctx, tx)
	if err != nil || reads != 2 || current.BrandName != "Second" {
		t.Fatal("transactional policy read used the request snapshot", err)
	}
}
