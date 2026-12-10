package account

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestContactCodePreservesActionableFailures 验证域名规则及冷却时间是否保持原有的分类
func TestContactCodePreservesActionableFailures(t *testing.T) {
	if err := security.Init(base64.StdEncoding.EncodeToString(make([]byte, 32)), 1); err != nil {
		t.Fatal(err)
	}
	previousDatabase, previousCache := database.E, cache.R
	t.Cleanup(func() { database.E, cache.R = previousDatabase, previousCache })
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			return testutil.SQLRows([]string{"value"}, []driver.Value{`{"allowed_email_domains":["allowed.test"]}`}), nil
		},
	})
	cache.R = testutil.RateLimitRedis(t, 42000, nil)
	authority := Authority{Session: &model.Session{AuthTime: time.Now()}, User: &model.User{ID: "initial-account"}}

	for _, test := range []struct {
		identifier string
		want       error
	}{
		{"change@blocked.test", apperrors.ErrEmailDomainBlocked},
		{"change@allowed.test", apperrors.ErrAuthenticationRateLimited},
	} {
		if _, err := SendContactCode(t.Context(), authority, test.identifier, "account", func() string { return "test-browser" }); !errors.Is(err, test.want) {
			t.Fatalf("ContactCode error = %v, want %v", err, test.want)
		}
	}
}
