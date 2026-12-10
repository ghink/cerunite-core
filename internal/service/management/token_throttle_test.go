package management

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// TestCredentialThrottleRequiresValidSecret 验证未认证的请求是否不能超过凭据的允许额度
func TestCredentialThrottleRequiresValidSecret(t *testing.T) {
	if err := security.Init(base64.StdEncoding.EncodeToString(make([]byte, 32)), 1); err != nil {
		t.Fatal(err)
	}
	id, secret := data.StrConcat("mc_", security.Token()), data.StrConcat("mcs_", security.Token())
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(_ context.Context, _ string, args []driver.NamedValue) (driver.Rows, error) {
			if len(args) == 0 {
				return testutil.SQLRows([]string{"clock"}, []driver.Value{time.Now().UnixMicro()}), nil
			}
			fields := []string{"id", "secret_hash", "expires_at"}
			if args[0].Value != id {
				return testutil.SQLRows(fields), nil
			}
			return testutil.SQLRows(fields, []driver.Value{id, security.Digest(secret), time.Now().Add(time.Hour)}), nil
		},
	})

	previous := cache.R
	cache.R = testutil.RateLimitRedis(t, 31, nil)
	t.Cleanup(func() { cache.R = previous })
	for _, test := range []struct {
		id, secret string
		want       error
	}{
		{data.StrConcat("mc_", security.Token()), secret, apperrors.ErrAuthenticationRequired},
		{id, data.StrConcat("mcs_", security.Token()), apperrors.ErrAuthenticationRequired},
		{id, secret, apperrors.ErrRequestRateLimited},
	} {
		err := database.Transact(t.Context(), engine, func(tx *xorm.Session) error {
			_, err := lockBasic(t.Context(), tx, ClientAuthentication{ID: test.id, Secret: test.secret})
			return err
		})
		if !errors.Is(err, test.want) {
			t.Fatalf("lockBasic error = %v, want %v", err, test.want)
		}
	}
}
