package identity

import (
	"context"
	"database/sql/driver"
	"errors"
	"reflect"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// TestReconciliationReleasePreservesFailures 检查分类的租约释放错误以及上游错误原因
func TestReconciliationReleasePreservesFailures(t *testing.T) {
	lookupFailure := &pq.Error{Code: "08006", Message: "private snapshot diagnostics"}
	releaseFailure := &pq.Error{Code: "08003", Message: "private release diagnostics"}

	for _, tc := range []struct {
		name   string
		lookup error
	}{
		{"snapshot and release fail", lookupFailure},
		{"only release fails", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// 通过真实的对账入口执行获取、快照加载和释放操作
			steps := []string{}
			engine := testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
					if strings.Contains(query, "platform_reconciliation_lease") {
						steps = append(steps, "acquire")
						return testutil.SQLRows([]string{"owner"}, []driver.Value{args[0].Value}), nil
					}

					if !strings.Contains(query, "platform_connections") {
						t.Fatal("unexpected reconciliation query")
					}

					steps = append(steps, "snapshot")

					if tc.lookup != nil {
						return nil, tc.lookup
					}

					return testutil.SQLRows([]string{"id"}), nil
				},
				Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
					if !strings.HasPrefix(query, `DELETE FROM "platform_reconciliation_lease"`) {
						t.Fatal("unexpected reconciliation statement")
					}

					steps = append(steps, "release")
					return nil, releaseFailure
				},
			})
			previous := database.E
			database.E = engine
			t.Cleanup(func() { database.E = previous })
			p := &AlipayPlatform{appID: "fixture"}
			err := p.ReconcileDelegatedAuthorisations(context.Background())

			// 保留错误分类和类型原因，不暴露上游诊断信息
			if !errors.Is(err, apperrors.ErrPlatformUnavailable) || !errors.Is(err, releaseFailure) {
				t.Fatal("reconciliation release lost its classification or cause", err)
			}

			wantCause := releaseFailure

			if tc.lookup != nil {
				wantCause = lookupFailure

				if !errors.Is(err, lookupFailure) {
					t.Fatal("reconciliation discarded its snapshot failure", err)
				}
			}

			var typed *pq.Error

			if !errors.As(err, &typed) || typed != wantCause || err.Error() != apperrors.ErrPlatformUnavailable.Error() {
				t.Fatal("reconciliation exposed diagnostics or discarded its typed cause", err)
			}

			var detail *apperrors.ContextError

			if !errors.As(err, &detail) || detail.Operation != "identity.alipay.reconcile.release" {
				t.Fatal("reconciliation discarded its operation context", err)
			}

			if !reflect.DeepEqual(steps, []string{"acquire", "snapshot", "release"}) {
				t.Fatal("reconciliation did not exercise the full lease lifecycle", steps)
			}
		})
	}
}
