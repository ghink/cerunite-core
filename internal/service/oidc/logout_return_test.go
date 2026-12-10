package oidc

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// TestLogoutReturnRechecksCallback 拒绝移除返回权限，并保留数据库故障原因
func TestLogoutReturnRechecksCallback(t *testing.T) {
	for _, kind := range []string{"removed callback", "disabled application", "missing application", "read outage", "commit outage"} {
		t.Run(kind, func(t *testing.T) {
			old := database.E
			t.Cleanup(func() { database.E = old })
			cause := &pq.Error{Code: "08006", Message: "PRIVATE connection diagnostic"}
			database.E = testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
					if kind == "read outage" {
						return nil, cause
					}

					if kind == "missing application" {
						return testutil.SQLRows([]string{"logout_redirects", "disabled"}), nil
					}

					redirects := `["https://app.example/return"]`

					if kind == "removed callback" {
						redirects = `[]`
					}

					return testutil.SQLRows([]string{"logout_redirects", "disabled"}, []driver.Value{redirects, kind == "disabled application"}), nil
				},
				Commit: func() error {
					if kind == "commit outage" {
						return cause
					}

					return nil
				},
			})

			// 即使没有浏览器会话需要撤销，也会重新检查已经准备好的请求
			request := &op.EndSessionRequest{ClientID: "application", RedirectURI: "https://app.example/return?state=opaque"}
			_, err := new(Storage).TerminateSessionFromRequest(context.Background(), request)

			if err == nil {
				t.Fatal("logout returned despite a revoked callback or database outage")
			}

			mapped := protocolFailure(err, "fixture.logout").(*protocol.Error)
			want := protocol.InvalidClient

			if kind == "removed callback" {
				want = protocol.InvalidRequest
			} else if kind == "read outage" || kind == "commit outage" {
				want = protocol.ServerError

				if !errors.Is(mapped, cause) {
					t.Fatal("logout storage failure lost its original cause")
				}
			}

			if mapped.ErrorType != want || strings.Contains(mapped.Error(), "PRIVATE") {
				t.Fatal("logout failure lost its safe protocol classification", mapped.ErrorType)
			}
		})
	}
}
