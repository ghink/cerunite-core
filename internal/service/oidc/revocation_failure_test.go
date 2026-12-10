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
	"go.gh.ink/json"
)

// TestProtocolRevocationPreservesFailures 验证缺失的令牌和存储中断是区分开来的
func TestProtocolRevocationPreservesFailures(t *testing.T) {
	old := database.E
	t.Cleanup(func() { database.E = old })
	cause := &pq.Error{Code: "08006", Message: "private revocation diagnostics"}
	for _, mode := range []string{"missing token", "lookup outage", "mutation outage", "valid token"} {
		t.Run(mode, func(t *testing.T) {
			// 在撤销边界内，独立处理查找和写操作失败
			database.E = testutil.SQLEngine(t, testutil.SQLFixture{
				Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
					if mode == "lookup outage" {
						return nil, cause
					}

					if mode == "missing token" {
						return testutil.SQLRows([]string{"value"}), nil
					}
					return testutil.SQLRows([]string{"value"}, []driver.Value{"stored"}), nil
				},
				Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
					if mode == "mutation outage" {
						return nil, cause
					}
					return driver.RowsAffected(1), nil
				},
			})
			storage := &protocolStorage{storage: &Storage{}}
			subject, token, err := storage.GetRefreshTokenInfo(context.Background(), "client", "refresh")

			switch mode {
			case "missing token":
				if !errors.Is(err, op.ErrInvalidRefreshToken) {
					t.Fatal("missing token lost its protocol sentinel", err)
				}
			case "lookup outage":
				assertRevocationFailure(t, err, cause)
				if errors.Is(err, op.ErrInvalidRefreshToken) {
					t.Fatal("outage became an invalid token")
				}

			default:
				if err != nil || subject != "stored" || token != "refresh" {
					t.Fatal("valid token lookup failed", subject, token, err)
				}
			}
			failure := storage.RevokeToken(context.Background(), "refresh", "subject", "client")
			if mode == "lookup outage" || mode == "mutation outage" {
				assertRevocationFailure(t, failure, cause)
			} else if failure != nil {
				t.Fatal("idempotent revocation failed", failure)
			}
		})
	}
}

// assertRevocationFailure 检查安全服务器错误和原始数据库原因
func assertRevocationFailure(t *testing.T, err error, cause *pq.Error) {
	t.Helper()
	var original *pq.Error
	var failure *protocol.Error
	if !errors.As(err, &original) || original != cause || !errors.Is(err, cause) || !errors.As(err, &failure) || failure.ErrorType != protocol.ServerError {
		t.Fatal("revocation cause or category lost", err)
	}
	raw, marshalErr := json.Marshal(failure)
	if marshalErr != nil || strings.Contains(string(raw), "private") || strings.Contains(err.Error(), "private") {
		t.Fatal("revocation diagnostics exposed", marshalErr)
	}
}

// grantFailureStorage 为提供方的授权查询辅助功能提供一个安全的存储故障
type grantFailureStorage struct {
	op.Storage
	cause error
}

// AuthRequestByCode 返回配置的授权码查询失败
func (s *grantFailureStorage) AuthRequestByCode(context.Context, string) (op.AuthRequest, error) {
	return nil, protocolFailure(s.cause, "oidc.code.lookup")
}

// TokenRequestByRefreshToken 返回配置的刷新授权查找失败
func (s *grantFailureStorage) TokenRequestByRefreshToken(context.Context, string) (op.RefreshTokenRequest, error) {
	return nil, protocolFailure(s.cause, "oidc.refresh.lookup")
}

// TestProviderGrantLookupRetainsItsCategory 验证提供方查找错误，确保处理无效授权请求的安全处理机制
func TestProviderGrantLookupRetainsItsCategory(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "private grant diagnostics"}
	storage := &grantFailureStorage{cause: cause}
	_, codeErr := op.AuthRequestByCode(context.Background(), storage, "code")
	_, refreshErr := op.RefreshTokenRequestByRefreshToken(context.Background(), storage, "refresh")
	for _, err := range []error{codeErr, refreshErr} {
		var failure *protocol.Error
		var original *pq.Error
		if !errors.As(err, &failure) || failure.ErrorType != protocol.InvalidGrant || !errors.As(err, &original) || original != cause {
			t.Fatal("provider lookup semantics or cause changed", err)
		}
		raw, e := json.Marshal(failure)
		if e != nil || strings.Contains(string(raw), "private") || strings.Contains(err.Error(), "private") {
			t.Fatal("provider lookup exposed diagnostics", e)
		}
	}
}
