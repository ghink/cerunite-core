package oidc

import (
	"context"
	"database/sql/driver"
	"errors"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// TestRefreshLookupPreservesInfrastructureFailures 区分缺失的令牌和失败的读取操作
func TestRefreshLookupPreservesInfrastructureFailures(t *testing.T) {
	old := database.E
	t.Cleanup(func() { database.E = old })
	cause := &pq.Error{Code: "08006", Message: "private refresh diagnostics"}
	for _, unavailable := range []bool{false, true} {
		database.E = testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			if unavailable {
				return nil, cause
			}
			return testutil.SQLRows([]string{"data"}), nil
		}})
		_, err := (&Storage{}).TokenRequestByRefreshToken(context.Background(), "refresh")
		if unavailable {
			var original *pq.Error

			if !errors.Is(err, cause) || !errors.As(err, &original) || original != cause || errors.Is(err, op.ErrInvalidRefreshToken) ||
				!errors.Is(err, apperrors.ErrServiceUnavailable) {
				t.Fatal("refresh lookup lost its infrastructure failure", err)
			}
		} else if !errors.Is(err, op.ErrInvalidRefreshToken) {
			t.Fatal("missing token lost its invalid-grant classification", err)
		}
	}
}

// TestReplayRevocationFailureRetainsIntentAndCause 在立即撤销失败时，保留排队中的意图
func TestReplayRevocationFailureRetainsIntentAndCause(t *testing.T) {
	old := database.E
	t.Cleanup(func() { database.E = old })
	cause := &pq.Error{Code: "08006", Message: "private family diagnostics"}
	queued, failed := false, false

	// 记录排队中的撤销操作，并中断后续的令牌更新
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
			if strings.Contains(query, "SELECT data,family") {
				return testutil.SQLRows([]string{"data", "family", "used", "revoked", "expired", "client_id"},
					[]driver.Value{"{}", "family", true, false, false, "client"}), nil
			}
			return testutil.SQLRows([]string{"id"}, []driver.Value{"user"}), nil
		},

		Exec: func(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
			if strings.Contains(query, "INSERT INTO oidc_family_revocations") {
				queued = true
			}

			if strings.Contains(query, "UPDATE oidc_tokens") {
				failed = true
				return nil, cause
			}
			return driver.RowsAffected(1), nil
		},
	})

	// 确保只有拥有客户端的数据验证会到达撤销写入器
	storage := &Storage{}
	ctx := context.Background()
	grant, err := storage.TokenRequestByRefreshToken(ctx, "refresh")
	if err != nil || queued || failed {
		t.Fatal("reading a consumed grant changed its family", err)
	}
	if err = storage.validateRefreshGrant(ctx, grant, "other", nil); err == nil || queued || failed {
		t.Fatal("a different client acquired family authority", err)
	}
	err = storage.validateRefreshGrant(ctx, grant, "client", nil)
	var original *pq.Error
	if !queued || !failed || !errors.Is(err, cause) || !errors.As(err, &original) || original != cause || !errors.Is(err,
		apperrors.ErrOIDCFamilyRevocationUnavailable) || errors.Is(err, op.ErrInvalidRefreshToken) {
		t.Fatal("failed replay revocation lost intent or cause", queued, failed, err)
	}
}

// TestFamilyQueueSurvivesRequestCancellation 在请求被取消后，仍持续有重放意图
func TestFamilyQueueSurvivesRequestCancellation(t *testing.T) {
	old := database.E
	t.Cleanup(func() { database.E = old })
	queued := false
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{Exec: func(ctx context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
		if ctx.Err() != nil {
			t.Fatal("queue inherited a cancelled context")
		}
		if _, bounded := ctx.Deadline(); !bounded {
			t.Fatal("queue has no deadline")
		}
		queued = queued || strings.Contains(query, "INSERT INTO oidc_family_revocations")
		return driver.RowsAffected(1), nil
	}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := queueFamilyRevocation(ctx, "family"); err != nil || !queued {
		t.Fatal("cancelled request prevented durable intent", queued, err)
	}
}
