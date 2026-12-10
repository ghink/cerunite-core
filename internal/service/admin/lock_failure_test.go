package admin

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
	"github.com/valyala/fasthttp"
)

// TestAdministratorLockFailure 在不拒绝有效凭据的情况下保留存储原因
func TestAdministratorLockFailure(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "private database connection details"}

	for _, cause := range []error{upstream, apperrors.ErrAuthenticationDenied} {
		engine := testutil.SQLEngine(t, testutil.SQLFixture{Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause }})
		app := testutil.App()
		c := app.AcquireCtx(new(fasthttp.RequestCtx))
		browsertransport.BindAuthority(
			c,
			&model.Session{
				Proof:    model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
				ID:       "session",
				Audience: "admin",
				MFA:      true,
				AuthTime: time.Now(),
			},
			&model.User{ID: "user", Admin: true},
		)
		tx := engine.NewSession()
		_, err := lockWriterAuthority(tx, connectionAuthority(c).mutation(c.Context()))
		tx.Close()
		app.ReleaseCtx(c)
		status, _, known := httpfault.Classify(err)

		if !known || !errors.Is(err, cause) {
			t.Fatal("administrator failure lost its classification or cause", err)
		}

		if errors.Is(cause, upstream) {
			var typed *pq.Error

			if status != 503 || !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.As(err, &typed) || typed != upstream {
				t.Fatal("storage failure was replaced by an authentication rejection", err)
			}
		} else if status != 401 || !errors.Is(err, apperrors.ErrAuthenticationRequired) {
			t.Fatal("invalid session was not rejected", err)
		}
	}
}

// TestReadClientPreservesStorageDiagnostics 保留操作、客户端标识符和驱动原因
func TestReadClientPreservesStorageDiagnostics(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "private database diagnostic"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, upstream },
	})

	// 验证边界诊断是否附带了类型化的原因以及公共标识符
	_, err := ReadClient(context.Background(), engine, "cu_diagnostic")
	var driverFailure *pq.Error
	if !errors.Is(err, upstream) || !errors.As(err, &driverFailure) || driverFailure != upstream {
		t.Fatal("application query discarded its database cause")
	}
	diagnostic := apperrors.Describe(err)
	if len(diagnostic.Operations) != 1 || diagnostic.Operations[0] != "admin.application.read" ||
		len(diagnostic.ResourceIDs) != 1 || diagnostic.ResourceIDs[0] != "cu_diagnostic" {
		t.Fatal("application query discarded its operation or resource identifier")
	}
}
