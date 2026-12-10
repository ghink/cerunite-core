package personal

import (
	"context"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"

	"github.com/lib/pq"
	"github.com/valyala/fasthttp"
)

// TestBrowserWritePreservesStorageFailure 验证失败，凭据写入操作仅返回了详细的失败信息
func TestBrowserWritePreservesStorageFailure(t *testing.T) {
	upstream := &pq.Error{Code: "08006", Message: "private database connection details"}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, upstream },
		Exec: func(context.Context, string, []driver.NamedValue) (driver.Result, error) {
			return driver.RowsAffected(1), nil
		},
	})
	previous := database.E
	database.E = engine
	defer func() { database.E = previous }()
	app := testutil.App()
	c := app.AcquireCtx(new(fasthttp.RequestCtx))
	defer app.ReleaseCtx(c)

	// 在检查失败的写入操作之前，先验证当前的浏览器凭据
	browsertransport.BindAuthority(
		c,
		&model.Session{
			Proof:    model.AuthenticationProof{Version: 1, Primary: model.FactorPassword, Second: model.FactorTOTP},
			ID:       "session",
			Audience: "account",
			MFA:      true,
			AuthTime: time.Now(),
		},
		&model.User{ID: "user", Admin: true},
	)

	proof, err := auth.AccountCredentialProof(c.Context())
	if err != nil {
		t.Fatal(err)
	}

	// 在服务边界上同时执行两条授权路径
	for _, issue := range []func() (tokenView, string, error){
		func() (tokenView, string, error) {
			return CreateBrowserToken(c.Context(), engine, proof, "Test token", 1, "")
		},
		func() (tokenView, string, error) {
			return RotateBrowserToken(c.Context(), engine, proof, "token-id", "")
		},
	} {
		view, secret, err := issue()
		var typed *pq.Error

		if !errors.Is(err, upstream) || !errors.Is(err, apperrors.ErrDatabaseUnavailable) || !errors.As(err, &typed) || typed != upstream {
			t.Fatal("storage failure lost its cause", err)
		}
		if status, _, _ := httpfault.Classify(err); status != 503 {
			t.Fatal("storage failure became an authentication response")
		}
		if secret != "" || view != (tokenView{}) {
			t.Error("failed personal credential write returned issuance data")
		}
	}
}
