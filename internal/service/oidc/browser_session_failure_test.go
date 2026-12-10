package oidc

import (
	"context"
	"database/sql/driver"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"net/http"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// TestOptionalBrowserSessionRetainsStorageFailure 验证中断情况仍然可以与匿名浏览区分开来
func TestOptionalBrowserSessionRetainsStorageFailure(t *testing.T) {
	previous := database.E
	t.Cleanup(func() { database.E = previous })
	cause := &pq.Error{Code: "08006", Message: "private storage diagnostic"}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
	})
	if session, user, err := optionalBrowserSession(context.Background(), ""); session != nil || user != nil || err != nil {
		t.Fatal("anonymous browsing became a storage failure", err)
	}
	_, _, err := optionalBrowserSession(context.Background(), strings.Repeat("x", 43))
	var typed *pq.Error

	if !errors.Is(err, apperrors.ErrSessionUnavailable) || !errors.As(err, &typed) || typed != cause {
		t.Fatal("session storage failure lost classification or cause", err)
	}
	request := httptest.NewRequest("GET", "/authorize", nil)
	request.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: strings.Repeat("x", 43)})
	response := httptest.NewRecorder()
	Handler().ServeHTTP(response, request)
	if response.Code != 503 || strings.Contains(response.Body.String(), cause.Message) {
		t.Fatal("protocol session outage became anonymous or exposed diagnostics", response.Code)
	}
}
