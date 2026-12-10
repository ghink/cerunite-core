package oidc

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
)

// TestBrowserConsentRecovery 保留原因，区分应用变更与过期的登录信息
func TestBrowserConsentRecovery(t *testing.T) {
	for _, test := range []struct {
		cause error
		want  error
	}{
		{protocol.ErrInvalidClient(), apperrors.ErrAuthorisationRequestExpired},
		{protocol.ErrInvalidScope(), apperrors.ErrAuthorisationRequestExpired},
		{protocol.ErrInvalidGrant(), apperrors.ErrAuthorisationRequestExpired},
		{protocol.ErrLoginRequired(), apperrors.ErrAuthorisationAuthenticationRequired},
		{context.DeadlineExceeded, context.DeadlineExceeded},
	} {
		err := browserConsentFailure(test.cause)
		if !errors.Is(err, test.want) || !errors.Is(err, test.cause) {
			t.Fatal("unexpected browser recovery or missing cause", err)
		}
	}
}

// TestBrowserConsentLookup 将缺失的请求与连接截止时间区分开来
func TestBrowserConsentLookup(t *testing.T) {
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			return testutil.SQLRows([]string{"data", "revision"}), nil
		},
	})
	ctx := database.WithEngine(context.Background(), engine)
	_, err := LoadBrowserConsent(ctx, "missing", "browser")
	if !errors.Is(err, sql.ErrNoRows) || !errors.Is(err, apperrors.ErrAuthorisationRequestExpired) {
		t.Fatalf("unexpected missing request classification: %v", err)
	}

	deadline, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	_, err = LoadBrowserConsent(deadline, "unread", "browser")
	if !errors.Is(err, context.DeadlineExceeded) || httpfault.Describe(err).Status != http.StatusServiceUnavailable {
		t.Fatalf("unexpected deadline classification: %v", err)
	}

	// 在读取或拒绝授权同意时，报告相同的不可用依赖项
	request := &Request{}
	request.Auth.ClientID = "application"
	_, read := DescribeBrowserConsent(deadline, request, "")
	denial := ConsumeBrowserDenial(deadline, request)
	for _, failure := range []error{read, denial} {
		if !errors.Is(failure, context.DeadlineExceeded) || httpfault.Describe(failure).Status != http.StatusServiceUnavailable {
			t.Fatal("client lookup lost the connection deadline", failure)
		}
	}
}
