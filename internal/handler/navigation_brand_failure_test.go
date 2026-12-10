package handler

import (
	"context"
	"database/sql/driver"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"github.com/lib/pq"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// TestBrowserFailureSurvivesBrandOutage 在展示存储出现故障时，保留一个安全的错误页面和一个诊断信息
func TestBrowserFailureSurvivesBrandOutage(t *testing.T) {
	newBoundaryFixture(t)
	previousDB, previousLogger := database.E, logger.L
	t.Cleanup(func() { database.E, logger.L = previousDB, previousLogger })
	cause := &pq.Error{Code: "08006", Message: "PRIVATE brand connection diagnostic"}
	database.E = testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) { return nil, cause },
	})
	core, records := observer.New(zapcore.DebugLevel)
	logger.L = zap.New(core)
	app := fiber.New(fiber.Config{ErrorHandler: renderError})
	app.Use(requestLog, negotiateLocale)
	app.Get("/authorize", func(fiber.Ctx) error {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, cause), "oidc.metadata.resolve")
	})
	response, body := navigationRequest(t, app, "/authorize?state=PRIVATE_INPUT", "text/html", "en", "navigate")
	assertNavigationPage(t, response, body, "en", "The service is temporarily unavailable")

	if response.StatusCode != 503 || records.Len() != 1 || strings.Contains(body, "PRIVATE") ||
		strings.Contains(body, "Cerunite") || strings.Contains(body, "Passport") {
		t.Fatal("brand outage exposed a false brand, private diagnostic or duplicate failure", response.StatusCode, records.Len())
	}

	fields := records.All()[0].ContextMap()

	if fields["error"] != apperrors.ErrServiceUnavailable.Error() || fields["operation"] != "oidc.metadata.resolve" {
		t.Fatal("presentation failure replaced the original request diagnostic", fields)
	}
}
