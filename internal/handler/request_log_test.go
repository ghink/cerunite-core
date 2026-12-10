package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
)

// TestRequestLogRecordsFailureOnce 验证经过清理的请求日志记录
func TestRequestLogRecordsFailureOnce(t *testing.T) {
	previous := logger.L
	core, records := observer.New(zapcore.DebugLevel)
	logger.L = zap.New(core)
	defer func() { logger.L = previous }()
	app := fiber.New(fiber.Config{ErrorHandler: func(c fiber.Ctx, err error) error {
		status, message, _ := httpfault.Classify(err)
		return c.Status(status).JSON(fiber.Map{"message": message})
	}})
	app.Use(requestLog)

	// 将结构化的失败信息和敏感的诊断值传递给请求边界
	app.Get("/failure/:id", func(c fiber.Ctx) error {
		return apperrors.WithResourceID(apperrors.WithContext(apperrors.WithCause(apperrors.ErrPolicyUnavailable,
			errors.New("secret upstream url and credentials")), "policy.read"), "application_123")
	})
	response, err := app.Test(httptest.NewRequest("GET", "/failure/private?token=private", nil))

	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 503 || records.Len() != 1 {
		t.Fatal("failure was not mapped and recorded once")
	}

	entry := records.All()[0]
	if entry.Level != zapcore.ErrorLevel {
		t.Fatal("incorrect failure level")
	}
	for _, field := range entry.Context {
		if strings.Contains(field.String, "secret") || strings.Contains(field.String, "private") {
			t.Fatal("request log disclosed sensitive content")
		}
	}
	fields := entry.ContextMap()
	if fields["error"] != apperrors.ErrPolicyUnavailable.Error() || fields["operation"] != "policy.read" || fields["resource_id"] != "application_123" ||
		fields["route"] != "/failure/:id" {
		t.Fatal("failure lost its diagnostic context", fields)
	}
}

// TestRequestRejectsUninitialisedCryptography 在会话、策略或审计访问之前验证早期失败
func TestRequestRejectsUninitialisedCryptography(t *testing.T) {
	if os.Getenv("CERUNITE_TEST_UNINITIALISED_SECURITY") != "1" {
		command := exec.Command(os.Args[0], "-test.run=^TestRequestRejectsUninitialisedCryptography$")
		command.Env = append(os.Environ(), "CERUNITE_TEST_UNINITIALISED_SECURITY=1")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("isolated cryptography guard failed: %v\n%s", err, output)
		}
		return
	}
	if security.Ready() {
		t.Fatal("subprocess unexpectedly initialised cryptography")
	}
	core, records := observer.New(zapcore.DebugLevel)
	logger.L = zap.New(core)

	cfg := config.Config{}
	cfg.URLs.Account = "https://account.example.test"
	app := New(&cfg, Runtime{})

	req := httptest.NewRequest("GET", "/api/v1/public/config", nil)
	req.Header.Set("Origin", cfg.URLs.Account)
	response, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != 500 || records.Len() != 1 {
		t.Fatal("unavailable cryptography did not fail once at the boundary")
	}

	for name, value := range map[string]string{"X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
		"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Access-Control-Allow-Origin": cfg.URLs.Account,
		"Access-Control-Allow-Credentials": "true", "Access-Control-Expose-Headers": "Retry-After"} {
		if response.Header.Get(name) != value {
			t.Fatalf("cryptography failure lost %s", name)
		}
	}
	fields := records.All()[0].ContextMap()
	if fields["error"] != apperrors.ErrSecurityNotInitialised.Error() || fields["operation"] != "http.security" || fields["panic_type"] != nil {
		t.Fatal("cryptography guard lost its classified context", fields)
	}

	// 在测试应用准备就绪之前，先完成浏览器预测试
	preflight := httptest.NewRequest("OPTIONS", "/api/v1/public/config", nil)
	preflight.Header.Set("Origin", cfg.URLs.Account)
	preflight.Header.Set("Access-Control-Request-Method", "GET")
	reply, err := app.Test(preflight)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	if reply.StatusCode != 204 || reply.Header.Get("Access-Control-Allow-Origin") != cfg.URLs.Account {
		t.Fatal("preflight did not expose the account API while keys were unavailable")
	}
}

// TestRequestPanicIsLoggedOnce 验证生产边界顺序是否保留了安全的恐慌位置
func TestRequestPanicIsLoggedOnce(t *testing.T) {
	previous := logger.L
	core, records := observer.New(zapcore.DebugLevel)
	logger.L = zap.New(core)
	defer func() { logger.L = previous }()
	app := fiber.New(fiber.Config{ErrorHandler: renderError})
	registerRequestBoundary(app)
	app.Get("/panic/:id", func(c fiber.Ctx) error { panic(errors.New("private panic credential")) })
	response, err := app.Test(httptest.NewRequest("GET", "/panic/private?token=private", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)

	if err != nil || response.StatusCode != 500 || records.Len() != 1 {
		t.Fatal("panic escaped the request boundary", err)
	}
	entry := records.All()[0]
	fields := entry.ContextMap()
	raw, err := json.Marshal(fields)
	if err != nil || strings.Contains(string(raw), "private") || strings.Contains(string(body), "private") {
		t.Fatal("panic diagnostics disclosed a value", err)
	}
	if entry.Level != zapcore.ErrorLevel || fields["route"] != "/panic/:id" || fields["error"] != apperrors.ErrHandlerPanic.Error() ||
		fields["operation"] != "http.handler" || fields["panic_type"] != "*errors.errorString" || fields["request_id"] == "" {
		t.Fatal("panic diagnostic context missing", fields)
	}
	if !strings.Contains(string(raw), "TestRequestPanicIsLoggedOnce") {
		t.Fatal("panic location missing")
	}
}

// TestErrorPresentationPanicIsLoggedOnce 在错误处理程序失败之后，检查回退方案
func TestErrorPresentationPanicIsLoggedOnce(t *testing.T) {
	previous := logger.L
	core, records := observer.New(zapcore.DebugLevel)
	logger.L = zap.New(core)
	t.Cleanup(func() { logger.L = previous })
	app := fiber.New(fiber.Config{ErrorHandler: func(c fiber.Ctx, err error) error {
		c.Set("Location", "/partial")
		_ = c.SendString("private partial response")
		panic(errors.New("private rendering failure"))
	}})
	registerRequestBoundary(app)
	app.Get("/failure", func(c fiber.Ctx) error { return apperrors.ErrRequestInvalid })

	response, err := app.Test(httptest.NewRequest("GET", "/failure", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 500 || string(body) != "Internal Server Error" ||
		response.Header.Get("Location") != "" || records.Len() != 1 {
		t.Fatal("error presentation escaped the request boundary", response.StatusCode, records.Len(), err)
	}
	fields := records.All()[0].ContextMap()
	if fields["error"] != apperrors.ErrHandlerPanic.Error() || fields["operation"] != "http.error.render" {
		t.Fatal("presentation panic lost its classification", fields)
	}
}
