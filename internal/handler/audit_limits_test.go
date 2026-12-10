package handler

import (
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// TestRejectionAuditAcceptsOnlyBoundedUTF8 验证畸形和截断的客户端名称仍然可以被审计
func TestRejectionAuditAcceptsOnlyBoundedUTF8(t *testing.T) {
	fixture := newBoundaryFixture(t)
	prefix := security.UID()
	nearLimit := data.StrConcat(prefix, strings.Repeat("x", 511-len(prefix)))

	// 记录被拒绝的请求，其中包含损坏的文本和未完整的 UTF-8 字符
	for _, test := range []struct{ input, stored string }{
		{data.StrConcat(prefix, "\xff!"), data.StrConcat(prefix, string(utf8.RuneError), "!")},
		{data.StrConcat(nearLimit, "界"), nearLimit},
	} {
		req := httptest.NewRequest("POST", "/api/v1/auth/logout", nil)
		req.Header.Set("Origin", config.Get().URLs.Account)
		req.Header.Set("X-Cerunite-Client", "web")
		req.Header.Set("User-Agent", test.input)

		res, err := fixture.app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatalf("logout without authority returned %d", res.StatusCode)
		}

		count, err := database.E.Where("user_agent=? AND outcome='failure'", test.stored).Count(new(model.Audit))
		if err != nil || count != 1 {
			t.Fatalf("expected a stored rejection audit, found %d: %v", count, err)
		}
	}
}

// testRejectedAuditLimits 验证匿名探测和重复拒绝具有有限的持续性
func testRejectedAuditLimits(t *testing.T) {
	app := testutil.App()
	app.Use(func(c fiber.Ctx) error {
		c.SetContext(bindRoutePolicy(c.Context(), c))
		return c.Next()
	})
	app.Use(middleware.AuditContext)
	cases := []struct {
		path    string
		failure error
		count   int64
	}{
		{"/api/v1/auth/session", apperrors.ErrAuthenticationRequired, 0},
		{"/api/v1/admin-auth/session", apperrors.ErrAuthenticationRequired, 0},
		{"/api/v1/origin", apperrors.ErrOriginUntrusted, 0},
		{"/api/v1/client-header", apperrors.ErrClientHeaderRequired, 0},
		{"/api/v1/oversized", apperrors.ErrRequestTooLarge, 0},
		{"/api/v1/limited", apperrors.ErrRequestRateLimited, 1},
		{"/api/v1/rejected", apperrors.ErrRequestInvalid, 20},
	}

	for _, tc := range cases {
		app.Get(tc.path, func(c fiber.Ctx) error { return tc.failure })
	}

	// 重复相同请求后保留的拒绝次数
	for _, tc := range cases {
		requestID := security.UID()
		for range 25 {
			req := httptest.NewRequest("GET", tc.path, nil)
			req.Header.Set("User-Agent", requestID)
			res, err := app.Test(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
		}
		count, err := database.E.Where("user_agent=?", requestID).Count(new(model.Audit))
		if err != nil || count != tc.count {
			t.Fatalf("%s persisted %d records, want %d: %v", tc.path, count, tc.count, err)
		}
	}
}
