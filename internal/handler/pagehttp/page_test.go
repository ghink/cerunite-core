package pagehttp

import (
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// pageApplication 提供一条路由，该路由会返回与请求页面匹配的三个记录
func pageApplication(t *testing.T) *fiber.App {
	t.Helper()
	app := fiber.New(fiber.Config{ErrorHandler: func(c fiber.Ctx, err error) error {
		if errors.Is(err, apperrors.ErrRequestInvalid) {
			return c.Status(fiber.StatusBadRequest).SendString("invalid")
		}
		return c.Status(fiber.StatusInternalServerError).SendString("unexpected")
	}})
	app.Get("/list", func(c fiber.Ctx) error {
		page, err := Request(c, 25)
		if err != nil {
			return err
		}
		return c.JSON(Envelope(page, []string{"record"}, 3))
	})
	return app
}

// listResponse 使用原始查询请求路由列表，并返回状态和解码后的主体数据
func listResponse(t *testing.T, app *fiber.App, query string) (int, map[string]any) {
	t.Helper()
	response, err := app.Test(httptest.NewRequest("GET", data.StrConcat("/list", query), nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{}
	if response.StatusCode == fiber.StatusOK {
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Fatal(err)
		}
	}
	return response.StatusCode, body
}

// TestRequestReadsPageNumbers 检查默认页面，一个明确的页面以及最高接受的页面
func TestRequestReadsPageNumbers(t *testing.T) {
	app := pageApplication(t)
	for query, number := range map[string]float64{"": 1, "?page=": 1, "?page=1": 1, "?page=7&q=name": 7, "?page=100000": model.MaximumPage} {
		status, body := listResponse(t, app, query)
		if status != fiber.StatusOK || body["page"] != number || body["page_size"] != float64(25) || body["total"] != float64(3) {
			t.Fatal("list request was not read as the expected page", query, status, body)
		}
		if items, ok := body["items"].([]any); !ok || len(items) != 1 {
			t.Fatal("list envelope does not carry its records", query, body)
		}
	}
}

// TestRequestRejectsValuesThatAreNotPageNumbers 检查文本、非正数、过高和重复的值
func TestRequestRejectsValuesThatAreNotPageNumbers(t *testing.T) {
	app := pageApplication(t)
	for _, query := range []string{"?page=0", "?page=-1", "?page=x", "?page=1.5", "?page=100001", "?page=1&page=2", "?page=+1e3"} {
		if status, _ := listResponse(t, app, query); status != fiber.StatusBadRequest {
			t.Fatal("list request with an invalid page was not rejected", query, status)
		}
	}
}
