package handler

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testLocalisation 执行本地化的身份响应和通知快照
func testLocalisation(t *testing.T, app *fiber.App) {
	p := policy.Defaults()
	p.DefaultLocale = "en"
	p.BrandName = "客户品牌 {{code}}"
	p.SecurityNotifications = true
	raw, _ := json.Marshal(p)

	if _, err := database.E.Exec(data.StrConcat(
		"INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb) ON CONFLICT(key) DO UPDATE SET ",
		"value=EXCLUDED.value",
	), string(raw)); err != nil {
		t.Fatal(err)
	}

	policy.ForgetDefaultLocale()
	defer policy.ForgetDefaultLocale()
	defer database.E.Exec("DELETE FROM instance_settings WHERE key='identity'")
	fixture := &localisationFixture{app: app, brandName: p.BrandName}
	fixture.verifyConcurrentErrors(t)
	fixture.verifyFallback(t)
	fixture.verifyResultPages(t)
	req := fixture.verifyOperatorContent(t)
	fixture.verifyNotifications(t, req)
}

// verifyConcurrentErrors 检查同时出现的英文和中文错误，保持独立语言状态
func (fixture *localisationFixture) verifyConcurrentErrors(t *testing.T) {
	t.Helper()
	var wg sync.WaitGroup
	results := make(chan localisationResult, 12)

	for range 6 {
		for _, language := range []string{"en-US", "zh-CN"} {
			wg.Add(1)
			go func(language string) { defer wg.Done(); results <- fixture.request(language) }(language)
		}
	}

	wg.Wait()
	close(results)
	counts := map[string]int{}

	for result := range results {
		if result.err != nil || result.code != 403 {
			t.Fatal(result)
		}

		want := map[string]string{"en": "Client header required", "zh-CN": "缺少客户端标识"}[result.language]

		if want == "" || result.message != want {
			t.Fatal(result)
		}

		counts[result.language]++
	}

	if counts["en"] != 6 || counts["zh-CN"] != 6 {
		t.Fatal(counts)
	}
}

// verifyFallback 检查缺失且不受支持的语言头，使用配置的默认值
func (fixture *localisationFixture) verifyFallback(t *testing.T) {
	t.Helper()

	for _, header := range []string{"", "fr-FR"} {
		if result := fixture.request(header); result.language != "en" || result.message != "Client header required" {
			t.Fatal(result)
		}
	}
}

// verifyResultPages 检查本地化平台结果页面是否保留浏览器安全标头
func (fixture *localisationFixture) verifyResultPages(t *testing.T) {
	t.Helper()
	// 验证协商后的文档文本以及未改变的浏览器边界

	for _, item := range []struct {
		result, header, language, title string
		status                          int
	}{
		{"received", "en-US", "en", "Authorisation received", 200},
		{"failed", "en", "en", "Authorisation incomplete", 400},
		{"received", "zh-CN", "zh-CN", "授权已接收", 200},
		{"failed", "zh-CN", "zh-CN", "授权未完成", 400},
		{"received", "fr-FR", "en", "Authorisation received", 200},
	} {
		req := httptest.NewRequest("GET", data.StrConcat("http://localhost:8080/platforms/authorization/", item.result), nil)
		req.Header.Set("Accept-Language", item.header)
		response, err := fixture.app.Test(req)

		if err != nil {
			t.Fatal(err)
		}

		body, err := io.ReadAll(response.Body)
		response.Body.Close()

		if err != nil || response.StatusCode != item.status || response.Header.Get(
			"Content-Language",
		) != item.language || !strings.Contains(string(body), data.StrConcat(`<html lang="`, item.language, `">`)) ||
			!strings.Contains(string(body), data.StrConcat("<title>", item.title, "</title>")) {
			t.Fatal("platform result page did not follow language negotiation", item, err)
		}
		if strings.Contains(string(body), "%!") {
			t.Fatalf("platform result %s in %s contains a formatting error", item.result, item.language)
		}

		if response.Header.Get(
			"Cache-Control",
		) != "no-store" || response.Header.Get(
			"Referrer-Policy",
		) != "no-referrer" || response.Header.Get(
			"Content-Security-Policy",
		) != "default-src 'none'; base-uri 'none'; frame-ancestors 'none'" || len(response.Cookies()) != 0 {
			t.Fatal("platform result page changed its security boundary")
		}
	}
}

// verifyOperatorContent 验证配置中的品牌在公共配置中是否保持原样
func (fixture *localisationFixture) verifyOperatorContent(t *testing.T) *http.Request {
	t.Helper()
	req := httptest.NewRequest("GET", "http://localhost:8080/api/v1/public/config", nil)
	req.Header.Set("Origin", "http://localhost:3000")
	req.Header.Set("X-Cerunite-Client", "web")
	req.Header.Set("Accept-Language", "en")
	response, err := fixture.app.Test(req)

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()
	var envelope struct {
		Data struct {
			BrandName string `json:"brand_name"`
		}
	}

	if err = json.NewDecoder(response.Body).Decode(&envelope); err != nil || envelope.Data.BrandName != fixture.brandName {
		t.Fatal("translated operator content", err, envelope)
	}

	return req
}

// verifyNotifications 验证联系信息和地区设置快照，并回滚与触发账号变更相关的数据
func (fixture *localisationFixture) verifyNotifications(t *testing.T, req *http.Request) {
	t.Helper()
	// 在账号事务中执行 PostgreSQL 通知快照操作
	tx := database.E.NewSession()
	defer tx.Close()

	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}

	defer tx.Rollback()
	email := "locale-old@example.test"
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Profile: map[string]any{"locale": "en-GB"}}

	if _, err := tx.Insert(u); err != nil {
		t.Fatal(err)
	}

	passwordChanged := repository.AuditRecord(req.Context(), u.UID, u.UID, "account.password_change", "127.0.0.1")
	if err := repository.WriteAudit(req.Context(), database.TransactionOf(tx), passwordChanged); err != nil {
		t.Fatal(err)
	}

	nextEmail := "locale-new@example.test"
	updated := *u
	updated.Email, updated.Profile = &nextEmail, map[string]any{"locale": "zh-CN"}
	if err := repository.UpdateUserProfile(req.Context(), tx, u, &updated, "email", "profile"); err != nil {
		t.Fatal(err)
	}

	contactChanged := repository.AuditRecord(req.Context(), u.UID, u.UID, "account.contact_change", "127.0.0.1")
	if err := repository.WriteAudit(req.Context(), database.TransactionOf(tx), contactChanged); err != nil {
		t.Fatal(err)
	}

	rows, err := tx.QueryString(data.StrConcat(
		"SELECT payload->>'email' AS email,payload->>'locale' AS locale,payload->>'brand' AS brand FROM ",
		"delivery_jobs WHERE kind='security' AND payload->'data'->>'target_uid'=? ORDER BY id",
	), u.UID)

	if err != nil || len(rows) != 3 {
		t.Fatal(err, rows)
	}

	if rows[0]["locale"] != "en" || rows[1]["locale"] != "en" || rows[2]["locale"] != "zh-CN" || rows[1]["email"] != email {
		t.Fatal(rows)
	}

	for _, row := range rows {
		if row["brand"] != fixture.brandName {
			t.Fatal(row)
		}
	}

	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	var count int

	if err := database.E.DB().QueryRow("SELECT count(*) FROM delivery_jobs WHERE payload->'data'->>'target_uid'=$1", u.UID).Scan(
		&count,
	); err != nil || count != 0 {
		t.Fatal("notification escaped rollback", err, count)
	}
}
