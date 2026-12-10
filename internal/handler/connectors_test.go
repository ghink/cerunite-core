package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/media"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testConnectorsAndAvatars 通过 API 执行连接器配置和头像存储操作
func testConnectorsAndAvatars(t *testing.T, app *fiber.App) {
	fixture := newConnectorFixture(t, app)
	fixture.call("GET", "/api/v1/admin/connectors", nil, false, "", fixture.otherRaw, "", 401)
	fixture.call("POST", "/api/v1/account/avatar", []byte("x"), true, "", "", "", 401)
	t.Run("user overview", fixture.verifyOverview)
	t.Run("application mini-program credentials", func(t *testing.T) { testApplicationMiniCredentials(t, fixture.ad) })
	t.Run("application categories and proof policy", fixture.verifyApplicationCategories)
	t.Run("application details and branding", fixture.verifyApplicationBranding)
	t.Run("message assignments", func(t *testing.T) { testMessageAssignments(t, app, fixture.ad) })
	t.Run("platform categories", func(t *testing.T) { testPlatformConnectors(t, fixture.ad) })
	t.Run("delivery result diagnostics", func(t *testing.T) { testDeliveryResultDiagnostics(t, fixture.ad) })
	fixture.verifySecrets()
	fixture.verifyAccountAvatar()
	fixture.verifyConsoleAvatar()
	fixture.verifyStorageLifecycle()
	fixture.verifyCAPTCHA()
	// 移除了管理员资源，机器安全写入接口仍然不可用
	fixture.call("GET", "/api/v1/admin/connections", nil, false, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, 404)
	fixture.call("GET", "/api/v1/admin/webhooks", nil, false, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, 404)
}

// verifyOverview 检查不同的用户活动周期及其独有的日期边界
func (fixture *connectorFixture) verifyOverview(t *testing.T) {
	t.Helper()
	// 在每个日期边界安排活动之前，先修正报告时区
	zone := time.FixedZone("Asia/Shanghai", 8*3600)
	now := time.Now().In(zone)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, zone)
	day := today.AddDate(0, 0, -20)
	email := data.StrConcat(security.UID(), "@example.test")
	user := &model.User{Email: &email, CreatedAt: day.Add(time.Hour)}
	if err := database.Transact(t.Context(), database.E, func(tx *xorm.Session) error {
		if err := repository.NewUserRepository(tx).Create(user); err != nil {
			return err
		}
		return repository.DeleteUser(tx, user)
	}); err != nil {
		t.Fatal(err)
	}

	ids := []string{security.UID(), security.UID(), security.UID(), security.UID()}
	defer database.E.In("actor", ids).Delete(new(model.Audit))
	activity := func(actor, event, outcome string, at time.Time) {
		if _, e := database.E.Exec("INSERT INTO audits(actor,target,event,outcome,created_at) VALUES(?,'',?,?,?)", actor, event, outcome, at); e != nil {
			t.Fatal(e)
		}
	}
	activity(ids[0], "auth.login", "success", day.Add(time.Hour))
	activity(ids[0], "auth.login", "success", day.Add(2*time.Hour))
	activity(ids[0], "identity.mini_login", "success", day.Add(3*time.Hour))
	activity(ids[1], "identity.mini_login", "success", day.AddDate(0, 0, -1))
	activity(ids[2], "auth.login", "success", day.AddDate(0, 0, -29))
	activity(ids[3], "auth.login", "success", day.AddDate(0, 0, -30))
	activity(ids[3], "auth.login", "failure", day.Add(4*time.Hour))
	activity(ids[3], "auth.admin_elevated", "success", day.Add(5*time.Hour))
	activity(ids[3], "auth.login", "success", day.AddDate(0, 0, 1)) // 独占上限
	data := fixture.ad("GET", data.StrConcat("/stats?date=", day.Format("2006-01-02")), nil, 200)
	reportMap := data["overview"].(map[string]any)

	if reportMap["new_day"].(map[string]any)["count"] != float64(1) || reportMap["new_week"].(map[string]any)["count"] != float64(1) {
		t.Fatal("new user periods incorrect", reportMap)
	}

	encoded, _ := json.Marshal(data["overview"])
	var report struct {
		DAU, WAU, MAU struct{ Count, Delta int64 }
		Curve         []struct {
			Date  string
			Count int64
		}
	}

	if e := json.Unmarshal(encoded, &report); e != nil {
		t.Fatal(e)
	}

	if report.DAU.Count != 1 || report.DAU.Delta != 0 || report.WAU.Count != 2 || report.MAU.Count != 3 || report.MAU.Delta != 2 || len(
		report.Curve,
	) != 30 || report.Curve[29].Count != 1 || report.Curve[0].Count != 1 {
		t.Fatalf("incorrect distinct-user overview: %s", encoded)
	}

	for _, date := range []string{"bad", today.AddDate(0, 0, 1).Format("2006-01-02"), today.AddDate(0, 0, -30).Format("2006-01-02")} {
		fixture.ad("GET", fmt.Sprint("/stats?date=", date), nil, 400)
	}

}

// verifyApplicationCategories 检查类别默认值、凭证策略以及过时的类别拒绝情况
func (fixture *connectorFixture) verifyApplicationCategories(t *testing.T) {
	t.Helper()
	// 为所有支持的类别设置公开和保密的默认值

	for _, category := range []string{"traditional_web", "spa", "native", "wechat_mini", "alipay_mini"} {
		kind := "public"

		if category == "traditional_web" {
			kind = "confidential"
		}

		payload := map[string]any{
			"name":             "Category fixture",
			"kind":             kind,
			"application_type": category,
			"redirect_uris":    []string{"https://app.example.test/callback"},
		}
		created := fixture.ad("POST", "/clients", payload, 200)
		id := created["client_id"].(string)

		if created["application_type"] != category || created["allow_without_pkce"] != (kind == "confidential") {
			t.Fatal("application profile defaults were not persisted")
		}

		if kind == "confidential" {
			if created["client_secret"] == nil {
				t.Fatal("backend application did not receive its initial credential")
			}

			payload["allow_without_pkce"] = false
			fixture.ad("PATCH", data.StrConcat("/clients/", id), payload, 200)

			if fixture.ad("GET", data.StrConcat("/clients/", id), nil, 200)["allow_without_pkce"] != false {
				t.Fatal("strict backend proof policy was not retained")
			}

			payload["application_type"] = "spa"
		} else {
			payload["allow_without_pkce"] = true
		}

		fixture.ad("PATCH", data.StrConcat("/clients/", id), payload, 400)
		fixture.ad("DELETE", data.StrConcat("/clients/", id), nil, 200)
	}

	fixture.ad(
		"POST",
		"/clients",
		map[string]any{"name": "Obsolete category", "kind": "public", "application_type": "web", "redirect_uris": []string{"https://app.example.test/callback"}},
		400,
	)

}

// verifyApplicationBranding 检查本地化品牌标识、敏感数据脱敏处理以及部分元数据更新
func (fixture *connectorFixture) verifyApplicationBranding(t *testing.T) {
	t.Helper()
	// 区分部署者设置的译名与应用对外展示的品牌
	payload := map[string]any{
		"name":             "Internal app",
		"name_i18n":        map[string]string{"ja": "アプリ"},
		"description_i18n": map[string]string{"fr": "Description"},
		"kind":             "public",
		"redirect_uris":    []string{"https://app.example.test/callback"},
		"description":      "Example description",
		"branding": map[string]any{
			"display_name":      "Public app",
			"display_name_i18n": map[string]string{"ja": "公開アプリ"},
			"logo_url":          "https://app.example.test/logo.png",
			"dark_logo_url":     "https://app.example.test/dark.png",
			"terms_url":         "https://app.example.test/terms",
			"privacy_url":       "https://app.example.test/privacy",
		},
	}

	created := fixture.ad("POST", "/clients", payload, 200)
	id := created["client_id"].(string)
	defer database.E.ID(id).Delete(new(model.Client))
	result := fixture.ad("GET", data.StrConcat("/clients/", id), nil, 200)

	if result["description"] != "Example description" || result["branding"].(map[string]any)["display_name"] != "Public app" {
		t.Fatal("brand persistence failed", result)
	}

	if result["name_i18n"].(map[string]any)["ja"] != "アプリ" || result["branding"].(map[string]any)["display_name_i18n"].(map[string]any)["ja"] != "公開アプリ" {
		t.Fatal("translation maps lost", result)
	}

	payload["name_i18n"] = map[string]string{"fr_CA": "Invalid"}
	fixture.ad("PATCH", data.StrConcat("/clients/", id), payload, 400)
	payload["name_i18n"] = map[string]string{"fr": "Application"}
	fixture.ad("PATCH", data.StrConcat("/clients/", id), payload, 200)
	result = fixture.ad("GET", data.StrConcat("/clients/", id), nil, 200)

	if len(result["name_i18n"].(map[string]any)) != 1 || result["name_i18n"].(map[string]any)["fr"] != "Application" {
		t.Fatal("application language replacement failed", result)
	}

	if _, exists := result["secret_hash"]; exists {
		t.Fatal("secret hash exposed")
	}

	fixture.call("GET", data.StrConcat("/api/v1/admin/clients/", id), nil, false, "", fixture.otherRaw, "", 401)

	for _, bad := range []string{"javascript:alert(1)", "http://app.example.test/logo.png", "https://user:secret@app.example.test/x"} {
		payload["branding"] = map[string]any{"logo_url": bad}
		fixture.ad("PATCH", data.StrConcat("/clients/", id), payload, 400)
	}

	delete(payload, "branding")
	delete(payload, "description")
	fixture.ad("PATCH", data.StrConcat("/clients/", id), payload, 200)
	preserved := fixture.ad("GET", data.StrConcat("/clients/", id), nil, 200)

	if preserved["description"] != "Example description" || preserved["branding"].(map[string]any)["display_name"] != "Public app" {
		t.Fatal("omitted metadata lost")
	}

	fixture.ad("GET", data.StrConcat("/clients/cu_", security.UID()), nil, 404)

}

// verifySecrets 验证连接器凭据的加密、脱敏以及乐观编辑功能
func (fixture *connectorFixture) verifySecrets() {
	t := fixture.t
	t.Helper()
	// 对提供方凭据加密存储，并禁止将其写入公开配置
	// 创建响应和审计记录都不得返回这些凭据
	password := "SMTP-private-password-which-must-never-leak"
	smtp := fixture.ad(
		"POST",
		"/connectors",
		map[string]any{
			"kind":          "smtp",
			"name":          "SMTP test",
			"enabled":       false,
			"configuration": map[string]any{"host": "smtp.example.test", "port": 587, "tls": "starttls", "from": "a@example.test"},
			"secrets":       map[string]string{"password": password},
		},
		200,
	)
	id := smtp["id"].(string)
	t.Cleanup(func() { database.E.ID(id).Delete(new(connector.Record)) })
	list := fixture.call("GET", "/api/v1/admin/connectors", nil, false, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, 200)

	if bytes.Contains(list, []byte(password)) || bytes.Contains(list, []byte("sealed_secrets")) {
		t.Fatal("secret returned")
	}

	stored, e := connector.Get(context.Background(), id)

	if e != nil || strings.Contains(stored.SealedSecrets, password) {
		t.Fatal("credential at rest")
	}

	opened, e := stored.Secrets()

	if e != nil || opened["password"] != password {
		t.Fatal("credential encryption failed")
	}

	fixture.ad(
		"PATCH",
		data.StrConcat("/connectors/", id),
		map[string]any{"kind": "smtp", "name": "SMTP edit", "revision": 1, "configuration": smtp["configuration"], "secrets": map[string]string{}},
		200,
	)
	stored, _ = connector.Get(context.Background(), id)
	opened, _ = stored.Secrets()

	if opened["password"] != password {
		t.Fatal("omitting credential did not preserve it")
	}

	fixture.ad("PATCH", data.StrConcat("/connectors/", id), map[string]any{
		"kind":          "smtp",
		"name":          "stale",
		"revision":      1,
		"configuration": smtp["configuration"],
	}, 409)
}

// verifyAccountAvatar 验证图像有效性、防止 CSRF 攻击，并输出经过清理的头像
func (fixture *connectorFixture) verifyAccountAvatar() {
	t := fixture.t
	t.Helper()
	fixture.ad("POST", "/connectors", map[string]any{"kind": "local", "name": "arbitrary path", "configuration": map[string]any{"directory": "/etc"}}, 400)
	local := fixture.ad("POST", "/connectors", map[string]any{"kind": "local", "name": "Local avatars", "configuration": map[string]any{}, "enabled": true}, 200)
	fixture.localID = local["id"].(string)
	fixture.ad("POST", "/connectors", map[string]any{"kind": "local", "name": "Second active", "configuration": map[string]any{}, "enabled": true}, 409)
	fixture.call("POST", "/api/v1/account/avatar", []byte("<svg/>"), true, fixture.account.CSRF, fixture.accountRaw, "", 400)
	_ = png.Encode(&fixture.input, image.NewNRGBA(image.Rect(0, 0, 900, 600)))
	fixture.call("POST", "/api/v1/account/avatar", fixture.input.Bytes(), true, "bad-csrf", fixture.accountRaw, "", 403)
	raw := fixture.call(
		"POST",
		"/api/v1/account/avatar",
		append(fixture.input.Bytes(), []byte("private-metadata")...),
		true,
		fixture.account.CSRF,
		fixture.accountRaw,
		"",
		200,
	)

	if json.Unmarshal(raw, &fixture.uploaded) != nil {
		t.Fatal("bad avatar response")
	}

	fixture.url = strings.TrimPrefix(fixture.uploaded.Data.AvatarURL, "http://localhost:8080")
	body := fixture.call("GET", fixture.url, nil, false, "", "", "", 200)
	c, format, e := image.DecodeConfig(bytes.NewReader(body))

	if e != nil || format != "png" || c.Width != 512 || c.Height != 512 || bytes.Contains(body, []byte("private-metadata")) {
		t.Fatal("unsafe image served")
	}
}

// consoleAvatarPath 验证控制台头像权限、最近的多因素认证以及请求体限制
func (fixture *connectorFixture) consoleAvatarPath() string {
	t := fixture.t
	t.Helper()
	// 控制台上传有一个独立的认证目标和审计操作者
	database.E.ID(fixture.ordinary.ID).Get(fixture.ordinary)
	adminAvatar := data.StrConcat("/api/v1/admin/users/", fixture.ordinary.UID, "/avatar?expected_updated_at=", neturl.QueryEscape(
		fixture.ordinary.UpdatedAt.Format(time.RFC3339Nano),
	))
	fixture.call("POST", adminAvatar, fixture.input.Bytes(), true, "", fixture.otherRaw, "", 401)
	fixture.call("POST", adminAvatar, fixture.input.Bytes(), true, "bad-csrf", fixture.accountRaw, fixture.adminRaw, 403)
	oldAuthTime := fixture.admin.AuthTime
	fixture.admin.AuthTime = time.Now().Add(-time.Hour)
	database.E.ID(fixture.admin.ID).Cols("auth_time").Update(fixture.admin)
	fixture.call("POST", adminAvatar, fixture.input.Bytes(), true, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, 403)
	fixture.admin.AuthTime = oldAuthTime
	database.E.ID(fixture.admin.ID).Cols("auth_time").Update(fixture.admin)
	fixture.call("POST", adminAvatar, []byte("<svg/>"), true, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, 400)
	oversized := httptest.NewRequest("POST", data.StrConcat("http://localhost:8080", adminAvatar), bytes.NewReader(bytes.Repeat([]byte("x"), 5*1024*1024+1)))

	if response, err := fixture.app.Test(oversized); err == nil && response.StatusCode != 413 {
		t.Fatal("oversized image accepted")
	} else if err != nil && !strings.Contains(err.Error(), "body size exceeds") {
		t.Fatal(err)
	}

	fixture.call("POST", adminAvatar, map[string]any{}, false, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, 415)
	fixture.call(
		"POST",
		data.StrConcat("/api/v1/admin/users/", security.UID(), "/avatar"),
		fixture.input.Bytes(),
		true,
		fixture.admin.CSRF,
		fixture.accountRaw,
		fixture.adminRaw,
		404,
	)
	return adminAvatar
}

// verifyConsoleAvatar 验证目标隔离性、审计身份、陈旧写入以及控制台头像的删除情况
func (fixture *connectorFixture) verifyConsoleAvatar() {
	t := fixture.t
	t.Helper()
	adminAvatar := fixture.consoleAvatarPath()
	// 包含超出常规 JSON 大小限制的附加字节以进行路由处理
	consoleResult := fixture.call(
		"POST",
		adminAvatar,
		append(fixture.input.Bytes(), bytes.Repeat([]byte("x"), 70*1024)...),
		true,
		fixture.admin.CSRF,
		fixture.accountRaw,
		fixture.adminRaw,
		200,
	)

	var consoleImage struct {
		Data struct {
			AvatarURL string    `json:"avatar_url"`
			UpdatedAt time.Time `json:"updated_at"`
		}
	}

	if e := json.Unmarshal(consoleResult, &consoleImage); e != nil || consoleImage.Data.AvatarURL == "" || consoleImage.Data.UpdatedAt.IsZero() {
		t.Fatal("missing console avatar", e)
	}

	var targetAfter, actorAfter model.User
	database.E.ID(fixture.ordinary.ID).Get(&targetAfter)
	database.E.ID(fixture.actor.ID).Get(&actorAfter)

	if targetAfter.AvatarURL != consoleImage.Data.AvatarURL || actorAfter.AvatarURL != fixture.uploaded.Data.AvatarURL {
		t.Fatal("avatar target isolation failed")
	}

	auditFound, e := database.E.Where("actor=? AND target=? AND event=?", fixture.actor.UID, fixture.ordinary.UID, "admin.user_avatar_uploaded").Exist(
		new(model.Audit),
	)

	if e != nil || !auditFound {
		t.Fatal("console avatar audit missing", e)
	}

	fixture.ad(
		"PATCH",
		data.StrConcat("/users/", fixture.ordinary.UID),
		map[string]any{"display_name": "Still preserved", "expected_updated_at": consoleImage.Data.UpdatedAt},
		200,
	)

	consoleURL := strings.TrimPrefix(consoleImage.Data.AvatarURL, "http://localhost:8080")
	fixture.call("GET", consoleURL, nil, false, "", "", "", 200)
	fixture.call("POST", adminAvatar, fixture.input.Bytes(), true, fixture.admin.CSRF, fixture.accountRaw, fixture.adminRaw, 409)

	targetAfter = model.User{}
	database.E.ID(fixture.ordinary.ID).Get(&targetAfter)
	fixture.call(
		"DELETE",
		data.StrConcat(
			"/api/v1/admin/users/", fixture.ordinary.UID, "/avatar?expected_updated_at=",
			neturl.QueryEscape(targetAfter.UpdatedAt.Format(time.RFC3339Nano)),
		),
		nil,
		false,
		fixture.admin.CSRF,
		fixture.accountRaw,
		fixture.adminRaw,
		200,
	)

	fixture.call("GET", consoleURL, nil, false, "", "", "", 404)
	// 移除本测试额外创建的已停用资源
	// 后续的存储生命周期断言仍按原有的对象集合核对
	database.E.Where("user_id=?", fixture.ordinary.ID).Delete(new(media.Asset))
}

// verifyStorageLifecycle 通过一次数据库连接，验证禁用存储读取、头像退役以及清理操作
func (fixture *connectorFixture) verifyStorageLifecycle() {
	t := fixture.t
	t.Helper()
	// 不同的活跃连接器不会在禁用的存储中破坏图像
	fixture.ad(
		"PATCH",
		data.StrConcat("/connectors/", fixture.localID),
		map[string]any{"kind": "local", "name": "Local avatars", "revision": 1, "configuration": map[string]any{}, "enabled": false},
		200,
	)

	second := fixture.ad("POST", "/connectors", map[string]any{"kind": "local", "name": "New storage", "configuration": map[string]any{}, "enabled": true}, 200)
	secondID := second["id"].(string)
	fixture.call("GET", fixture.url, nil, false, "", "", "", 200)
	fixture.ad("DELETE", data.StrConcat("/connectors/", fixture.localID), map[string]any{"revision": 2}, 409)
	raw := fixture.call("POST", "/api/v1/account/avatar", fixture.input.Bytes(), true, fixture.account.CSRF, fixture.accountRaw, "", 200)
	_ = json.Unmarshal(raw, &fixture.uploaded)
	fixture.call("GET", fixture.url, nil, false, "", "", "", 404)
	newURL := strings.TrimPrefix(fixture.uploaded.Data.AvatarURL, "http://localhost:8080")

	// 个人资料保存必须包含头像，除非提供了头像字段
	fixture.call("PATCH", "/api/v1/account/profile", map[string]any{"display_name": "Profile edit"}, false, fixture.account.CSRF, fixture.accountRaw, "", 200)
	fixture.call("GET", newURL, nil, false, "", "", "", 200)
	fixture.call("DELETE", "/api/v1/account/avatar", nil, false, fixture.account.CSRF, fixture.accountRaw, "", 200)
	fixture.call("GET", newURL, nil, false, "", "", "", 404)
	rows := []media.Asset{}

	if e := database.E.Where("connector_id IN (?,?)", fixture.localID, secondID).Find(&rows); e != nil || len(rows) != 2 {
		t.Fatal("durable cleanup records missing", e)
	}

	if _, e := database.E.Exec("UPDATE media_assets SET retired_at=now()-interval '1 hour' WHERE connector_id IN (?,?)", fixture.localID, secondID); e != nil {
		t.Fatal(e)
	}

	maxOpen := database.E.DB().Stats().MaxOpenConnections
	database.E.SetMaxOpenConns(1)
	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 5*time.Second)
	cleanupErr := media.Cleanup(cleanupCtx)
	cancelCleanup()
	database.E.SetMaxOpenConns(maxOpen)

	if cleanupErr != nil {
		t.Fatal(cleanupErr)
	}

	for _, a := range rows {
		if _, e := os.Stat(filepath.Join(fixture.directory, a.ObjectKey)); !os.IsNotExist(e) {
			t.Fatal("retired object was not removed")
		}
	}

	fixture.ad("DELETE", data.StrConcat("/connectors/", fixture.localID), map[string]any{"revision": 2}, 200)
	fixture.ad(
		"PATCH",
		data.StrConcat("/connectors/", secondID),
		map[string]any{"kind": "local", "name": "New storage", "revision": 1, "configuration": map[string]any{}, "enabled": false},
		200,
	)
	fixture.ad("DELETE", data.StrConcat("/connectors/", secondID), map[string]any{"revision": 2}, 200)
}

// verifyCAPTCHA 检查连接器选择，仅公开公共的 CAPTCHA 配置
func (fixture *connectorFixture) verifyCAPTCHA() {
	t := fixture.t
	t.Helper()
	// 仅通过连接器启用 CAPTCHA，且 bootstrap 阶段仅允许使用公共值
	gt := fixture.ad(
		"POST",
		"/connectors",
		map[string]any{
			"kind":          "geetest",
			"name":          "GeeTest test",
			"configuration": map[string]any{"captcha_id": "0123456789abcdef0123456789abcdef"},
			"secrets":       map[string]string{"captcha_key": "private-geetest-key"},
			"enabled":       true,
		},
		200,
	)
	gtID := gt["id"].(string)
	public := fixture.call("GET", "/api/v1/public/config", nil, false, "", "", "", 200)

	if !bytes.Contains(
		public,
		[]byte(`"provider":"geetest"`),
	) || bytes.Contains(public, []byte("private-geetest-key")) || bytes.Contains(public, []byte("captcha_enabled")) {
		t.Fatal("invalid public CAPTCHA contract")
	}

	fixture.call("POST", "/api/v1/auth/login", map[string]any{"identifier": "missing@example.test", "password": "test-password"}, false, "", "", "", 400)
	fixture.ad(
		"POST",
		"/connectors",
		map[string]any{
			"kind":          "turnstile",
			"name":          "Conflict",
			"configuration": map[string]any{"site_key": "public"},
			"secrets":       map[string]string{"secret_key": "secret"},
			"enabled":       true,
		},
		409,
	)
	fixture.ad(
		"PATCH",
		data.StrConcat("/connectors/", gtID),
		map[string]any{"kind": "geetest", "name": "GeeTest test", "revision": 1, "configuration": gt["configuration"], "enabled": false},
		200,
	)
	fixture.ad("DELETE", data.StrConcat("/connectors/", gtID), map[string]any{"revision": 2}, 200)
}
