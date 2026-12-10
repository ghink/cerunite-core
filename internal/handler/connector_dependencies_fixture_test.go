package handler

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// connectorDependencyFixture 保留一个真实的控制台会话和一个已配置的提供方
type connectorDependencyFixture struct {
	t                *testing.T
	console          *adminUserFixture
	id, kind, locale string
	input            map[string]any
}

// newConnectorDependencyFixture 创建一个有效的提供方，但不分配投递路线
func newConnectorDependencyFixture(t *testing.T, kind string) *connectorDependencyFixture {
	t.Helper()
	base := newBoundaryFixture(t)
	f := &connectorDependencyFixture{t: t, console: newAdminUserFixture(t, base.app), kind: kind, locale: "en"}
	configuration := map[string]any{}
	secrets := map[string]string{}

	if kind == "smtp" {
		configuration = map[string]any{"host": "mail.example.test", "port": 587, "tls": "starttls", "from": "sender@example.test"}
		secrets["password"] = "dependency-private-password"
	}

	if kind == "sms" {
		configuration["endpoint"] = "https://sms.example.test/receive"
		secrets["signing_secret"] = "dependency-private-signing-key"
	}

	f.input = map[string]any{"kind": kind, "name": "Dependency fixture", "enabled": true, "configuration": configuration, "secrets": secrets}
	created := f.console.call("POST", "/connectors", f.input, 200)
	f.id = created["id"].(string)
	f.input["revision"] = int64(1)
	delete(f.input, "secrets")
	return f
}

// request 验证真实的控制台响应，并保留其公开的错误信息
func (f *connectorDependencyFixture) request(method string, input any, status int) map[string]any {
	f.t.Helper()
	raw, err := json.Marshal(input)

	if err != nil {
		f.t.Fatal(err)
	}

	// 验证与控制台编辑器相同的浏览器受众和 CSRF 凭证
	request := httptest.NewRequest(method, data.StrConcat("http://localhost:8080/api/v1/admin/connectors/", f.id), bytes.NewReader(raw))
	request.Header.Set("Origin", "http://localhost:3000")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Cerunite-Client", "web")
	request.Header.Set("X-CSRF-Token", f.console.actorSession.CSRF)
	request.Header.Set("Accept-Language", f.locale)
	request.AddCookie(&http.Cookie{Name: "cerunite-account", Value: f.console.accountRaw})
	request.AddCookie(&http.Cookie{Name: "cerunite-admin", Value: f.console.adminRaw})
	response, err := f.console.app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})

	if err != nil {
		f.t.Fatal(err)
	}

	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)

	if err != nil {
		f.t.Fatal(err)
	}

	if response.StatusCode != status {
		f.t.Fatalf("connector %s returned %d, wanted %d: %s", method, response.StatusCode, status, body)
	}

	if strings.Contains(string(body), "dependency-private") {
		f.t.Fatal("connector failure exposed credentials")
	}

	var envelope map[string]any

	if err := json.Unmarshal(body, &envelope); err != nil {
		f.t.Fatal(err)
	}

	return envelope
}

// settings 通过真实的控制台路由应用一个具有版本意识的策略补丁
func (f *connectorDependencyFixture) settings(patch map[string]any) {
	f.t.Helper()
	current := f.console.call("GET", "/settings", nil, 200)
	patch["expected_revision"] = current["revision"]
	f.console.call("PATCH", "/settings", patch, 200)
}

// record 读取不打印密封凭据的持久提供方
func (f *connectorDependencyFixture) record() connector.Record {
	f.t.Helper()
	var record connector.Record
	found, err := database.E.ID(f.id).Get(&record)

	if err != nil || !found {
		f.t.Fatal("connector fixture missing", err)
	}

	return record
}

// auditCount 仅统计该提供方的成功连接器变更次数
func (f *connectorDependencyFixture) auditCount() int64 {
	f.t.Helper()
	var count int64
	_, err := database.E.SQL("SELECT count(*) FROM audits WHERE target=? AND event IN ('admin.connector_saved','admin.connector_deleted')", f.id).Get(&count)

	if err != nil {
		f.t.Fatal(err)
	}

	return count
}

// assertRejected 验证配置和审计历史的公开引用以及原子性保存
func (f *connectorDependencyFixture) assertRejected(method, source, resource, field string) {
	f.t.Helper()
	before, audits := f.record(), f.auditCount()
	input := f.input
	if method == "DELETE" {
		input = f.deletionInput()
	}
	result := f.request(method, input, 409)
	data, ok := result["data"].(map[string]any)

	if !ok || result["error_key"] != "connector_dependency" {
		f.t.Fatal("dependency details missing", result)
	}

	want := map[string]any{"source": source, "resource_id": resource, "field": field}

	if !reflect.DeepEqual(data["dependency"], want) {
		f.t.Fatal("incorrect dependency reference", data)
	}

	if !reflect.DeepEqual(f.record(), before) || f.auditCount() != audits {
		f.t.Fatal("rejected mutation changed durable state")
	}

	message, _ := result["msg"].(string)

	if message == "" || (f.locale == "en" && !strings.Contains(message, "before disabling or deleting")) {
		f.t.Fatal("dependency message is not actionable", message)
	}
}

// deletionInput 提供删除契约所需的连接器版本
func (f *connectorDependencyFixture) deletionInput() map[string]any {
	return map[string]any{"revision": f.input["revision"]}
}

// disableLegacyProvider 在不使用修正的修改路径的情况下，调整之前无效的状态
func (f *connectorDependencyFixture) disableLegacyProvider() {
	f.t.Helper()

	if _, err := database.E.Exec("UPDATE connectors SET enabled=false WHERE id=?", f.id); err != nil {
		f.t.Fatal(err)
	}
}

// removeUnreferencedProvider 在所属引用被清除后，验证普通禁用和删除操作
func (f *connectorDependencyFixture) removeUnreferencedProvider() {
	f.t.Helper()
	f.input["enabled"] = false
	result := f.request("PATCH", f.input, 200)
	f.input["revision"] = result["data"].(map[string]any)["revision"]
	f.request("DELETE", f.deletionInput(), 200)
	found, err := database.E.ID(f.id).Exist(new(connector.Record))

	if err != nil || found {
		f.t.Fatal("unreferenced connector was retained", err)
	}
}
