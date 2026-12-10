package handler

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestDynamicRegistrationAdministration 通过已注册的路由检查受限制页面的处理以及受保护的控制台移除操作
func TestDynamicRegistrationAdministration(t *testing.T) {
	base := newBoundaryFixture(t)
	enableMetadataTest(t, true)
	actor := newAdminUserFixture(t, base.app)
	empty := actor.call("GET", "/dynamic-clients", nil, 200)
	if items, ok := empty["items"].([]any); !ok || len(items) != 0 || empty["total"] != float64(0) {
		t.Fatal("empty registry did not return an empty page")
	}
	var first *metadataFixture

	for range 51 {
		fixture := newMetadataFixture(t, base.app, &base.key.PublicKey, "retention")

		if first == nil {
			first = fixture
		}
	}

	page := actor.call("GET", "/dynamic-clients", nil, 200)
	items, ok := page["items"].([]any)

	if !ok || len(items) != 50 || page["total"] != float64(51) || page["page"] != float64(1) {
		t.Fatal("dynamic application list did not return a bounded first page", page)
	}

	page = actor.call("GET", "/dynamic-clients?page=2", nil, 200)
	items, ok = page["items"].([]any)

	if !ok || len(items) != 1 || page["total"] != float64(51) || page["page"] != float64(2) {
		t.Fatal("dynamic application list did not return the remaining page", page)
	}

	// 保留新鲜的注册信息，并在接受过期的未使用条目之前，拒绝未经授权的或过期的条目
	beyond := actor.call("GET", "/dynamic-clients?page=3", nil, 200)
	if items, ok := beyond["items"].([]any); !ok || len(items) != 0 || beyond["total"] != float64(51) {
		t.Fatal("empty window lost the registry total")
	}

	path := data.StrConcat("/dynamic-clients/", first.reference)
	version := map[string]int{"version": 1}
	actor.call("DELETE", path, version, 409)
	metadataTestExec(t, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 hour' WHERE client_id=?", first.id)
	actor.send("DELETE", path, version, "incorrect-csrf", 403)
	actor.call("DELETE", path, map[string]int{"version": 2}, 409)
	actor.call("DELETE", path, map[string]int{"version": 0}, 400)
	metadataTestExec(t, "UPDATE sessions SET auth_time=now()-interval '1 hour' WHERE id=?", actor.actorSession.ID)
	actor.call("DELETE", path, version, 403)
	metadataTestExec(t, "UPDATE sessions SET auth_time=now() WHERE id=?", actor.actorSession.ID)
	actor.call("DELETE", path, version, 200)
	actor.call("DELETE", path, version, 404)
	var count int

	if err := database.E.DB().QueryRow("SELECT count(*) FROM audits WHERE event='admin.dynamic_client_deleted' AND target=$1", first.reference).Scan(
		&count,
	); err != nil || count != 1 {
		t.Fatal("successful registration removal did not commit exactly one audit", count, err)
	}
}

// TestDynamicRegistrationManagement 验证机器权限并进行版本化删除操作，无需使用浏览器凭据
func TestDynamicRegistrationManagement(t *testing.T) {
	base := newBoundaryFixture(t)
	enableMetadataTest(t, true)
	fixture := newMetadataFixture(t, base.app, &base.key.PublicKey, "machine retention")
	metadataTestExec(t, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 hour' WHERE client_id=?", fixture.id)
	credential, token := data.StrConcat("mc_", security.Token()), data.StrConcat("mgt_", security.Token())
	metadataTestExec(t, `INSERT INTO management_credentials(id,name,secret_hash,created_by,expires_at)
		VALUES(?,'Retention fixture',?,'test',now()+interval '1 day')`, credential, security.Digest(security.Token()))
	metadataTestExec(t, `INSERT INTO management_tokens(hash,credential_id,revision,expires_at)
		VALUES(?,?,1,now()+interval '5 minutes')`, security.Digest(token), credential)
	verifyMetadataManagementPages(t, fixture, token)
	call := func(bearer string, version, expected int) {
		body, _ := json.Marshal(map[string]int{"version": version})
		req := httptest.NewRequest("DELETE", data.StrConcat("http://localhost:8080/management/v1/dynamic-clients/", fixture.reference), bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")

		if bearer != "" {
			req.Header.Set("Authorization", data.StrConcat("Bearer ", bearer))
		}

		fixture.send(t, req, expected)
	}
	call("", 1, 401)
	call(token, 2, 409)
	call(token, 1, 200)
	call(token, 1, 404)
}

// verifyMetadataManagementPages 执行机器分页操作，并拒绝不支持的查询权限
func verifyMetadataManagementPages(t *testing.T, fixture *metadataFixture, token string) {
	t.Helper()
	for _, query := range []struct {
		value  string
		status int
	}{
		{"page=2", 200}, {"q=ignored", 400}, {"page=1&page=2", 400},
	} {
		req := httptest.NewRequest("GET", data.StrConcat("http://localhost:8080/management/v1/dynamic-clients?", query.value), nil)
		req.Header.Set("Authorization", data.StrConcat("Bearer ", token))
		_, raw := fixture.send(t, req, query.status)
		if query.status != 200 {
			continue
		}
		data := fixture.decode(t, raw)
		items, ok := data["items"].([]any)
		if !ok || len(items) != 0 || data["page"] != float64(2) || data["total"] != float64(1) {
			t.Fatal("management pagination did not retain its requested page", data)
		}
	}
}
