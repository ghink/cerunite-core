package handler

import (
	"slices"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// TestApplicationAuditChanges 保持浏览器和机器字段的更改私密且可归因
func TestApplicationAuditChanges(t *testing.T) {
	// 在两种授权管理边界下，使用相同的资源历史记录
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			base := newBoundaryFixture(t)
			console := newAdminUserFixture(t, base.app)
			call := console.call
			actor, credential := console.actor.UID, ""

			if mode == "machine" {
				machine := newManagementFixture(t, base.app)
				id, secret := machine.create()
				token := machine.issue(id, secret)
				actor, credential = data.StrConcat("machine:", id), id
				call = func(method, path string, payload any, status int) map[string]any {
					return machine.api(method, path, payload, token, status).(map[string]any)
				}
			}

			// 比较有效的更新和无需暴露其提供值的密钥轮换
			created := call("POST", "/clients", map[string]any{"name": "Private application value", "kind": "confidential",
				"redirect_uris": []string{"https://app.example.test/callback"}}, 200)
			id := created["client_id"].(string)
			creation := latestConfigurationAudit(t, "admin.client_created", id)

			if creation.Actor != actor || creation.Details["changed_fields"] == nil {
				t.Fatal("application creation omitted audit changes or ownership")
			}

			path := data.StrConcat("/clients/", id)
			call("PATCH", path, map[string]any{"name": "Private changed application", "post_logout_redirect_uris": []string{"https://app.example.test/logout"}}, 200)
			record := requireAuditFields(t, "admin.client_updated", id, actor, []string{"name", "post_logout_redirect_uris"})

			if credential != "" && (record.Details["credential_id"] != credential || record.Details["credential_type"] != "management") {
				t.Fatal("configuration details replaced machine audit ownership")
			}

			call("PATCH", path, map[string]any{"name": "  Private changed application  "}, 200)
			requireAuditFields(t, "admin.client_updated", id, actor, []string{})
			rotated := call("POST", data.StrConcat(path, "/rotate-secret"), nil, 200)
			requireAuditFields(t, "admin.client_secret_rotated", id, actor, []string{"client_secret"})
			call("DELETE", path, nil, 200)
			removed := latestConfigurationAudit(t, "admin.client_deleted", id)
			fields, _ := removed.Details["changed_fields"].([]any)

			if !slices.Contains(fields, any("name")) || !slices.Contains(fields, any("redirect_uris")) {
				t.Fatal("application deletion omitted removed configuration fields")
			}

			requirePrivateAuditValues(t, "Private application value", "Private changed application", "https://app.example.test/logout",
				created["client_secret"].(string), rotated["client_secret"].(string))
		})
	}
}

// TestApplicationAuditRollback 当其审计字段无法提交时，拒绝该变更
func TestApplicationAuditRollback(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	created := console.call("POST", "/clients", map[string]any{"name": "Initial audit application", "kind": "public"}, 200)
	id := created["client_id"].(string)
	rejectConfigurationAudit(t, "admin.client_updated")
	console.call("PATCH", data.StrConcat("/clients/", id), map[string]any{"name": "Uncommitted application"}, 500)
	var stored model.Client

	if found, err := database.E.ID(id).Get(&stored); err != nil || !found || stored.Name != "Initial audit application" ||
		configurationAuditCount(t, "admin.client_updated", id) != 0 {
		t.Fatal("failed audit committed an application edit", err)
	}
}

// TestApplicationRevisionBoundaries 在浏览器和机器更新时共享一个配置版本
func TestApplicationRevisionBoundaries(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	machine := newManagementFixture(t, base.app)
	id, secret := machine.create()
	token := machine.issue(id, secret)
	created := console.call("POST", "/clients", map[string]any{"name": "Original application", "kind": "confidential",
		"redirect_uris": []string{"https://app.example.test/callback"}}, 200)
	path := data.StrConcat("/clients/", created["client_id"].(string))
	initial := machine.api("GET", path, nil, token, 200).(map[string]any)
	if created["revision"] != float64(0) || initial["revision"] != created["revision"] {
		t.Fatal("application creation and detail returned different initial revisions")
	}

	// 通过机器边界保存一次，并拒绝来自两个调用者的陈旧写入操作
	update := map[string]any{"expected_revision": initial["revision"], "name": "Machine update"}
	saved := machine.api("PATCH", path, update, token, 200).(map[string]any)
	webConflict := console.envelope("PATCH", path, update, 409)
	machineConflict := machine.api("PATCH", path, update, token, 409).(map[string]any)
	if saved["revision"] != float64(1) || webConflict["error_code"] != "application_changed" || machineConflict["error_code"] != webConflict["error_code"] {
		t.Fatal("the boundaries disagreed on the committed revision or conflict code")
	}

	// 在浏览器编辑当前配置时，轮换凭据
	console.call("POST", data.StrConcat(path, "/rotate-secret"), nil, 200)
	current := console.call("PATCH", path, map[string]any{"expected_revision": saved["revision"], "name": "Browser update"}, 200)
	if current["revision"] != float64(2) || current["name"] != "Browser update" {
		t.Fatal("secret rotation interfered with the conditional browser update")
	}
}
