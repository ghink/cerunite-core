package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"go.gh.ink/toolbox/data"
)

// TestDynamicApplicationAuditChanges 记录管理边界的有效性和移除情况
func TestDynamicApplicationAuditChanges(t *testing.T) {
	// 在使用已提交的元数据版本时，保留审计归属信息以检测空更新
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			base := newBoundaryFixture(t)
			enableMetadataTest(t, true)
			fixture := newMetadataFixture(t, base.app, &base.key.PublicKey, "audit")
			console := newAdminUserFixture(t, base.app)
			call, actor := console.call, console.actor.UID

			if mode == "machine" {
				machine := newManagementFixture(t, base.app)
				id, secret := machine.create()
				token := machine.issue(id, secret)
				actor = data.StrConcat("machine:", id)
				call = func(method, path string, payload any, status int) map[string]any {
					return machine.api(method, path, payload, token, status).(map[string]any)
				}
			}

			path := data.StrConcat("/dynamic-clients/", fixture.reference)
			call("PATCH", path, map[string]any{"version": 1, "blocked": true}, 200)
			requireAuditFields(t, "admin.dynamic_client_blocked", fixture.reference, actor, []string{"blocked"})
			call("PATCH", path, map[string]any{"version": 2, "blocked": true}, 200)
			requireAuditFields(t, "admin.dynamic_client_blocked", fixture.reference, actor, []string{})
			call("PATCH", path, map[string]any{"version": 1, "blocked": false}, 409)

			// 审计拒绝会保留被阻止的块及其修订版本，直到成功移除
			rejectConfigurationAudit(t, "admin.dynamic_client_unblocked")
			call("PATCH", path, map[string]any{"version": 2, "blocked": false}, 500)
			var blocked bool
			var version int64

			if err := database.E.DB().QueryRow("SELECT blocked,version FROM oidc_client_metadata WHERE id=$1", fixture.reference).Scan(
				&blocked,
				&version,
			); err != nil || !blocked || version != 2 || configurationAuditCount(t, "admin.dynamic_client_unblocked", fixture.reference) != 0 {
				t.Fatal("failed dynamic audit committed a configuration change", err)
			}

			metadataTestExec(t, "DROP TRIGGER reject_configuration_audit ON audits")
			call("PATCH", path, map[string]any{"version": 2, "blocked": false}, 200)
			requireAuditFields(t, "admin.dynamic_client_unblocked", fixture.reference, actor, []string{"blocked"})
			call("DELETE", path, map[string]any{"version": 3}, 200)
			requireAuditFields(t, "admin.dynamic_client_deleted", fixture.reference, actor, []string{"metadata"})
			requirePrivateAuditValues(t, fixture.id, fixture.redirect)
		})
	}
}
