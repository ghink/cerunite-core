package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
)

// TestConnectorAuditChanges 记录语义驱动程序和密钥的更改，无需加密信封的干扰
func TestConnectorAuditChanges(t *testing.T) {
	f := newConnectorDependencyFixture(t, "smtp")
	requireAuditFields(t, "admin.connector_saved", f.id, f.console.actor.UID,
		[]string{"configuration.from", "configuration.host", "configuration.port", "configuration.tls", "enabled", "kind", "name", "secrets.password"})
	f.input["configuration"].(map[string]any)["host"] = "private-mail.example.test"
	f.input["secrets"] = map[string]string{"password": "private-replacement-password"}
	f.request("PATCH", f.input, 200)
	requireAuditFields(t, "admin.connector_saved", f.id, f.console.actor.UID, []string{"configuration.host", "secrets.password"})
	// 重复的凭据可以在不改变审计字段的情况下更改加密和修订
	before := f.record()
	f.input["revision"] = before.Revision
	f.request("PATCH", f.input, 200)
	requireAuditFields(t, "admin.connector_saved", f.id, f.console.actor.UID, []string{})
	after := f.record()

	if after.Revision != before.Revision+1 || after.SealedSecrets == before.SealedSecrets {
		t.Fatal("connector fixture did not exercise a new encrypted envelope")
	}

	f.input["revision"] = after.Revision
	f.input["secrets"] = map[string]string{"password": ""}
	f.request("PATCH", f.input, 200)
	requireAuditFields(t, "admin.connector_saved", f.id, f.console.actor.UID, []string{"secrets.password"})
	f.input["revision"] = f.record().Revision
	f.input["secrets"] = map[string]string{"private_unknown_secret": "private-invalid-value"}
	count := f.auditCount()
	f.request("PATCH", f.input, 400)

	if f.auditCount() != count {
		t.Fatal("invalid credential field created a successful audit")
	}

	delete(f.input, "secrets")
	f.input["enabled"] = false
	f.request("PATCH", f.input, 200)
	requireAuditFields(t, "admin.connector_saved", f.id, f.console.actor.UID, []string{"enabled"})

	if _, err := database.E.Exec("UPDATE connectors SET sealed_secrets='unreadable-test-envelope' WHERE id=?", f.id); err != nil {
		t.Fatal(err)
	}

	var revision int64

	if _, err := database.E.SQL("SELECT revision FROM connectors WHERE id=?", f.id).Get(&revision); err != nil {
		t.Fatal(err)
	}

	f.request("DELETE", map[string]any{"revision": revision}, 200)
	requireAuditFields(t, "admin.connector_deleted", f.id, f.console.actor.UID,
		[]string{"configuration.from", "configuration.host", "configuration.port", "configuration.tls", "enabled", "kind", "name", "secrets"})
	requirePrivateAuditValues(t, "private-mail.example.test", "dependency-private-password", "private-replacement-password",
		"private_unknown_secret", "private-invalid-value", before.SealedSecrets, after.SealedSecrets)
}

// TestConnectorAuditRollback 在审计持久性失败的情况下，保留旧的凭据和版本
func TestConnectorAuditRollback(t *testing.T) {
	f := newConnectorDependencyFixture(t, "smtp")
	before := f.record()
	count := f.auditCount()
	rejectConfigurationAudit(t, "admin.connector_saved")
	f.input["name"] = "Uncommitted connector"
	f.input["secrets"] = map[string]string{"password": "uncommitted-private-password"}
	f.request("PATCH", f.input, 500)
	after := f.record()

	if after.Name != before.Name || after.Revision != before.Revision || after.SealedSecrets != before.SealedSecrets || f.auditCount() != count {
		t.Fatal("failed audit committed connector configuration or credentials")
	}
}
