package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
)

// TestMovedConnectorDestinationNeedsItsCredentialAgain 验证存储的密码不会被发送到新的邮件主机
func TestMovedConnectorDestinationNeedsItsCredentialAgain(t *testing.T) {
	f := newConnectorDependencyFixture(t, "smtp")
	before := f.record()
	f.input["configuration"] = map[string]any{"host": "elsewhere.example.test", "port": 587, "tls": "starttls", "from": "sender@example.test"}
	rejected := f.request("PATCH", f.input, 400)

	if rejected["error_code"] != apperrors.ErrConnectorCredentialsRequired.Code() {
		t.Fatal("moved destination was not refused with its own code", rejected["error_code"])
	}

	if after := f.record(); after.Revision != before.Revision || after.SealedSecrets != before.SealedSecrets ||
		connector.String(after.Configuration, "host") != "mail.example.test" {
		t.Fatal("refused destination change altered the connector")
	}

	// 只要凭据与新的目标相匹配，同样的编辑操作就能成功
	f.input["secrets"] = map[string]string{"password": "dependency-private-replacement"}
	f.request("PATCH", f.input, 200)
	secrets, err := f.record().Secrets()

	if err != nil || secrets["password"] != "dependency-private-replacement" || connector.String(f.record().Configuration, "host") != "elsewhere.example.test" {
		t.Fatal("resubmitted credential was not stored with the new destination", err)
	}
}

// TestUnchangedDestinationKeepsStoredCredential 验证普通编辑操作仍然会遗漏凭据
func TestUnchangedDestinationKeepsStoredCredential(t *testing.T) {
	f := newConnectorDependencyFixture(t, "smtp")
	f.input["name"] = "Renamed sender"
	f.request("PATCH", f.input, 200)
	secrets, err := f.record().Secrets()

	if err != nil || secrets["password"] != "dependency-private-password" || f.record().Name != "Renamed sender" {
		t.Fatal("rename lost the stored credential", err)
	}
}

// TestConnectorWithUnreadableCredentialsCanBeRepaired 验证列表仍然有效，并且重新提交后重新密封记录
func TestConnectorWithUnreadableCredentialsCanBeRepaired(t *testing.T) {
	f := newConnectorDependencyFixture(t, "smtp")
	damaged, err := security.Seal("not a credential document")

	if err != nil {
		t.Fatal(err)
	}

	if _, err = database.E.Exec("UPDATE connectors SET sealed_secrets=? WHERE id=?", damaged, f.id); err != nil {
		t.Fatal(err)
	}

	// 在列表中标记损坏的连接器，其他连接器继续正常显示
	listed := f.console.call("GET", "/connectors", nil, 200)
	marked := false

	for _, item := range listed["items"].([]any) {
		entry := item.(map[string]any)

		if entry["id"] == f.id {
			marked = entry["credentials_unavailable"] == true
		}
	}

	if !marked {
		t.Fatal("damaged connector was not marked in the list")
	}

	// 再次提交所需的凭据可以修复记录
	f.input["secrets"] = map[string]string{"password": "dependency-private-repaired"}
	f.request("PATCH", f.input, 200)
	secrets, err := f.record().Secrets()

	if err != nil || secrets["password"] != "dependency-private-repaired" {
		t.Fatal("repaired connector credentials are unreadable", err)
	}
}

// TestUnknownWebhookEventNamesTheRejectedEntry 验证响应，确认不支持的订阅条目
func TestUnknownWebhookEventNamesTheRejectedEntry(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	input := map[string]any{
		"kind": "webhook", "name": "Events", "enabled": true,
		"configuration": map[string]any{"endpoint": "https://hooks.example.test/receive", "events": []string{"auth.login", "auth.*"}},
		"secrets":       map[string]string{"signing_secret": "dependency-private-signing-key"},
	}
	rejected := console.envelope("POST", "/connectors", input, 400)
	data, _ := rejected["data"].(map[string]any)
	detail, _ := data["rejected"].(map[string]any)

	if rejected["error_key"] != "rejected_value" || rejected["error_code"] != apperrors.ErrWebhookEventUnsupported.Code() {
		t.Fatal("unsupported event was refused without its key or code", rejected)
	}

	if detail["field"] != "events" || detail["value"] != "auth.*" {
		t.Fatal("response did not name the rejected entry", detail)
	}
}
