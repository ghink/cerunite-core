package handler

import (
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// TestConnectorBreachDependency 保护密码策略，并允许移除已被取代的禁用提供方
func TestConnectorBreachDependency(t *testing.T) {
	for _, locale := range []string{"en", "zh-CN"} {
		t.Run(locale, func(t *testing.T) {
			f := newConnectorDependencyFixture(t, "hibp")
			f.locale = locale
			f.settings(map[string]any{"breach_check": true})
			f.input["enabled"] = false
			f.assertRejected("PATCH", "instance", "identity", "breach_check")
			f.disableLegacyProvider()
			f.assertRejected("DELETE", "instance", "identity", "breach_check")

			// 更换提供方可以满足已禁用记录的依赖能力需求
			replacement := f.console.call("POST", "/connectors", map[string]any{
				"kind": "hibp", "name": "Replacement breach provider", "enabled": true, "configuration": map[string]any{},
			}, 200)
			f.request("DELETE", f.deletionInput(), 200)
			f.id = replacement["id"].(string)
			f.assertRejected("PATCH", "instance", "identity", "breach_check")
			f.settings(map[string]any{"breach_check": false})
			f.removeUnreferencedProvider()
		})
	}
}

// TestConnectorMessageDependencies 保护所有已配置的功能，包括禁用的应用程序引用
func TestConnectorMessageDependencies(t *testing.T) {
	for _, source := range []string{"instance", "application"} {
		for _, channel := range []string{"email", "sms"} {
			purposes := []string{"default", "register", "login", "reset", "contact"}

			if source == "instance" {
				purposes = append(purposes, "security")
			}

			if source == "instance" && channel == "email" {
				purposes = append(purposes, "invite")
			}

			for _, purpose := range purposes {
				t.Run(strings.Join([]string{source, channel, purpose}, "/"), func(t *testing.T) {
					kind := "smtp"

					if channel == "sms" {
						kind = "sms"
					}

					f := newConnectorDependencyFixture(t, kind)
					resource, field := "identity", data.StrConcat("message_routes.", channel, ".", purpose)
					routes := map[string]any{channel: map[string]string{purpose: f.id}}

					if source == "instance" {
						f.settings(map[string]any{"message_routes": routes})
					} else {
						client := f.console.call("POST", "/clients", map[string]any{
							"name": "Dependency client", "kind": "public", "redirect_uris": []string{"https://app.example.test/callback"},
							"messaging": map[string]any{"routes": routes}, "disabled": true,
						}, 200)
						resource, field = client["client_id"].(string), data.StrConcat("messaging.routes.", channel, ".", purpose)
					}

					f.input["enabled"] = false
					f.assertRejected("PATCH", source, resource, field)
					f.disableLegacyProvider()
					f.assertRejected("DELETE", source, resource, field)

					// 移除确切的所有者引用可以恢复普通连接器生命周期
					if source == "instance" {
						f.settings(map[string]any{"message_routes": map[string]any{}})
					} else {
						f.console.call("PATCH", data.StrConcat("/clients/", resource), map[string]any{"messaging": map[string]any{}}, 200)
					}

					f.removeUnreferencedProvider()
				})
			}
		}
	}
}

// TestConnectorPolicyDeliveryDependencies 通过有效的默认设置来保护安全通知和过期密码恢复功能
func TestConnectorPolicyDeliveryDependencies(t *testing.T) {
	for _, channel := range []string{"email", "sms"} {
		for _, feature := range []string{"security", "reset"} {
			for _, purpose := range []string{"default", feature} {
				t.Run(strings.Join([]string{channel, feature, purpose}, "/"), func(t *testing.T) {
					kind, setting := "smtp", "security_notifications"

					if channel == "sms" {
						kind, setting = "sms", "security_notifications_sms"
					}

					f := newConnectorDependencyFixture(t, kind)
					patch := map[string]any{"message_routes": map[string]any{channel: map[string]string{purpose: f.id}}}

					if feature == "security" {
						patch[setting] = true
					} else {
						patch["password_max_age_days"] = 30
					}

					f.settings(patch)
					f.input["enabled"] = false
					f.assertRejected("PATCH", "instance", "identity", data.StrConcat("message_routes.", channel, ".", purpose))

					// 在不禁用引用提供方的情况下进行编辑仍然被支持
					f.input["enabled"], f.input["name"] = true, "Renamed provider"
					result := f.request("PATCH", f.input, 200)
					f.input["revision"] = result["data"].(map[string]any)["revision"]
					patch = map[string]any{"message_routes": map[string]any{}, "security_notifications": false,
						"security_notifications_sms": false, "password_max_age_days": 0}
					f.settings(patch)
					f.removeUnreferencedProvider()
				})
			}
		}
	}
}

// TestConnectorDependencyDeletionFailureRetainsAudit 在审计持久化失败的情况下，确保连接器删除是原子性的
func TestConnectorDependencyDeletionFailureRetainsAudit(t *testing.T) {
	f := newConnectorDependencyFixture(t, "hibp")
	f.input["enabled"] = false
	f.request("PATCH", f.input, 200)
	f.input["revision"] = int64(2)
	audits := f.auditCount()

	if _, err := database.E.Exec(data.StrConcat(
		"CREATE FUNCTION reject_connector_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ",
		"IF NEW.event='admin.connector_deleted' THEN RAISE EXCEPTION 'audit fixture unavailable'; END IF; RETURN NEW; END $$",
	)); err != nil {
		t.Fatal(err)
	}

	if _, err := database.E.Exec(
		"CREATE TRIGGER reject_connector_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION reject_connector_audit()",
	); err != nil {
		t.Fatal(err)
	}

	f.request("DELETE", f.deletionInput(), 500)

	if f.record().Enabled || f.auditCount() != audits {
		t.Fatal("failed delete altered connector or audit")
	}

	var saved model.Audit

	if found, err := database.E.Where("target=? AND event='admin.connector_deleted'", f.id).Get(&saved); err != nil || found {
		t.Fatal("failed delete produced a success audit", err)
	}
}
