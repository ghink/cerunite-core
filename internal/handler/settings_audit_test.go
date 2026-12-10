package handler

import (
	"testing"

	"go.gh.ink/toolbox/xfmt"
)

// TestSettingsAuditChanges 区分有效的更改、映射替换、空更新和过时的编辑
func TestSettingsAuditChanges(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	current := console.call("GET", "/settings", nil, 200)
	current = console.call("PATCH", "/settings", map[string]any{"expected_revision": current["revision"],
		"brand_name": "Private configuration value", "brand_name_i18n": map[string]string{"fr": "Cerunite France", "en": "Private initial translation"}}, 200)
	requireAuditFields(t, "admin.settings_updated", "instance", console.actor.UID, []string{"brand_name", "brand_name_i18n"})
	current = console.call("PATCH", "/settings", map[string]any{"expected_revision": current["revision"],
		"brand_name": "Private configuration value", "min_length": 15,
		"brand_name_i18n": map[string]string{"en": "Private initial translation", "fr": "Cerunite France"}}, 200)
	requireAuditFields(t, "admin.settings_updated", "instance", console.actor.UID, []string{"min_length"})
	current = console.call("PATCH", "/settings", map[string]any{"expected_revision": current["revision"],
		"brand_name_i18n": map[string]string{"en": "Private replacement translation"}}, 200)
	requireAuditFields(t, "admin.settings_updated", "instance", console.actor.UID, []string{"brand_name_i18n"})

	stale := current["revision"]
	current = console.call("PATCH", "/settings", map[string]any{"expected_revision": current["revision"]}, 200)
	record := requireAuditFields(t, "admin.settings_updated", "instance", console.actor.UID, []string{})
	detail := console.call("GET", xfmt.Sprintf("/audit/%d", record.ID), nil, 200)
	if fields, ok := detail["details"].(map[string]any)["changed_fields"].([]any); !ok || len(fields) != 0 {
		t.Fatal("audit detail API lost the explicit empty change list")
	}
	count := configurationAuditCount(t, "admin.settings_updated", "instance")
	console.call("PATCH", "/settings", map[string]any{"expected_revision": stale, "min_length": 16}, 409)
	console.call("PATCH", "/settings", map[string]any{"expected_revision": current["revision"], "private_unknown_field": "value"}, 400)

	if configurationAuditCount(t, "admin.settings_updated", "instance") != count {
		t.Fatal("rejected settings edits created success audit records")
	}

	requirePrivateAuditValues(t, "Private configuration value", "Private initial translation", "Private replacement translation", "private_unknown_field")
}

// TestSettingsAuditRollback 在审计拒绝后，保持策略修订和内容不变
func TestSettingsAuditRollback(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	before := console.call("GET", "/settings", nil, 200)
	rejectConfigurationAudit(t, "admin.settings_updated")
	console.call("PATCH", "/settings", map[string]any{"expected_revision": before["revision"], "brand_name": "Uncommitted private brand"}, 500)
	after := console.call("GET", "/settings", nil, 200)

	if before["revision"] != after["revision"] || before["brand_name"] != after["brand_name"] ||
		configurationAuditCount(t, "admin.settings_updated", "instance") != 0 {
		t.Fatal("audit failure committed settings or their revision")
	}
}
