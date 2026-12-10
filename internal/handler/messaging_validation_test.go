package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// TestApplicationMessagingFieldValidation 在嵌套的投递失败情况下，仍保留应用前缀
func TestApplicationMessagingFieldValidation(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	created := console.call("POST", "/clients", map[string]any{"name": "Messaging validation", "kind": "public"}, 200)
	id := created["client_id"].(string)
	cases := append(mailTemplateValidationCases(), smsTemplateValidationCases()...)
	cases = append(cases, fieldValidationCase{name: "reserved-route", field: "routes.email.security", fault: apperrors.ErrFieldChoice,
		payload: map[string]any{"routes": map[string]any{"email": map[string]string{"security": ""}}}})

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			delete(test.payload, "default_locale")
			response := configurationValidationRequest(t, console, "", data.StrConcat("/clients/", id), "en", map[string]any{"messaging": test.payload})
			test.field = data.StrConcat("messaging.", test.field)
			requireFieldValidation(t, response, "en", test)
		})
	}

	if configurationAuditCount(t, "admin.client_updated", id) != 0 {
		t.Fatal("invalid application messaging committed a successful audit")
	}
}

// TestSettingsValidationRoundTrip 在拒绝更改后，仍保留标准化和有效的边界值
func TestSettingsValidationRoundTrip(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	before := console.call("GET", "/settings", nil, 200)
	after := console.call("PATCH", "/settings", map[string]any{
		"expected_revision": before["revision"], "min_length": 96, "min_classes": 4, "lockout_attempts": 100,
		"lockout_minutes": 1440, "lockout_window_minutes": 1440, "brand_name": "  Valid brand  ",
		"allowed_email_domains": []string{" Example.TEST "}, "blocked_email_domains": []string{" Blocked.EXAMPLE "},
	}, 200)

	if after["brand_name"] != "Valid brand" || after["min_length"] != float64(96) ||
		after["allowed_email_domains"].([]any)[0] != "example.test" || after["blocked_email_domains"].([]any)[0] != "blocked.example" ||
		after["revision"] != before["revision"].(float64)+1 {
		t.Fatal("valid settings lost normalisation or boundary values")
	}

	if configurationAuditCount(t, "admin.settings_updated", "instance") != 1 {
		t.Fatal("valid settings did not commit exactly one audit")
	}
}
