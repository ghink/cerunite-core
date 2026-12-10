package admin

import (
	"encoding/json"
	"reflect"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// TestApplicationViewPreservesPublicFields 在保持私有值隐藏的同时，验证管理员修订和公共字段
func TestApplicationViewPreservesPublicFields(t *testing.T) {
	row := model.Client{
		ID: "cu_view", Name: "Application view", Kind: "confidential", AllowDeviceAuthorisation: true,
		Redirects: []string{"https://app.example.test/callback"}, LogoutRedirects: []string{},
		SecretHash: "current digest", PreviousSecretHash: "overlapping digest", DeviceVersion: 1,
		FrontchannelLogoutVersion: 2, LogoutVersion: 3, Revision: 4,
	}
	expected := marshalApplicationFields(t, row)
	expected["revision"] = json.RawMessage("4")
	if !reflect.DeepEqual(expected, marshalApplicationFields(t, applicationView(row))) {
		t.Fatal("application projection changed the existing JSON fields")
	}
	created := CreatedApplication{ApplicationView: applicationView(row), Secret: "one-time-value"}
	fields := marshalApplicationFields(t, created)
	if len(fields) != len(expected)+1 || string(fields["client_secret"]) != `"one-time-value"` {
		t.Fatal("application creation did not expose exactly one issued credential")
	}
}

// marshalApplicationFields 独立于 JSON 对象键的顺序来捕获字段值
func marshalApplicationFields(t *testing.T, value any) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}
