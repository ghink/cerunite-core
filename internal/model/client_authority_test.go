package model

import (
	"reflect"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
)

// TestClientAuthorityExcludesPresentation 在授权权限之外保留应用的显示和传输设置
func TestClientAuthorityExcludesPresentation(t *testing.T) {
	before := Client{ID: "application", Kind: "public", Redirects: []string{"https://example.test/two", "https://example.test/one"},
		AllowedScopes: []string{"profile", "openid"}}
	after := before
	after.Name = "Updated display"
	after.NameI18n = content.Text{"en": "Updated name"}
	after.Description = "Updated description"
	after.DescriptionI18n = content.Text{"en": "Updated description"}
	after.Branding = ApplicationBranding{DisplayName: "Updated brand"}
	after.DeviceVersion++
	after.Redirects = []string{"https://example.test/one", "https://example.test/two"}
	after.LogoutRedirects = []string{}
	after.AllowedScopes = []string{"openid", "profile", "openid"}

	if !before.SameGrantAuthority(after) {
		t.Fatal("equivalent authority changed with presentation or set ordering")
	}

	projection := before.GrantAuthority()
	projection.Redirects[0] = "https://changed.test/callback"

	if before.Redirects[0] != "https://example.test/two" {
		t.Fatal("authority projection changed the stored callback slice")
	}

	after.RequireMFA = true

	if before.SameGrantAuthority(after) {
		t.Fatal("authentication policy change retained the previous authority")
	}
}

// TestClientAuthorityFieldClassification 要求每个应用字段都有一个明确的权限决策
func TestClientAuthorityFieldClassification(t *testing.T) {
	authority := map[string]string{
		"ID": "ID", "Kind": "Kind", "ApplicationType": "ApplicationType", "Dynamic": "Dynamic", "Disabled": "Disabled",
		"Redirects": "Redirects", "LogoutRedirects": "LogoutRedirects", "AllowedScopes": "AllowedScopes",
		"AccessTokenSeconds": "AccessTokenSeconds", "IDTokenSeconds": "IDTokenSeconds", "RefreshTokenDays": "RefreshTokenDays",
		"MaxSessionAgeSeconds": "MaxSessionAgeSeconds", "AllowWithoutPKCE": "AllowWithoutPKCE", "RequireMFA": "RequireMFA",
		"AllowDeviceAuthorisation": "AllowDevice", "AllowImpersonation": "AllowImpersonation",
		"FrontchannelLogoutURI": "FrontchannelURI", "FrontchannelLogoutSessionRequired": "FrontchannelSessionRequired",
		"FrontchannelLogoutVersion": "FrontchannelVersion", "BackchannelLogoutURI": "BackchannelURI",
		"BackchannelLogoutSessionRequired": "BackchannelSessionRequired", "LogoutVersion": "BackchannelVersion",
	}
	excluded := map[string]bool{"Name": true, "NameI18n": true, "Description": true, "DescriptionI18n": true,
		"Branding": true, "Messaging": true, "CreatedAt": true, "DeviceVersion": true, "Revision": true,
		"SecretHash": true, "PreviousSecretHash": true, "PreviousSecretExpiresAt": true}
	client := reflect.TypeFor[Client]()
	projection := reflect.TypeFor[ClientAuthority]()

	if client.NumField() != len(authority)+len(excluded) || projection.NumField() != len(authority) {
		t.Fatal("application authority classification is incomplete")
	}

	for field := range client.Fields() {

		if excluded[field.Name] {
			continue
		}

		target, found := projection.FieldByName(authority[field.Name])

		if !found || target.Type != field.Type {
			t.Fatal("application field lacks a matching authority decision", field.Name)
		}
	}
}
