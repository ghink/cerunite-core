package handler

import (
	"net/url"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// TestConfidentialClientSecretOverlap 使用一个有限的先前密钥进行轮换和续期操作
func TestConfidentialClientSecretOverlap(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	created := console.call("POST", "/clients", map[string]any{
		"name": "Rotating client", "kind": "confidential", "redirect_uris": base.client.Redirects,
		"name_i18n": base.client.NameI18n, "branding": base.client.Branding,
	}, 200)
	id := created["client_id"].(string)
	first := created["client_secret"].(string)
	var client model.Client
	if found, err := database.E.ID(id).Get(&client); err != nil || !found {
		t.Fatal("confidential client unavailable", err)
	}
	base.client = client
	version := base.client.DeviceVersion
	base.basicClient, base.basicSecret = id, first
	grant := newBoundaryGrantFixture(base)
	grant.issue(t)

	// 在更换凭据时，保留现有的刷新家族和未兑换的代码
	code := grant.authorise(t)
	second := console.call("POST", data.StrConcat("/clients/", id, "/rotate-secret"), nil, 200)["client_secret"].(string)
	refresh := rotateFixtureRefresh(t, grant, first, grant.refresh, true)
	refresh = rotateFixtureRefresh(t, grant, second, refresh, true)
	grant.values.Set("code", code)
	if status, result := grant.exchange(t, grant.values); status != 200 {
		t.Fatalf("unredeemed authorisation code was invalidated by rotation, status %d error %v", status, result["error"])
	}

	third := console.call("POST", data.StrConcat("/clients/", id, "/rotate-secret"), nil, 200)["client_secret"].(string)
	rotateFixtureRefresh(t, grant, first, refresh, false)
	refresh = rotateFixtureRefresh(t, grant, second, refresh, true)
	var remaining float64
	const window = "SELECT extract(epoch FROM previous_secret_expires_at-clock_timestamp()) FROM oidc_clients WHERE id=$1 AND device_version=$2"
	if err := database.E.DB().QueryRow(window, id, version).Scan(&remaining); err != nil || remaining <= 0 || remaining > 300 {
		t.Fatal("rotation changed grant authority or its five-minute overlap", err)
	}
	if _, err := database.E.Exec("UPDATE oidc_clients SET previous_secret_expires_at=clock_timestamp()-interval '1 second' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	rotateFixtureRefresh(t, grant, second, refresh, false)
	rotateFixtureRefresh(t, grant, third, refresh, true)
	requirePrivateAuditValues(t, first, second, third)

	// 在每次轮换后禁用并重新启用，以防止之前的密钥再次生效
	fourth := console.call("POST", data.StrConcat("/clients/", id, "/rotate-secret"), nil, 200)["client_secret"].(string)
	console.call("PATCH", data.StrConcat("/clients/", id), map[string]any{"disabled": true}, 200)
	console.call("PATCH", data.StrConcat("/clients/", id), map[string]any{"disabled": false}, 200)
	base.basicSecret = fourth
	grant.issue(t)
	rotateFixtureRefresh(t, grant, third, grant.refresh, false)
	rotateFixtureRefresh(t, grant, fourth, grant.refresh, true)
}

// rotateFixtureRefresh 将实时授权与选定的客户端凭据进行交换
func rotateFixtureRefresh(t *testing.T, grant *boundaryGrantFixture, secret, refresh string, allowed bool) string {
	t.Helper()
	grant.parent.basicSecret = secret
	status, result := grant.exchange(t, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	if !allowed {
		if status == 200 || result["error"] != "invalid_client" {
			t.Fatalf("retired confidential credential returned status %d error %v", status, result["error"])
		}
		return ""
	}
	if replacement, ok := result["refresh_token"].(string); status == 200 && ok && replacement != "" {
		return replacement
	}
	t.Fatalf("live confidential credential returned status %d error %v", status, result["error"])
	return ""
}
