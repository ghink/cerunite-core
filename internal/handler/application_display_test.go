package handler

import (
	"testing"

	"go.gh.ink/toolbox/data"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
)

// TestApplicationDisplayPreservesDeviceAuthority 在演示文稿编辑过程中，保留待批准的批准记录和已发布的设备令牌
func TestApplicationDisplayPreservesDeviceAuthority(t *testing.T) {
	base := newBoundaryFixture(t)
	admin := newAdminUserFixture(t, base.app)
	enableDeviceTest(t, true)
	resetDeviceRate(t)
	defer resetDeviceRate(t)
	fixture := newDeviceFixture(t, base.app, &base.key.PublicKey, "display edits")
	pending := fixture.begin(t)
	fixture.decide(t, fixture.claim(t, pending), true, 200)
	admin.call("PATCH", data.StrConcat("/clients/", fixture.client.ID), map[string]any{"name": "Updated display", "description": "Updated description"}, 200)
	fixture.ready(t, pending)
	tokens := fixture.poll(t, pending, 200)
	admin.call("PATCH", data.StrConcat("/clients/", fixture.client.ID), map[string]any{"branding": map[string]any{}, "messaging": map[string]any{}}, 200)
	fixture.userinfo(t, tokens["access_token"].(string), 200)
	fixture.refresh(t, tokens["refresh_token"].(string), 200)
}

// TestApplicationDisplayPreservesDelegation 保留待处理的支持工单和已发布的令牌，用于演示编辑操作
func TestApplicationDisplayPreservesDelegation(t *testing.T) {
	base := newBoundaryFixture(t)
	admin := newAdminUserFixture(t, base.app)
	resetImpersonationRate(t)
	defer resetImpersonationRate(t)
	fixture := newImpersonationFixture(t, base.app, "display edits")
	pending, _ := fixture.mint(t)
	admin.call("PATCH", data.StrConcat("/clients/", fixture.client.ID), map[string]any{"name": "Updated support display"}, 200)
	tokens := fixture.exchange(t, pending, 200)
	admin.call("PATCH", data.StrConcat("/clients/", fixture.client.ID), map[string]any{
		"description": "Updated support description", "branding": map[string]any{}, "messaging": map[string]any{},
	}, 200)
	fixture.userinfo(t, tokens["access_token"].(string), 200)

	// 返回之前的策略不得恢复在中间变更之前颁发的权限
	pending, _ = fixture.mint(t)
	admin.call("PATCH", data.StrConcat("/clients/", fixture.client.ID), map[string]any{"access_token_seconds": fixture.client.AccessTokenSeconds + 1}, 200)
	admin.call("PATCH", data.StrConcat("/clients/", fixture.client.ID), map[string]any{"access_token_seconds": fixture.client.AccessTokenSeconds}, 200)
	fixture.exchange(t, pending, 400)
	fixture.userinfo(t, tokens["access_token"].(string), 401)
}

// TestApplicationDevicePolicyRevisionNeverRewinds 即使在恢复更改后的策略时，也会拒绝批准
func TestApplicationDevicePolicyRevisionNeverRewinds(t *testing.T) {
	base := newBoundaryFixture(t)
	admin := newAdminUserFixture(t, base.app)
	enableDeviceTest(t, true)
	resetDeviceRate(t)
	defer resetDeviceRate(t)
	fixture := newDeviceFixture(t, base.app, &base.key.PublicKey, "restored policy")
	pending := fixture.begin(t)
	fixture.decide(t, fixture.claim(t, pending), true, 200)
	admin.call("PATCH", data.StrConcat("/clients/", fixture.client.ID), map[string]any{"access_token_seconds": fixture.client.AccessTokenSeconds + 1}, 200)
	admin.call("PATCH", data.StrConcat("/clients/", fixture.client.ID), map[string]any{"access_token_seconds": fixture.client.AccessTokenSeconds}, 200)
	fixture.ready(t, pending)
	assertDeviceError(t, fixture.poll(t, pending, 400), "invalid_grant")
	var version int64
	if err := database.E.DB().QueryRow("SELECT device_version FROM oidc_clients WHERE id=$1", fixture.client.ID).Scan(&version); err != nil ||
		version != fixture.client.DeviceVersion+2 {
		t.Fatal("application policy revision did not retain both changes", err)
	}
}
