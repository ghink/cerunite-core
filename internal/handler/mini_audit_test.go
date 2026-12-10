package handler

import (
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/toolbox/data"
)

// TestDirectMiniAuditChanges 区分保留的凭据、替换的凭据和重新激活的凭据
func TestDirectMiniAuditChanges(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	client := console.call("POST", "/clients", map[string]any{"name": "Private direct application", "kind": "public"}, 200)
	id := client["client_id"].(string)
	path := data.StrConcat("/clients/", id, "/mini-programs/direct")
	input := map[string]any{"platform": "wechat", "app_id": "wx0011223344556677", "app_secret": strings.Repeat("a", 32)}
	console.call("POST", path, input, 200)
	stored := directMiniAuditConnection(t, id)
	requireAuditFields(t, "admin.mini_direct_saved", stored.ID, console.actor.UID, []string{"app_id", "app_secret", "name", "platform", "status"})
	input["connection_id"], input["authority_epoch"] = stored.ID, stored.AuthorityEpoch
	delete(input, "app_secret")
	console.call("POST", path, input, 200)
	requireAuditFields(t, "admin.mini_direct_saved", stored.ID, console.actor.UID, []string{})
	after := directMiniAuditConnection(t, id)

	if after.SealedCredentials == stored.SealedCredentials || after.AuthorityEpoch != stored.AuthorityEpoch+1 {
		t.Fatal("unchanged direct credentials did not retain revision and encryption behaviour")
	}

	// 在保留拒绝和回滚语义的情况下，比较真实的凭据变更
	input["authority_epoch"], input["app_secret"] = after.AuthorityEpoch, strings.Repeat("b", 32)
	console.call("POST", path, input, 200)
	requireAuditFields(t, "admin.mini_direct_saved", stored.ID, console.actor.UID, []string{"app_secret"})
	console.call("POST", path, input, 409)
	console.call("POST", data.StrConcat("/mini-programs/", stored.ID, "/disconnect"), nil, 200)
	after = directMiniAuditConnection(t, id)

	input["authority_epoch"] = after.AuthorityEpoch
	console.call("POST", path, input, 200)
	requireAuditFields(t, "admin.mini_direct_saved", stored.ID, console.actor.UID, []string{"app_secret", "status"})
	after = directMiniAuditConnection(t, id)
	rejectConfigurationAudit(t, "admin.mini_direct_saved")
	input["authority_epoch"], input["app_secret"] = after.AuthorityEpoch, strings.Repeat("c", 32)
	console.call("POST", path, input, 500)
	rolledBack := directMiniAuditConnection(t, id)

	if after.AuthorityEpoch != rolledBack.AuthorityEpoch || after.SealedCredentials != rolledBack.SealedCredentials ||
		configurationAuditCount(t, "admin.mini_direct_saved", stored.ID) != 4 {
		t.Fatal("rejected credential change altered authority or committed a success audit")
	}

	requirePrivateAuditValues(t, "wx0011223344556677", "Private direct application", strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32))
}

// directMiniAuditConnection 读取与某个应用绑定的加密凭据组
func directMiniAuditConnection(t *testing.T, clientID string) identity.Connection {
	t.Helper()
	var connection identity.Connection

	if found, err := database.E.Where("client_id=?", clientID).Get(&connection); err != nil || !found {
		t.Fatal("direct connection missing", err)
	}

	return connection
}
