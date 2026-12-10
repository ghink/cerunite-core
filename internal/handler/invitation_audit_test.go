package handler

import (
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// TestWithdrawnInvitationMail 取消已撤销的消息，并传递其新的实时替换消息
func TestWithdrawnInvitationMail(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	_, inbox := factorNoticeSMTP(t)
	email := data.StrConcat(security.UID(), "@example.test")
	input := map[string]any{"email": email, "display_name": "Invitation fixture"}
	console.call("POST", "/invitations", input, 200)

	// 在投递之前，撤回待处理的邀请并发布其替代方案
	var invitation auth.OneTimeLink
	if found, err := database.E.Where("email=?", email).Get(&invitation); err != nil || !found {
		t.Fatal("fixture invitation missing", err)
	}
	console.call("DELETE", data.StrConcat("/invitations/", invitation.InvitationID), nil, 200)
	console.call("POST", "/invitations", input, 200)
	if err := events.DrainMessages(t.Context()); err != nil {
		t.Fatal(err)
	}
	receiveMail(t, inbox)

	// 检查终端结果，确认两个密封的载荷都已释放
	var cancelled, delivered int
	const query = `SELECT count(*) FILTER(WHERE state='cancelled'
		AND last_result='cancelled'), count(*) FILTER(WHERE state='delivered')
		FROM delivery_jobs WHERE kind='email' AND payload='{}'::jsonb`
	if err := database.E.DB().QueryRow(query).Scan(&cancelled, &delivered); err != nil || cancelled != 1 || delivered != 1 {
		t.Fatal("withdrawn and live invitation outcomes differ", cancelled, delivered, err)
	}
}

// TestInvitationAuditTarget 在保持链接权限私密的同时，识别标准化的接收方
func TestInvitationAuditTarget(t *testing.T) {
	// 保留接收方的身份和事务性投递信息，适用于浏览器和机器操作员
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			base := newBoundaryFixture(t)
			console := newAdminUserFixture(t, base.app)
			testutil.Connector(t, "smtp", map[string]any{"host": "mail.example.test", "port": 587,
				"tls": "starttls", "from": "sender@example.test"}, map[string]string{})
			call := console.call
			actor := console.actor.UID

			if mode == "machine" {
				machine := newManagementFixture(t, base.app)
				id, secret := machine.create()
				token := machine.issue(id, secret)
				actor = data.StrConcat("machine:", id)
				call = func(method, path string, payload any, status int) map[string]any {
					return machine.api(method, path, payload, token, status).(map[string]any)
				}
			}

			// 比较持久的接收方，并在审计失败时回滚后来的替换
			email := data.StrConcat(security.UID(), "@example.test")
			name := strings.Repeat("𠀀", 80)
			call("POST", "/invitations", map[string]any{"email": email, "display_name": data.StrConcat(name, "x")}, 400)
			call("POST", "/invitations", map[string]any{"email": data.StrConcat("  ", email, "  "), "display_name": data.StrConcat(" ", name, " ")}, 200)
			record := latestConfigurationAudit(t, "admin.invitation_sent", data.StrConcat("email:", email))

			if record.Actor != actor || record.RequestID == "" || record.Outcome != "success" {
				t.Fatal("invitation audit lost its actor or request")
			}

			var link auth.OneTimeLink

			if found, err := database.E.Where("email=? AND purpose='invite'", email).Get(&link); err != nil || !found {
				t.Fatal("invitation link was not committed", err)
			}
			if link.InvitationID == "" || record.Details["invitation_id"] != link.InvitationID || link.IssuedBy != actor {
				t.Fatal("invitation issuance could not be associated with its audit")
			}

			if link.DisplayName != name {
				t.Fatal("invitation did not retain the trimmed display name")
			}
			requirePrivateAuditValues(t, name, link.Hash)
			before := invitationQueueCounts(t)
			rejectConfigurationAudit(t, "admin.invitation_sent")
			call("POST", "/invitations", map[string]any{"email": email, "display_name": "Uncommitted invitation"}, 500)
			var retained auth.OneTimeLink

			if found, err := database.E.Where("email=? AND purpose='invite'", email).Get(&retained); err != nil || !found ||
				retained.Hash != link.Hash || before != invitationQueueCounts(t) {
				t.Fatal("audit rejection replaced invitation authority or queued delivery", err)
			}
			if _, err := database.E.Exec("DROP FUNCTION reject_configuration_audit() CASCADE"); err != nil {
				t.Fatal(err)
			}
			verifyInvitationRevocation(t, call, link, actor)
		})
	}
}

// verifyInvitationRevocation 检查待处理的邀请可见性和原子撤销功能
func verifyInvitationRevocation(t *testing.T, call func(string, string, any, int) map[string]any, link auth.OneTimeLink, actor string) {
	t.Helper()
	const inviteList = "/invitations"

	// 在可撤销的邀请旁边添加已过期和已使用的邀请
	const insert = `INSERT INTO one_time_links(hash,purpose,email,invitation_id,created_at,expires_at,used_at) VALUES(?,'invite',?,?,
		now()-interval '2 hours',now()-interval '1 hour',NULL),(?,'invite',?,?,now(),now()+interval '2 hours',now())`
	expired, used := security.UUID(), security.UUID()
	if _, err := database.E.Exec(insert, security.Digest(security.Token()), "expired@example.test", expired,
		security.Digest(security.Token()), "used@example.test", used); err != nil {
		t.Fatal(err)
	}
	listed := call("GET", data.StrConcat(inviteList, "?page=1"), nil, 200)
	items, ok := listed["items"].([]any)

	if !ok || len(items) != 1 || listed["total"] != float64(1) || listed["page"] != float64(1) || listed["page_size"] != float64(25) {
		t.Fatal("pending invitations were not paginated")
	}
	item := items[0].(map[string]any)
	if len(item) != 6 || item["id"] != link.InvitationID || item["email"] != link.Email ||
		item["display_name"] != link.DisplayName || item["issued_by"] != actor || item["created_at"] == nil || item["expires_at"] == nil {
		t.Fatal("pending invitation projection had missing or private fields")
	}
	for _, id := range []string{expired, used, security.UUID()} {
		call("DELETE", data.StrConcat(inviteList, "/", id), nil, 404)
	}
	path := data.StrConcat(inviteList, "/", link.InvitationID)
	rejectConfigurationAudit(t, "admin.invitation_revoked")
	call("DELETE", path, nil, 500)

	if found, err := database.E.ID(link.Hash).Exist(new(auth.OneTimeLink)); err != nil || !found {
		t.Fatal("unsuccessful revocation removed the pending link", err)
	}
	if _, err := database.E.Exec("DROP FUNCTION reject_configuration_audit() CASCADE"); err != nil {
		t.Fatal(err)
	}
	call("DELETE", path, nil, 200)
	call("DELETE", path, nil, 404)
	if record := latestConfigurationAudit(t, "admin.invitation_revoked", link.InvitationID); record.Actor != actor || record.Outcome != "success" {
		t.Fatal("invitation revocation audit lost its identity")
	}
	if found, err := database.E.ID(link.Hash).Exist(new(auth.OneTimeLink)); err != nil || found {
		t.Fatal("revoked invitation remained redeemable", err)
	}
}

// invitationQueueCounts 捕获受一个事务请求影响的邀请和投递行
func invitationQueueCounts(t *testing.T) [3]int64 {
	t.Helper()
	var counts [3]int64
	query := data.StrConcat(
		"SELECT (SELECT count(*) FROM one_time_links WHERE purpose='invite'),",
		"(SELECT count(*) FROM delivery_jobs),(SELECT count(*) FROM audits WHERE event='admin.invitation_sent')",
	)

	if err := database.E.DB().QueryRow(query).Scan(&counts[0], &counts[1], &counts[2]); err != nil {
		t.Fatal(err)
	}

	return counts
}
