package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"

	"github.com/gofiber/fiber/v3"
)

// testSignInMethodRetention 验证在没有任何其他操作对账号进行签名的情况下，最后一个通行密钥始终被保留
func testSignInMethodRetention(t *testing.T, app *fiber.App) {
	user, browser := auditSignedInUser(t, app)
	first := signInMethodPasskey(t, user, "First key")

	// 将通行密钥作为进入账号的唯一方式
	if _, err := database.E.Exec("UPDATE users SET password_hash='' WHERE id=?", user.ID); err != nil {
		t.Fatal(err)
	}

	signInCodesUndeliverable(t)

	deleteAuditPasskey(t, browser, first.ID, 409)
	signInMethodCount(t, user, 1)
	signInMethodAudits(t, user, 0)

	// 添加第二个通行密钥后可以删除第一个，账号必须保留最后一个密钥
	second := signInMethodPasskey(t, user, "Second key")
	deleteAuditPasskey(t, browser, first.ID, 200)
	deleteAuditPasskey(t, browser, second.ID, 409)
	signInMethodCount(t, user, 1)

	// 仅凭历史身份无法签署账号
	linked := &identity.AccountIdentity{
		ID: security.Token(), UserID: user.ID, Platform: "wechat", AppID: "wx0123456789abcdef",
		SubjectKind: "openid", SubjectHash: security.Digest(security.Token()),
	}

	if _, err := database.E.Insert(linked); err != nil {
		t.Fatal(err)
	}

	deleteAuditPasskey(t, browser, second.ID, 409)
	client, connection := signInMethodConnection(t, linked)
	deleteAuditPasskey(t, browser, second.ID, 409)
	if _, err := database.E.Exec("UPDATE oidc_clients SET disabled=true WHERE id=?", client); err != nil {
		t.Fatal(err)
	}
	if _, err := database.E.Exec("UPDATE platform_connections SET status='active',authorised_at=now() WHERE id=?", connection); err != nil {
		t.Fatal(err)
	}
	deleteAuditPasskey(t, browser, second.ID, 409)
	if _, err := database.E.Exec("UPDATE oidc_clients SET disabled=false WHERE id=?", client); err != nil {
		t.Fatal(err)
	}
	deleteAuditPasskey(t, browser, second.ID, 200)
	signInMethodCount(t, user, 0)
	signInMethodAudits(t, user, 2)
}

// signInMethodConnection 在断开连接的直接身份下注册经过授权的应用
func signInMethodConnection(t *testing.T, linked *identity.AccountIdentity) (string, string) {
	t.Helper()
	clientID := security.Token()
	const application = `INSERT INTO oidc_clients(id,name,kind,application_type,redirects)
		VALUES(?,'Account sign-in','public','wechat_mini','["https://account.example.test/callback"]')`
	if _, err := database.E.Exec(application, clientID); err != nil {
		t.Fatal(err)
	}

	// 独立于当前权限存储密封连接
	connection := &identity.Connection{ID: security.Token(), Platform: linked.Platform, ClientID: clientID, Name: "Account sign-in",
		AppID: linked.AppID, AccessMode: "direct", Status: "revoked"}
	sealed, err := identity.SealDirect(connection, identity.DirectCredentials{AppSecret: "0123456789abcdef0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	const binding = `INSERT INTO platform_connections(id,platform,component_app_id,client_id,name,app_id,access_mode,status,sealed_credentials)
		VALUES(?,?,'',?,'Account sign-in',?,'direct','revoked',?)`
	if _, err := database.E.Exec(binding, connection.ID, linked.Platform, clientID, linked.AppID, sealed); err != nil {
		t.Fatal(err)
	}

	if _, err := database.E.Exec(`INSERT INTO consents(user_id,client_id,scopes) VALUES(?,?,'["openid"]')`, linked.UserID, clientID); err != nil {
		t.Fatal(err)
	}
	return clientID, connection.ID
}

// signInCodesUndeliverable 关闭测试的消息投递功能，因此登录代码无法到达账号
func signInCodesUndeliverable(t *testing.T) {
	t.Helper()
	var ids []string

	if err := database.E.SQL("UPDATE connectors SET enabled=false WHERE enabled AND capability IN ('email','sms') RETURNING id").Find(&ids); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		for _, id := range ids {
			if _, err := database.E.Exec("UPDATE connectors SET enabled=true WHERE id=?", id); err != nil {
				t.Error(err)
			}
		}
	})
}

// signInMethodPasskey 为测试数据存储一个通行密钥
func signInMethodPasskey(t *testing.T, user *model.User, name string) *model.Credential {
	t.Helper()
	credential := &model.Credential{ID: security.Token(), UserID: user.ID, Name: name, Data: "{}"}

	if _, err := database.E.Insert(credential); err != nil {
		t.Fatal(err)
	}

	return credential
}

// signInMethodCount 验证测试数据账号保存了多少个通行密钥
func signInMethodCount(t *testing.T, user *model.User, want int64) {
	t.Helper()
	count, err := database.E.Where("user_id=?", user.ID).Count(new(model.Credential))

	if err != nil || count != want {
		t.Fatalf("account keeps %d passkeys, expected %d: %v", count, want, err)
	}
}

// signInMethodAudits 验证审计日志中记录的针对测试数据账号的多次通行密钥移除次数
func signInMethodAudits(t *testing.T, user *model.User, want int64) {
	t.Helper()
	var count int64
	err := database.E.DB().QueryRow("SELECT count(*) FROM audits WHERE target=$1 AND event=$2", user.UID, "account.passkey_delete").Scan(&count)

	if err != nil || count != want {
		t.Fatalf("audit log holds %d passkey removals, expected %d: %v", count, want, err)
	}
}
