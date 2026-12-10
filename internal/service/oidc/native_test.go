package oidc

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"github.com/pquerna/otp/totp"
	"go.gh.ink/toolbox/data"
)

// TestNativeIdentityFlow 验证原生身份流程
func TestNativeIdentityFlow(t *testing.T) {
	fixture := newNativeFixture(t)
	t.Run("explicit new account confirmation is required and single use with one database connection", fixture.verifyExplicitCreation)
	t.Run("back and change contact invalidates create confirmation", fixture.verifyContactRestart)
	t.Run("contact registration race does not silently link", fixture.verifyRegistrationRace)
	t.Run("OTP binding replay and payload strictness", fixture.verifyProofReplay)
	t.Run("contact verification resumes after a rolled back association write", fixture.verifyContactRollback)
	t.Run("native linking token exchange returning login and disconnect", fixture.verifyReturningLogin)
	t.Run("one platform identity cannot move accounts", fixture.verifyIdentityOwnership)
	t.Run("MFA and changed account state cannot be bypassed", fixture.verifyChangedMFAState)
	t.Run("cancel expiry and platform code replay", fixture.verifyCancellationAndExpiry)
	t.Run("ready cancellation across request expiry", fixture.verifyCancellationAtExpiry)
	t.Run("ready cancellation retries session cleanup", fixture.verifyCancellationRetry)
	t.Run("concurrent result consumption gives one code", fixture.verifyConcurrentConsumption)
	t.Run("audit rollback covers creation association and consent", fixture.verifyNativeAuditRollback)
	t.Run("one UID can link different AppIDs but confirmations cannot cross requests", fixture.verifyAppIdentityScope)
	t.Run("required MFA and registration policy remain enforced", fixture.verifyNativePolicy)

	t.Run("real native SDK conformance", fixture.verifyNativeSDKs)
}

// verifyExplicitCreation 通过一次连接验证显式账号创建和一次性确认
func (fixture *nativeFixture) verifyExplicitCreation(t *testing.T) {
	fixture.engine.SetMaxOpenConns(1)
	defer fixture.engine.SetMaxOpenConns(12)
	_, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "new")
	address := data.StrConcat(security.UID(), "@new.example.test")
	data := fixture.verify(t, st, client, address)
	if data["step"] != "confirm_create" || data["identifier"] != address || data["account"] != nil {
		t.Fatal(data)
	}
	var count int
	fixture.engine.DB().DB.QueryRow("SELECT count(*) FROM users WHERE email=$1", address).Scan(&count)
	if count != 0 {
		t.Fatal("OTP auto-registered")
	}
	fixture.verifyReadOnlyInspection(t, st, client, data)

	// 在接受的确认之前，拒绝不匹配的确认操作和令牌
	status, res := fixture.interact(t, st, client, "confirm_link", map[string]any{"confirmation_token": data["confirmation_token"]})
	expectNativeStatus(t, status, 400, res)
	status, res = fixture.interact(t, st, client, "confirm_create", map[string]any{"confirmation_token": security.Token()})
	expectNativeStatus(t, status, 400, res)
	status, res = fixture.poll(t, st, client)
	expectNativeStatus(t, status, 200, res)
	if res["status"] != "pending" {
		t.Fatal(res)
	}

	status, res = fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 200, res)
	status, res = fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 400, res)

	u, err := repository.ByIdentifier(context.Background(), address)
	if err != nil || u.PasswordHash != "" || u.RegistrationClientID != client.ID || u.Admin {
		t.Fatal("invalid new account", err)
	}
	status, res = fixture.poll(t, st, client)
	expectNativeStatus(t, status, 200, res)
	status, res = fixture.token(t, res["code"].(string), st, client)
	expectNativeStatus(t, status, 200, res)
	if res["id_token"] == nil {
		t.Fatal("no verified OIDC token")
	}
}

// verifyReadOnlyInspection 验证检查保存的关联和确认是否完好无损
func (fixture *nativeFixture) verifyReadOnlyInspection(
	t *testing.T, st nativeStart, client model.Client, expected map[string]any,
) {
	t.Helper()
	query := "SELECT association FROM native_requests WHERE handle_hash=$1"
	var before, after string
	if err := fixture.engine.DB().DB.QueryRow(query, security.Digest(st.handle)).Scan(&before); err != nil {
		t.Fatal(err)
	}
	status, result := fixture.interact(t, st, client, "inspect", nil)
	expectNativeStatus(t, status, 200, result)
	if result["confirmation_token"] != expected["confirmation_token"] {
		t.Fatal("inspection changed the confirmation")
	}
	if err := fixture.engine.DB().DB.QueryRow(query, security.Digest(st.handle)).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if before == "" || after != before {
		t.Fatal("inspection rewrote stored association")
	}
}

// verifyContactRestart 验证联系人变更是否使之前的创建确认无效
func (fixture *nativeFixture) verifyContactRestart(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "change")
	address := data.StrConcat(security.UID(), "@new.example.test")
	old := fixture.verify(t, st, client, address)
	status, data := fixture.interact(t, st, client, "restart", nil)
	expectNativeStatus(t, status, 200, data)
	if data["step"] != "contact_required" {
		t.Fatal(data)
	}
	status, data = fixture.confirm(t, st, client, old)
	expectNativeStatus(t, status, 400, data)
	data = fixture.verify(t, st, client, *u.Email)
	if data["step"] != "confirm_link" || data["account"].(map[string]any)["uid"] != u.UID {
		t.Fatal(data)
	}
	status, data = fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 200, data)

	var n int
	fixture.engine.DB().DB.QueryRow("SELECT count(*) FROM users WHERE email=$1", address).Scan(&n)
	if n != 0 {
		t.Fatal("abandoned account created")
	}
}

// verifyRegistrationRace 检查并发的账号注册无法默默链接
func (fixture *nativeFixture) verifyRegistrationRace(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "race")
	address := data.StrConcat(security.UID(), "@new.example.test")
	data := fixture.verify(t, st, client, address)
	newUser := &model.User{ID: security.UUID(), UID: security.UID(), Email: &address}
	fixture.insert(t, newUser)
	status, res := fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 409, res)
	linked, _ := fixture.engine.Where("user_id=?", newUser.ID).Count(new(miniIdentity))
	if linked != 0 {
		t.Fatal("race implicitly linked")
	}
	_ = u
}

// verifyContactRollback 在关联更新失败后，重新尝试相同的验证代码
func (fixture *nativeFixture) verifyContactRollback(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	start := fixture.begin(t, client, conn, "contact-rollback")
	status, data := fixture.interact(t, start, client, "send_code", map[string]any{"identifier": *u.Email})
	expectNativeStatus(t, status, 200, data)
	proof := map[string]any{"challenge_id": data["challenge_id"], "code": "123456"}
	fixture.interruptAssociationWrite(t, start, client, "verify_code", proof)
	status, data = fixture.interact(t, start, client, "verify_code", proof)
	expectNativeStatus(t, status, 200, data)
	if data["step"] != "confirm_link" {
		t.Fatal("contact proof did not resume its association", data)
	}
}

// interruptAssociationWrite 在数据库事务可以提交之前，中断了一个准备好的步骤
func (fixture *nativeFixture) interruptAssociationWrite(t *testing.T, start nativeStart, client model.Client, action string, proof map[string]any) {
	t.Helper()
	if _, err := fixture.engine.Exec("ALTER TABLE native_requests ADD CONSTRAINT fixture_hold_association CHECK (false) NOT VALID"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := fixture.engine.Exec("ALTER TABLE native_requests DROP CONSTRAINT fixture_hold_association"); err != nil {
			t.Error(err)
		}
	}()
	status, data := fixture.interact(t, start, client, action, proof)
	if status < 500 {
		t.Fatal("fixture did not interrupt the association write", status, data)
	}
}

// verifyProofReplay 验证 OTP 绑定、重放保护以及严格的原生载荷
func (fixture *nativeFixture) verifyProofReplay(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	a := fixture.begin(t, client, conn, "a")
	b := fixture.begin(t, client, conn, "b")
	status, data := fixture.interact(t, a, client, "send_code", map[string]any{"identifier": *u.Email})
	expectNativeStatus(t, status, 200, data)
	id := data["challenge_id"]
	status, data = fixture.interact(t, b, client, "verify_code", map[string]any{"challenge_id": id, "code": "123456"})
	expectNativeStatus(t, status, 400, data)
	status, data = fixture.interact(t, a, client, "verify_code", map[string]any{"challenge_id": id, "code": "000000"})
	expectNativeStatus(t, status, 400, data)
	if data["error_code"] != "authentication_verification" {
		t.Fatal("a contact typo ended the association", data)
	}

	status, data = fixture.interact(t, a, client, "verify_code", map[string]any{"challenge_id": id, "code": "123456"})
	expectNativeStatus(t, status, 200, data)
	status, data = fixture.interact(t, a, client, "verify_code", map[string]any{"challenge_id": id, "code": "123456"})
	expectNativeStatus(t, status, 400, data)

	wrong := a
	wrong.verifier = security.Token()
	status, data = fixture.interact(t, wrong, client, "inspect", nil)
	expectNativeStatus(t, status, 400, data)
	status, data = fixture.call(t, "/native/v1/interaction", nativeProof(a, client), true)
	expectNativeStatus(t, status, 403, data)
	status, data = fixture.interact(t, a, client, "confirm_create", map[string]any{"password": "nope"})
	expectNativeStatus(t, status, 400, data)
}

// verifyReturningLogin 验证链接登录、令牌交换以及断开连接后的撤销功能
func (fixture *nativeFixture) verifyReturningLogin(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "first")
	fixture.approve(t, st, client, u)
	wrong := st
	wrong.verifier = security.Token()
	status, data := fixture.poll(t, wrong, client)
	expectNativeStatus(t, status, 400, data)
	status, data = fixture.poll(t, st, client)
	expectNativeStatus(t, status, 200, data)
	code := data["code"].(string)
	status, data = fixture.poll(t, st, client)
	expectNativeStatus(t, status, 400, data)
	status, data = fixture.token(t, code, st, client)
	expectNativeStatus(t, status, 200, data)

	// 在断开委托连接之前，请检查已颁发的授权信息
	refresh := data["refresh_token"].(string)
	var tokenID string
	fixture.engine.DB().DB.QueryRow("SELECT id FROM oidc_tokens WHERE subject=$1", u.UID).Scan(&tokenID)
	if _, _, err := S.loadAccess(context.Background(), tokenID, u.UID); err != nil {
		t.Fatal(err)
	}
	again := fixture.begin(t, client, conn, "return")
	if again.result["status"] != "ready" {
		t.Fatal(again.result)
	}
	req, err := S.TokenRequestByRefreshToken(context.Background(), refresh)
	if err != nil {
		t.Fatal(err)
	}

	fixture.engine.Exec("UPDATE platform_connections SET status='revoked',authority_epoch=authority_epoch+1 WHERE id=?", conn.ID)
	status, data = fixture.poll(t, again, client)
	expectNativeStatus(t, status, 400, data)
	if _, _, err = S.loadAccess(context.Background(), tokenID, u.UID); err == nil {
		t.Fatal("access survived disconnect")
	}
	if _, _, _, err = S.CreateAccessAndRefreshTokens(context.Background(), req, refresh); err == nil {
		t.Fatal("refresh survived disconnect")
	}
}

// verifyIdentityOwnership 验证平台身份无法在账号之间转移
func (fixture *nativeFixture) verifyIdentityOwnership(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "owner")
	fixture.approve(t, st, client, u)
	other, _, _, _, _ := fixture.seed(t)
	// 在尝试将平台身份链接到另一个账号之前，必须先移除授权同意
	fixture.engine.Exec("DELETE FROM consents WHERE user_id=? AND client_id=?", u.ID, client.ID)
	st = fixture.begin(t, client, conn, "other")
	data := fixture.verify(t, st, client, *other.Email)
	status, res := fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 409, res)
	linked, _ := fixture.engine.Where("user_id=? AND app_id=?", other.ID, conn.AppID).Count(new(miniIdentity))
	if linked != 0 {
		t.Fatal("identity transferred")
	}
}

// verifyChangedMFAState 在确认之前，先验证多因素认证并检查账号是否被禁用
func (fixture *nativeFixture) verifyChangedMFAState(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	secret := "JBSWY3DPEHPK3PXP"
	sealed, _ := security.Seal(secret)
	u.TOTPSecret = sealed
	fixture.engine.ID(u.ID).Cols("totp_secret").Update(&u)
	st := fixture.begin(t, client, conn, "mfa")
	data := fixture.verify(t, st, client, *u.Email)
	if data["step"] != "mfa_required" || data["confirmation_token"] != nil {
		t.Fatal(data)
	}

	// 在接受的确认之前，拒绝不匹配的确认操作和令牌
	status, res := fixture.interact(t, st, client, "confirm_link", map[string]any{"confirmation_token": security.Token()})
	expectNativeStatus(t, status, 400, res)
	status, res = fixture.interact(t, st, client, "verify_mfa", map[string]any{"code": "invalid-factor"})
	expectNativeStatus(t, status, 400, res)
	if res["error_code"] != "authentication_verification" {
		t.Fatal("a factor typo ended the association", res)
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	fixture.interruptAssociationWrite(t, st, client, "verify_mfa", map[string]any{"code": code})
	status, data = fixture.interact(t, st, client, "verify_mfa", map[string]any{"code": code})
	expectNativeStatus(t, status, 200, data)
	fixture.engine.Exec("UPDATE users SET disabled=true WHERE id=?", u.ID)
	status, res = fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 400, res)
}

// verifyCancellationAndExpiry 验证取消、到期以及平台代码的重放
func (fixture *nativeFixture) verifyCancellationAndExpiry(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "cancel")
	data := fixture.verify(t, st, client, *u.Email)
	status, res := fixture.call(t, "/native/v1/cancel", nativeProof(st, client), false)
	expectNativeStatus(t, status, 200, res)
	status, res = fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 400, res)
	status, res = fixture.poll(t, st, client)
	expectNativeStatus(t, status, 200, res)
	if res["status"] != "denied" {
		t.Fatal(res)
	}
	status, res = fixture.call(t, "/native/v1/login", st.body, false)
	expectNativeStatus(t, status, 400, res)
	st = fixture.begin(t, client, conn, "expire")
	fixture.engine.Exec("UPDATE native_requests SET expires_at=now()-interval '1 second' WHERE handle_hash=?", security.Digest(st.handle))
	status, res = fixture.interact(t, st, client, "send_code", map[string]any{"identifier": *u.Email})
	expectNativeStatus(t, status, 400, res)
}

// verifyConcurrentConsumption 验证并发结果消费者只接收到一个代码
func (fixture *nativeFixture) verifyConcurrentConsumption(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "concurrent")
	fixture.approve(t, st, client, u)
	var wg sync.WaitGroup
	var success atomic.Int32
	for range 2 {
		wg.Go(func() {
			status, _ := fixture.poll(t, st, client)
			if status == 200 {
				success.Add(1)
			}
		})
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("result replay", success.Load())
	}
}

// verifyNativeAuditRollback 在审计拒绝后，检查账号创建和授权同意的撤销
func (fixture *nativeFixture) verifyNativeAuditRollback(t *testing.T) {
	_, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "audit")
	address := data.StrConcat(security.UID(), "@new.example.test")
	data := fixture.verify(t, st, client, address)
	rejectAudit := fmt.Sprint(
		"CREATE FUNCTION reject_native_audit() RETURNS trigger LANGUAGE plpgsql AS $$ ",
		"BEGIN RAISE EXCEPTION 'test audit failure'; END $$; ",
		"CREATE TRIGGER reject_native_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION reject_native_audit()",
	)
	_, err := fixture.engine.Exec(rejectAudit)
	if err != nil {
		t.Fatal(err)
	}
	status, res := fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 500, res)
	fixture.engine.Exec("DROP TRIGGER reject_native_audit ON audits; DROP FUNCTION reject_native_audit()")

	var n int
	fixture.engine.DB().DB.QueryRow("SELECT count(*) FROM users WHERE email=$1", address).Scan(&n)
	if n != 0 {
		t.Fatal("account survived failed audit")
	}
	status, res = fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 200, res)
}

// verifyAppIdentityScope 在不进行跨请求确认的情况下，验证共享账号身份
func (fixture *nativeFixture) verifyAppIdentityScope(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	first := fixture.begin(t, client, conn, "first-app")
	data := fixture.verify(t, first, client, *u.Email)
	_, otherClient, otherConn, _, _ := fixture.seed(t)
	second := fixture.begin(t, otherClient, otherConn, "second-app")
	status, res := fixture.interact(t, second, otherClient, "confirm_link", map[string]any{"confirmation_token": data["confirmation_token"]})
	expectNativeStatus(t, status, 400, res)
	status, res = fixture.confirm(t, first, client, data)
	expectNativeStatus(t, status, 200, res)
	fixture.approve(t, second, otherClient, u)
	count, err := fixture.engine.Where("user_id=?", u.ID).Count(new(miniIdentity))
	if err != nil || count != 2 {
		t.Fatal("AppID identities did not share UID", count, err)
	}
}

// verifyNativePolicy 在确认过程中检查注册情况和所需的多因素认证策略
func (fixture *nativeFixture) verifyNativePolicy(t *testing.T) {
	u, client, conn, _, _ := fixture.seed(t)
	st := fixture.begin(t, client, conn, "registration-disabled")
	address := data.StrConcat(security.UID(), "@new.example.test")
	data := fixture.verify(t, st, client, address)
	insert := `INSERT INTO instance_settings(key,value) VALUES('identity','{"registration":false}') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`
	_, err := fixture.engine.Exec(insert)
	if err != nil {
		t.Fatal(err)
	}
	status, res := fixture.confirm(t, st, client, data)
	expectNativeStatus(t, status, 403, res)

	st = fixture.begin(t, client, conn, "registration-closed")
	status, res = fixture.interact(t, st, client, "send_code", map[string]any{"identifier": address})
	expectNativeStatus(t, status, 200, res)
	status, res = fixture.interact(t, st, client, "verify_code", map[string]any{"challenge_id": res["challenge_id"], "code": "123456"})
	expectNativeStatus(t, status, 403, res)
	if _, err = fixture.engine.Exec("DELETE FROM instance_settings WHERE key='identity'"); err != nil {
		t.Fatal(err)
	}

	fixture.engine.Exec("UPDATE oidc_clients SET require_mfa=true WHERE id=?", client.ID)
	st = fixture.begin(t, client, conn, "required-mfa")
	status, res = fixture.interact(t, st, client, "send_code", map[string]any{"identifier": *u.Email})
	expectNativeStatus(t, status, 200, res)
	status, res = fixture.interact(t, st, client, "verify_code", map[string]any{"challenge_id": res["challenge_id"], "code": "123456"})
	expectNativeStatus(t, status, 403, res)
	linked, _ := fixture.engine.Where("user_id=? AND app_id=?", u.ID, conn.AppID).Count(new(miniIdentity))
	if linked != 0 {
		t.Fatal("required MFA bypassed")
	}
}

// verifyNativeSDKs 运行启用的 Go 和 TypeScript SDK 合规性检查
func (fixture *nativeFixture) verifyNativeSDKs(t *testing.T) {
	for _, kind := range []string{"go", "typescript standalone", "go business backend"} {
		t.Run(kind, func(t *testing.T) {
			executable := testenv.Probe(t, kind == "typescript standalone", "native SDK conformance")
			u, client, conn, _, _ := fixture.seed(t)
			testNativeSDK(t, fixture.app, kind, executable, u, client, conn)
		})
	}
}
