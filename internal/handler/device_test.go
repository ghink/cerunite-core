package handler

import (
	"crypto/rsa"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// testDeviceAuthorisation 验证签发方的设备协议和浏览器的边界
func testDeviceAuthorisation(t *testing.T, app *fiber.App, key *rsa.PublicKey) {
	enableDeviceTest(t, true)
	defer enableDeviceTest(t, false)
	resetDeviceRate(t)
	defer resetDeviceRate(t)

	for _, name := range []string{
		"complete lifecycle",
		"support source",
		"temporary password",
		"expired temporary password",
		"TOTP pause",
		"expired TOTP pause",
		"single database connection",
		"real Go SDK",

		"capacity",
		"disable while issuing",
		"poll throttling",
		"denial and expiry",
		"protocol boundary",
		"MFA and binding",
		"source logout before redemption",
		"device survives source logout",
		"application epoch",
		"policy epoch",
		"pending epochs",

		"account security",
		"concurrent consumption",
		"audit rollback",
	} {
		t.Run(name, func(t *testing.T) {
			resetDeviceRate(t)
			fixture := newDeviceFixture(t, app, key, name)
			fixture.run(t, name)
		})
	}
}

// run 验证一个待处理的设备请求，并触发其原始场景
func (fixture *deviceFixture) run(t *testing.T, name string) {
	t.Helper()
	d := fixture.begin(t)

	if name == "capacity" {
		fixture.verifyCapacity(t, d)
		return
	}

	if name == "protocol boundary" {
		fixture.verifyProtocolBoundary(t, d)
		return
	}

	if name == "poll throttling" {
		fixture.verifyPollingDelay(t, d)
		return
	}

	// 浏览器交互检查遵循未认证协议的场景
	id := fixture.claim(t, d)
	envelope := fixture.request(t, fixture.webRequest(t, "GET", data.StrConcat("/device/interaction/", id), nil), 200)["data"].(map[string]any)

	if envelope["user_code"] != d["user_code"] || envelope["device"] != true {
		t.Fatal("confirmation omits matching code")
	}

	if name == "real Go SDK" {
		fixture.verifySDK(t)
		return
	}

	if name == "MFA and binding" {
		fixture.verifyMFA(t, id)
		return
	}

	if name == "denial and expiry" {
		fixture.verifyDenialAndExpiry(t, d, id)
		return
	}

	if name == "pending epochs" {
		fixture.verifyPendingEpochs(t, d, id)
		return
	}

	if name == "audit rollback" {
		fixture.verifyAuditRollback(t, d, id)
		return
	}

	if name == "support source" {
		fixture.verifySupportSource(t, d, id)
		return
	}

	fixture.verifyApproved(t, name, d, id)
}

// verifyApproved 检查批准快照和兑换权限
func (fixture *deviceFixture) verifyApproved(t *testing.T, name string, d map[string]any, id string) {
	t.Helper()
	fixture.decide(t, id, true, 200)
	var equal bool
	var approvedAt, sourceAt time.Time

	if err := database.E.DB().QueryRow(data.StrConcat(
		"SELECT d.auth_time=s.auth_time,d.auth_time,s.auth_time FROM oidc_device_authorisations d JOIN sessions s ",
		"ON s.id=d.source_session_id WHERE d.code_hash=$1",
	), security.Digest(d["device_code"].(string))).Scan(&equal, &approvedAt, &sourceAt); err != nil || !equal {
		t.Fatalf("authorisation snapshot time mismatch: %v %s %s", err, approvedAt, sourceAt)
	}

	if name == "source logout before redemption" {
		fixture.verifySourceLogout(t, d)
		return
	}

	fixture.ready(t, d)

	if name == "disable while issuing" {
		fixture.verifyIssuancePolicyRace(t, d)
		return
	}

	if name == "concurrent consumption" {
		fixture.verifyConcurrentConsumption(t, d)
		return
	}

	access, refreshRaw := fixture.verifyTokens(t, d)
	fixture.verifyLifecycle(t, name, d, access, refreshRaw)
}

// verifyTokens 验证签名过的设备声明和特定范围的个人资料
func (fixture *deviceFixture) verifyTokens(t *testing.T, d map[string]any) (string, string) {
	t.Helper()
	tokens := fixture.poll(t, d, 200)
	access := tokens["access_token"].(string)
	refreshRaw := tokens["refresh_token"].(string)
	claims := map[string]any{}
	signed, e := jwt.ParseSigned(tokens["id_token"].(string), []jose.SignatureAlgorithm{jose.RS256})

	if e != nil {
		t.Fatal(e)
	}

	if e = signed.Claims(fixture.key, &claims); e != nil {
		t.Fatal(e)
	}

	if claims["sub"] != fixture.user.UID || claims["iss"] != "http://localhost:8080" || claims["sid"] == nil || claims["nonce"] != nil {
		t.Fatalf("invalid device ID claims: %v", claims)
	}

	if claims["email"] != nil || claims["name"] != nil {
		t.Fatal("device token changed the issuer's UserInfo claim policy")
	}

	if strings.Contains(tokens["id_token"].(string), fixture.user.ID) {
		t.Fatal("internal user ID leaked")
	}

	profile := fixture.userinfo(t, access, 200)

	if profile["email"] != fixture.email || profile["name"] != "Device user" {
		t.Fatal("scoped UserInfo omitted device profile")
	}

	return access, refreshRaw
}

// verifyLifecycle 验证权限变更，更新轮换计划，并处理明确的设备撤销操作
func (fixture *deviceFixture) verifyLifecycle(t *testing.T, name string, d map[string]any, access, refreshRaw string) {
	t.Helper()

	if name == "application epoch" {
		fixture.verifyApplicationEpoch(t, access, refreshRaw)
		return
	}

	if name == "policy epoch" {
		fixture.verifyPolicyEpoch(t, access, refreshRaw)
		return
	}

	if name == "account security" {
		fixture.verifyAccountSecurity(t, access, refreshRaw)
		return
	}

	if name == "device survives source logout" {
		fixture.verifyIndependentSession(t, access, refreshRaw)
		return
	}

	// 在明确撤销设备之前，普通设备的授权会独立进行轮换
	rotated := fixture.refresh(t, refreshRaw, 200)
	fixture.userinfo(t, rotated["access_token"].(string), 200)
	var sessionID string

	if e := database.E.DB().QueryRow("SELECT session_id FROM oidc_device_authorisations WHERE code_hash=$1", security.Digest(d["device_code"].(string))).Scan(
		&sessionID,
	); e != nil {
		t.Fatal(e)
	}

	if sessionID == fixture.source.ID {
		t.Fatal("device reused browser session")
	}

	fixture.request(t, fixture.webRequest(t, "DELETE", data.StrConcat("/account/sessions/", sessionID), nil), 200)
	fixture.userinfo(t, access, 401)
	fixture.userinfo(t, rotated["access_token"].(string), 401)
	fixture.refresh(t, rotated["refresh_token"].(string), 400)
	fixture.ready(t, d)
	assertDeviceError(t, fixture.poll(t, d, 400), "invalid_grant")
}

// verifyCapacity 验证相互竞争的创建请求是否只允许一个最终插槽
func (fixture *deviceFixture) verifyCapacity(t *testing.T, d map[string]any) {
	t.Helper()
	deviceTestExec(t, data.StrConcat(
		"INSERT INTO ",
		"oidc_device_authorisations(id,code_hash,user_code_hash,user_code_sealed,client_id,client_version,",
		"policy_version,scopes,expires_at)\n                SELECT ",
		"?||g::text,?||g::text,?||g::text,'test-only',id,device_version,(SELECT version FROM oidc_device_policy ",
		"WHERE id=1),'[\"openid\"]',now()+interval '10 minutes' FROM oidc_clients CROSS JOIN generate_series(1,98) ",
		"g WHERE id=?",
	), security.Token(), security.Token(), security.Token(), fixture.client.ID)
	// 在收集结果之前先启动所有消费者
	var wg sync.WaitGroup
	statuses := make(chan int, 2)

	for range 2 {
		r := fixture.formRequest(t, "/device_authorization", url.Values{"client_id": {fixture.client.ID}})
		wg.Go(func() {
			res, e := fixture.app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})

			if e != nil {
				statuses <- 0
				return
			}

			res.Body.Close()
			statuses <- res.StatusCode
		})
	}

	wg.Wait()
	close(statuses)
	wins := 0

	for status := range statuses {
		if status == 200 {
			wins++
		} else if status != 429 {
			t.Fatalf("capacity status %d", status)
		}
	}

	if wins != 1 {
		t.Fatalf("capacity admitted %d", wins)
	}
}

// verifyProtocolBoundary 拒绝浏览器权限和格式错误的协议输入
func (fixture *deviceFixture) verifyProtocolBoundary(t *testing.T, d map[string]any) {
	t.Helper()
	v := url.Values{"client_id": {fixture.client.ID}}

	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Origin", "http://localhost:3000") },
		func(r *http.Request) { r.Header.Set("Cookie", "irrelevant=value") },
		func(r *http.Request) { r.URL.RawQuery = data.StrConcat("client_id=", fixture.client.ID) },
		func(r *http.Request) { r.Method = "GET" },
		func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
	} {
		r := fixture.formRequest(t, "/device_authorization", v)
		mutate(r)
		assertDeviceError(t, fixture.request(t, r, 400), "invalid_request")
	}

	r := fixture.formRequest(t, "/device_authorization", v)
	// 在协议边界处拒绝客户端身份验证和格式错误的参数
	r.SetBasicAuth(fixture.client.ID, "secret")
	assertDeviceError(t, fixture.request(t, r, 401), "invalid_client")
	assertDeviceError(
		t,
		fixture.request(t, fixture.formRequest(t, "/device_authorization", url.Values{"client_id": {fixture.client.ID, fixture.client.ID}}), 400),
		"invalid_request",
	)
	assertDeviceError(
		t,
		fixture.request(t, fixture.formRequest(t, "/device_authorization", url.Values{"client_id": {fixture.client.ID}, "scope": {"openid openid"}}), 400),
		"invalid_scope",
	)
	assertDeviceError(
		t,
		fixture.request(t, fixture.formRequest(t, "/device_authorization", url.Values{"client_id": {fixture.client.ID}, "redirect_uri": {"https://evil.test"}}), 400),
		"invalid_request",
	)

	r = fixture.pollRequest(t, d)
	r.URL.RawQuery = data.StrConcat("grant_type=", url.QueryEscape(deviceTestGrant))
	assertDeviceError(t, fixture.request(t, r, 400), "invalid_request")
	fixture.request(t, fixture.webRequest(t, "POST", "/device/claim", map[string]string{"user_code": d["device_code"].(string)}), 400)
	assertDeviceError(
		t,
		fixture.request(
			t,
			fixture.formRequest(
				t,
				"/oauth/token",
				url.Values{"grant_type": {deviceTestGrant}, "client_id": {fixture.client.ID}, "device_code": {d["user_code"].(string)}},
			),
			400,
		),
		"invalid_request",
	)
	deviceTestExec(t, "UPDATE oidc_clients SET allow_device_authorisation=false,device_version=device_version+1 WHERE id=?", fixture.client.ID)
	assertDeviceError(t, fixture.request(t, fixture.formRequest(t, "/device_authorization", v), 400), "unauthorized_client")
}

// verifyPollingDelay 检查响应速度放缓的情况，并在下一次轮询时继续监测
func (fixture *deviceFixture) verifyPollingDelay(t *testing.T, d map[string]any) {
	t.Helper()
	assertDeviceError(t, fixture.poll(t, d, 400), "slow_down")
	var seconds int
	var remaining float64

	// 将存储的截止日期与创建它的数据库时钟进行比较
	if e := database.E.DB().QueryRow(
		"SELECT interval_seconds,EXTRACT(EPOCH FROM next_poll_at-clock_timestamp()) FROM oidc_device_authorisations WHERE code_hash=$1",
		security.Digest(d["device_code"].(string)),
	).Scan(
		&seconds,
		&remaining,
	); e != nil || seconds != 10 || remaining < 9 || remaining > 10 {
		t.Fatalf("slow down clock: interval=%d remaining=%f error=%v", seconds, remaining, e)
	}

	fixture.ready(t, d)
	assertDeviceError(t, fixture.poll(t, d, 400), "authorization_pending")
	assertDeviceError(t, fixture.poll(t, d, 400), "slow_down")
}

// verifySDK 在明确的浏览器授权下运行真正的 Go SDK
func (fixture *deviceFixture) verifySDK(t *testing.T) {
	t.Helper()
	testDeviceSDK(t, fixture.app, fixture.user, fixture.client, func(code string) {
		pending := map[string]any{"user_code": code}
		requestID := fixture.claim(t, pending)
		fixture.decide(t, requestID, true, 200)
	})
}

// verifyMFA 验证浏览器绑定、CSRF 以及当前的多因素认证权限
func (fixture *deviceFixture) verifyMFA(t *testing.T, id string) {
	t.Helper()
	r := fixture.webRequest(t, "GET", data.StrConcat("/device/interaction/", id), nil)
	r.Header.Set("Cookie", data.StrConcat("cerunite-browser=", security.Token()))
	fixture.request(t, r, 400)
	r = fixture.webRequest(t, "POST", data.StrConcat("/device/interaction/", id), map[string]bool{"accept": true})
	r.Header.Del("X-CSRF-Token")
	fixture.request(t, r, 403)
	deviceTestExec(t, "UPDATE oidc_clients SET require_mfa=true,device_version=device_version+1 WHERE id=?", fixture.client.ID)
	// 配置变更会使旧的互动无效，即使只是多因素认证发生了变化
	fixture.decide(t, id, true, 400)
	d := fixture.begin(t)
	id = fixture.claim(t, d)
	deviceTestExec(t, "UPDATE sessions SET authentication=authentication - 'second',mfa=false WHERE id=?", fixture.source.ID)
	fixture.decide(t, id, true, 403)
	deviceTestExec(t, data.StrConcat(
		"UPDATE sessions SET ",
		"authentication=jsonb_set(authentication,'{second}','\"totp\"'),mfa=true,auth_time=now()-interval '11 ",
		"minutes' WHERE id=?",
	), fixture.source.ID)
	fixture.decide(t, id, true, 403)
}

// verifyDenialAndExpiry 验证明确的拒绝请求以及已过期的设备授权
func (fixture *deviceFixture) verifyDenialAndExpiry(t *testing.T, d map[string]any, id string) {
	t.Helper()
	fixture.decide(t, id, false, 200)
	fixture.ready(t, d)
	assertDeviceError(t, fixture.poll(t, d, 400), "access_denied")
	fixture.decide(t, id, true, 400)
	d = fixture.begin(t)
	id = fixture.claim(t, d)
	deviceTestExec(t, "UPDATE oidc_device_authorisations SET expires_at=now()-interval '1 second' WHERE code_hash=?", security.Digest(d["device_code"].(string)))
	fixture.checkExpiredPrompt(t, id)
	deviceTestExec(t, "UPDATE oidc_device_interactions SET expires_at=now()-interval '1 second' WHERE id=?", id)
	fixture.checkExpiredPrompt(t, id)
	assertDeviceError(t, fixture.poll(t, d, 400), "expired_token")
}

// checkExpiredPrompt 检查账号登录表单所看到的公共终端状态
func (fixture *deviceFixture) checkExpiredPrompt(t *testing.T, id string) {
	t.Helper()
	reply := fixture.request(t, fixture.webRequest(t, "GET", data.StrConcat("/device/interaction/", id), nil), 400)
	if reply["error_code"] != "device_authorisation_expired" {
		t.Fatalf("unexpected ended device prompt code %v", reply["error_code"])
	}
}

// verifyPendingEpochs 检查应用程序和实例的变更会使待处理的授权无效
func (fixture *deviceFixture) verifyPendingEpochs(t *testing.T, d map[string]any, id string) {
	t.Helper()
	deviceTestExec(t, "UPDATE oidc_clients SET allow_device_authorisation=false,device_version=device_version+1 WHERE id=?", fixture.client.ID)
	deviceTestExec(t, "UPDATE oidc_clients SET allow_device_authorisation=true,device_version=device_version+1 WHERE id=?", fixture.client.ID)
	fixture.ready(t, d)
	assertDeviceError(t, fixture.poll(t, d, 400), "invalid_grant")
	fixture.decide(t, id, true, 400)
	d = fixture.begin(t)
	id = fixture.claim(t, d)
	enableDeviceTest(t, false)
	enableDeviceTest(t, true)
	fixture.ready(t, d)
	assertDeviceError(t, fixture.poll(t, d, 400), "invalid_grant")
	fixture.decide(t, id, true, 400)
}

// verifyAuditRollback 在审计插入失败时，回滚审批和发放操作
func (fixture *deviceFixture) verifyAuditRollback(t *testing.T, d map[string]any, id string) {
	t.Helper()
	deviceTestExec(t, data.StrConcat(
		"CREATE FUNCTION fail_device_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event IN ",
		"('oidc.device_approved','oidc.device_redeemed') THEN RAISE EXCEPTION 'isolated audit failure'; END IF; ",
		"RETURN NEW; END $$",
	))
	deviceTestExec(t, "CREATE TRIGGER fail_device_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION fail_device_audit()")
	defer deviceTestExec(t, "DROP TRIGGER IF EXISTS fail_device_audit ON audits; DROP FUNCTION IF EXISTS fail_device_audit()")
	fixture.decide(t, id, true, 500)
	var status string

	if e := database.E.DB().QueryRow("SELECT status FROM oidc_device_authorisations WHERE code_hash=$1", security.Digest(d["device_code"].(string))).Scan(
		&status,
	); e != nil || status != "pending" {
		t.Fatal("failed approval persisted")
	}

	deviceTestExec(t, "ALTER TABLE audits DISABLE TRIGGER fail_device_audit")
	fixture.decide(t, id, true, 200)
	deviceTestExec(t, "ALTER TABLE audits ENABLE TRIGGER fail_device_audit")
	fixture.ready(t, d)
	assertDeviceError(t, fixture.poll(t, d, 500), "server_error")
	var count int

	if e := database.E.DB().QueryRow("SELECT count(*) FROM sessions WHERE user_id=$1 AND audience='device'", fixture.user.ID).Scan(
		&count,
	); e != nil || count != 0 {
		t.Fatal("failed issuance left session")
	}

	deviceTestExec(t, "ALTER TABLE audits DISABLE TRIGGER fail_device_audit")
	fixture.ready(t, d)
	fixture.poll(t, d, 200)
}

// verifySupportSource 拒绝临时支持会话，因为设备审批权限不足
func (fixture *deviceFixture) verifySupportSource(t *testing.T, d map[string]any, id string) {
	t.Helper()
	fixture.decide(t, id, true, 403)
}

// verifySourceLogout 在授权会话结束之前拒绝授权请求
func (fixture *deviceFixture) verifySourceLogout(t *testing.T, d map[string]any) {
	t.Helper()
	deviceTestExec(t, "DELETE FROM sessions WHERE id=?", fixture.source.ID)
	fixture.ready(t, d)
	assertDeviceError(t, fixture.poll(t, d, 400), "invalid_grant")
}

// verifyIssuancePolicyRace 在用户锁定状态下，阻止发行时检查策略变更
func (fixture *deviceFixture) verifyIssuancePolicyRace(t *testing.T, d map[string]any) {
	t.Helper()
	lock, err := database.E.DB().DB.Begin()

	if err != nil {
		t.Fatal(err)
	}

	defer lock.Rollback()

	if _, err = lock.Exec("SELECT id FROM users WHERE id=$1 FOR UPDATE", fixture.user.ID); err != nil {
		t.Fatal(err)
	}

	r := fixture.pollRequest(t, d)
	done := make(chan *http.Response, 1)
	go func() { res, _ := fixture.app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second}); done <- res }()
	// 在用户锁定时阻止发布操作，同时观察已保存的轮询时钟
	reached := false
	deadline := time.Now().Add(5 * time.Second)

	for time.Now().Before(deadline) {
		var advanced bool

		if err = database.E.DB().QueryRow(
			"SELECT next_poll_at>clock_timestamp() FROM oidc_device_authorisations WHERE code_hash=$1",
			security.Digest(d["device_code"].(string)),
		).Scan(
			&advanced,
		); err != nil {
			t.Fatal(err)
		}

		if advanced {
			reached = true
			break
		}

		time.Sleep(5 * time.Millisecond)
	}

	if !reached {
		t.Fatal("poll did not reach locked issuance")
	}

	enableDeviceTest(t, false)
	enableDeviceTest(t, true)

	if err = lock.Commit(); err != nil {
		t.Fatal(err)
	}

	res := <-done

	if res == nil {
		t.Fatal("blocked issuance failed")
	}

	defer res.Body.Close()

	if res.StatusCode != 400 {
		t.Fatalf("policy change escaped issuance: %d", res.StatusCode)
	}

	var count int

	if err = database.E.DB().QueryRow("SELECT count(*) FROM sessions WHERE user_id=$1 AND audience='device'", fixture.user.ID).Scan(
		&count,
	); err != nil || count != 0 {
		t.Fatal("invalidated issuance persisted a device")
	}
}

// verifyConcurrentConsumption 验证竞争性的兑换操作，确保每次只创建一个设备会话
func (fixture *deviceFixture) verifyConcurrentConsumption(t *testing.T, d map[string]any) {
	t.Helper()
	requests := []*http.Request{fixture.pollRequest(t, d), fixture.pollRequest(t, d)}
	// 在收集结果之前先启动所有消费者
	var wg sync.WaitGroup
	statuses := make(chan int, 2)

	for _, r := range requests {
		wg.Go(func() {
			res, e := fixture.app.Test(r, fiber.TestConfig{Timeout: 15 * time.Second})

			if e != nil {
				statuses <- 0
				return
			}

			res.Body.Close()
			statuses <- res.StatusCode
		})
	}

	wg.Wait()
	close(statuses)
	wins := 0

	for status := range statuses {
		if status == 200 {
			wins++
		} else if status != 400 {
			t.Fatalf("unexpected concurrent status %d", status)
		}
	}

	if wins != 1 {
		t.Fatalf("concurrent successes %d", wins)
	}

	var count int

	if e := database.E.DB().QueryRow("SELECT count(*) FROM sessions WHERE user_id=$1 AND audience='device'", fixture.user.ID).Scan(
		&count,
	); e != nil || count != 1 {
		t.Fatal("duplicated device session")
	}
}

// verifyApplicationEpoch 在应用策略发生变化后，撤销设备访问权限并刷新数据
func (fixture *deviceFixture) verifyApplicationEpoch(t *testing.T, access, refreshRaw string) {
	t.Helper()
	deviceTestExec(t, "UPDATE oidc_clients SET allow_device_authorisation=false,device_version=device_version+1 WHERE id=?", fixture.client.ID)
	deviceTestExec(t, "UPDATE oidc_clients SET allow_device_authorisation=true,device_version=device_version+1 WHERE id=?", fixture.client.ID)
	fixture.userinfo(t, access, 401)
	fixture.refresh(t, refreshRaw, 400)
}

// verifyPolicyEpoch 在实例策略发生变化后，撤销设备的访问权限并刷新数据
func (fixture *deviceFixture) verifyPolicyEpoch(t *testing.T, access, refreshRaw string) {
	t.Helper()
	enableDeviceTest(t, false)
	enableDeviceTest(t, true)
	fixture.userinfo(t, access, 401)
	fixture.refresh(t, refreshRaw, 400)
}

// verifyAccountSecurity 当账号需要更改密码时，将撤销设备的访问权限
func (fixture *deviceFixture) verifyAccountSecurity(t *testing.T, access, refreshRaw string) {
	t.Helper()
	deviceTestExec(t, "UPDATE users SET must_change_password=true WHERE id=?", fixture.user.ID)
	fixture.userinfo(t, access, 401)
	fixture.refresh(t, refreshRaw, 400)
}

// verifyIndependentSession 保持颁发的设备权限与其来源浏览器会话无关
func (fixture *deviceFixture) verifyIndependentSession(t *testing.T, access, refreshRaw string) {
	t.Helper()
	deviceTestExec(t, "DELETE FROM sessions WHERE id=?", fixture.source.ID)
	fixture.userinfo(t, access, 200)
	fixture.refresh(t, refreshRaw, 200)
}
