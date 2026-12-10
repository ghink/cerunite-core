package auth

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/pquerna/otp/totp"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// verificationFixture 保留一个独立的账号及其仅用于测试的验证因素
type verificationFixture struct {
	engine   *xorm.Engine
	user     *model.User
	secret   string
	recovery string
	password string
}

// newVerificationFixture 准备具有通知通道和较低故障阈值的持久防护机制
func newVerificationFixture(t *testing.T) *verificationFixture {
	t.Helper()
	oldDB, oldCache := database.E, cache.R

	if err := security.Init("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", 2); err != nil {
		t.Fatal(err)
	}

	engine := testutil.PostgreSQL(t)
	database.E = engine
	cache.R = testutil.RateLimitRedis(t, 1, nil)
	t.Cleanup(func() { database.E, cache.R = oldDB, oldCache })
	settings := policy.Defaults()
	settings.LockoutAttempts, settings.LockoutMinutes, settings.LockoutWindowMinutes = 3, 1, 1
	settings.SecurityNotifications, settings.SecurityNotificationsSMS = true, true
	raw, err := json.Marshal(settings)

	if err != nil {
		t.Fatal(err)
	}

	if _, err = engine.Exec("INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb)", string(raw)); err != nil {
		t.Fatal(err)
	}

	// 为测试账号添加两种独立的单次验证因素类型
	fixture := &verificationFixture{engine: engine, secret: "JBSWY3DPEHPK3PXP", recovery: "one-valid-recovery", password: "Original-password-2026!"}
	sealed, err := security.Seal(fixture.secret)

	if err != nil {
		t.Fatal(err)
	}

	hash, err := security.HashPassword(fixture.password)

	if err != nil {
		t.Fatal(err)
	}

	email, phone := "account@example.test", "+14155552671"
	fixture.user = &model.User{
		ID:           security.UUID(),
		UID:          security.UID(),
		Email:        &email,
		Phone:        &phone,
		PasswordHash: hash,
		TOTPSecret:   sealed,
		Profile:      map[string]any{"locale": "en"},
	}

	if _, err = engine.Insert(fixture.user); err != nil {
		t.Fatal(err)
	}

	recovery := &model.RecoveryCode{UserID: fixture.user.ID, Hash: testutil.Must(security.MAC(data.StrConcat(
		"recovery:",
		fixture.user.ID,
		":",
		fixture.recovery,
	)))}

	if _, err = engine.Insert(recovery); err != nil {
		t.Fatal(err)
	}

	return fixture
}

// verify 验证一个验证因素，但不允许在测试诊断中显示凭据文本
func (fixture *verificationFixture) verify(t *testing.T, code string) (bool, error) {
	t.Helper()
	return VerifyMFA(context.Background(), fixture.user, code)
}

// wrong 在锁定阈值之前记录一次未被接受的验证因素尝试
func (fixture *verificationFixture) wrong(t *testing.T) {
	t.Helper()

	if valid, err := fixture.verify(t, "failed"); valid || err != nil {
		t.Fatal("unexpected early verification outcome", valid, err)
	}
}

// totpCode 返回当前测试账号的 TOTP 值，无需打印
func (fixture *verificationFixture) totpCode(t *testing.T) string {
	t.Helper()
	code, err := totp.GenerateCode(fixture.secret, time.Now())

	if err != nil {
		t.Fatal(err)
	}

	return code
}

// assertGuard 检查持久计数和账号范围内的锁定状态
func (fixture *verificationFixture) assertGuard(t *testing.T, purpose string, failures int, locked bool) {
	t.Helper()
	var actual int
	var active bool
	err := fixture.engine.DB().QueryRow(data.StrConcat(
		"SELECT failures,COALESCE(locked_until>clock_timestamp(),false) FROM auth_verification_attempts WHERE ",
		"user_id=$1 AND purpose=$2",
	), fixture.user.ID, purpose).
		Scan(&actual, &active)

	if err != nil || actual != failures || active != locked {
		t.Fatal("unexpected durable verification guard", actual, active, err)
	}
}

// assertNotices 验证一次过渡审计及其配置的电子邮件和短信发件箱条目
func (fixture *verificationFixture) assertNotices(t *testing.T, event string, audits, notices int) {
	t.Helper()
	var auditCount, noticeCount int

	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM audits WHERE target=$1 AND event=$2", fixture.user.UID, event).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}

	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM delivery_jobs WHERE kind IN ('security','security_sms') AND payload->>'type'=$1", event).Scan(
		&noticeCount,
	); err != nil {
		t.Fatal(err)
	}

	if auditCount != audits || noticeCount != notices {
		t.Fatal("lock notice was missing or duplicated", auditCount, noticeCount)
	}
}

// execVerification 只对隔离测试数据执行指定的验证状态变更
func execVerification(t *testing.T, fixture *verificationFixture, query string, args ...any) {
	t.Helper()

	if _, err := fixture.engine.Exec(append([]any{query}, args...)...); err != nil {
		t.Fatal(err)
	}
}
