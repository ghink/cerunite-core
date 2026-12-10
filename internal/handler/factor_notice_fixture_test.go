package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// factorNoticeFixture 拥有真正的管理权限和独立的通知目标
type factorNoticeFixture struct {
	t                                 *testing.T
	console                           *adminUserFixture
	machine                           *managementFixture
	target                            *model.User
	credential                        *model.Credential
	session                           *model.Session
	kind, mode, locale, mailID, smsID string
	mail                              <-chan string
	sms                               <-chan notify.SMS
	settings                          policy.Settings
}

// newFactorNoticeFixture 为一次管理操作准备一个已注册的目标以及两种消息传输方式
func newFactorNoticeFixture(t *testing.T, mode, kind, locale string) *factorNoticeFixture {
	t.Helper()
	base := newBoundaryFixture(t)
	resetImpersonationRate(t)
	t.Cleanup(func() { resetImpersonationRate(t) })
	f := &factorNoticeFixture{t: t, mode: mode, kind: kind, locale: locale}
	f.console = newAdminUserFixture(t, base.app)

	if mode == "machine" {
		f.machine = newManagementFixture(t, base.app)
		f.machine.id, f.machine.secret = f.machine.create()
		f.machine.token = f.machine.issue(f.machine.id, f.machine.secret)
	}

	f.enrolTarget()
	f.configureDelivery()
	return f
}

// enrolTarget 创建一种验证因素和普通会话，但不共享管理员的联系信息
func (f *factorNoticeFixture) enrolTarget() {
	email, phone := "factor-holder@example.test", "+14155552671"
	f.target = &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, Phone: &phone,
		Profile: map[string]any{"locale": f.locale}}

	if f.kind == "totp" {
		f.target.TOTPSecret = "private-fixture-totp"
	}

	f.console.insert(f.target)

	if f.kind == "totp" || f.kind == "recovery" {
		f.console.insert(&model.RecoveryCode{UserID: f.target.ID, Hash: "private-fixture-recovery"})
	}

	if f.kind == "passkey" {
		f.credential = &model.Credential{ID: security.Token(), UserID: f.target.ID, Name: "Fixture key", Data: "private-fixture-passkey"}
		f.console.insert(f.credential)
	}

	f.session = &model.Session{ID: security.Token(), UserID: f.target.ID, TokenHash: security.Digest(security.Token()),
		CSRF: security.Token(), Audience: "account", AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword}}
	f.console.insert(f.session)
}

// configureDelivery 安装回环提供程序，并快照实例的安全路由和模板
func (f *factorNoticeFixture) configureDelivery() {
	t := f.t
	t.Helper()
	mail, inbox := factorNoticeSMTP(t)
	f.mailID, f.mail = mail.ID, inbox
	messages := make(chan notify.SMS, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var message notify.SMS

		if err := json.NewDecoder(r.Body).Decode(&message); err != nil {
			t.Error("invalid notification envelope")
			w.WriteHeader(400)
			return
		}

		messages <- message
		w.WriteHeader(200)
	}))
	t.Cleanup(server.Close)
	sender := testutil.Connector(t, "sms", map[string]any{"endpoint": server.URL}, map[string]string{"signing_secret": "local-notice-signing-key"})
	f.smsID, f.sms = sender.ID, messages
	f.settings = policy.Defaults()
	f.settings.BrandName = "Factor notice fixture"
	f.settings.SecurityNotifications, f.settings.SecurityNotificationsSMS = true, true
	f.settings.MessageRoutes.Email["security"] = f.mailID
	f.settings.MessageRoutes.SMS["security"] = f.smsID

	for _, locale := range []string{"en", "zh-CN"} {
		f.settings.SMSTemplates[locale]["security"] = model.SMSTemplate{ID: "FACTOR_NOTICE", Parameters: map[string]string{"change": "event", "brand": "brand"}}
	}

	f.saveSettings()
}

// saveSettings 不更改已注册账号的设定，持续保留通知偏好设置
func (f *factorNoticeFixture) saveSettings() {
	f.t.Helper()
	raw, err := json.Marshal(f.settings)

	if err != nil {
		f.t.Fatal(err)
	}

	f.exec("INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", string(raw))
}

// exec 只修改用于测试移除验证因素的隔离数据库
func (f *factorNoticeFixture) exec(query string, args ...any) {
	f.t.Helper()

	if _, err := database.E.Exec(append([]any{query}, args...)...); err != nil {
		f.t.Fatal(err)
	}
}

// remove 调用已注册验证因素的真实浏览器或机器路由
func (f *factorNoticeFixture) remove(status int) {
	f.t.Helper()
	path := data.StrConcat("/users/", f.target.UID, "/factors/", f.kind)

	if f.credential != nil {
		path = data.StrConcat(path, "/", f.credential.ID)
	}

	if f.mode == "machine" {
		f.machine.api("DELETE", path, nil, f.machine.token, status)
		return
	}

	f.console.call("DELETE", path, nil, status)
}

// event 标识由删除事务产生的现有审计事件
func (f *factorNoticeFixture) event() string {
	return data.StrConcat("admin.user_", f.kind, "_removed")
}

// count 查询单个孤立账号的转换过程，同时不在诊断信息中包含凭据值
func (f *factorNoticeFixture) count(query string, args ...any) int {
	f.t.Helper()
	var count int

	if err := database.E.DB().QueryRowContext(context.Background(), query, args...).Scan(&count); err != nil {
		f.t.Fatal(err)
	}

	return count
}
