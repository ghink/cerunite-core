package handler

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"go.gh.ink/toolbox/data"
)

// TestAdministratorFactorNotices 通过浏览器和机器管理，以两种语言同时处理所有三种移除事件
func TestAdministratorFactorNotices(t *testing.T) {
	for _, mode := range []string{"browser", "machine"} {
		for _, kind := range []string{"totp", "passkey", "recovery"} {
			for _, locale := range []string{"en", "zh-CN"} {
				t.Run(strings.Join([]string{mode, kind, locale}, "/"), func(t *testing.T) {
					f := newFactorNoticeFixture(t, mode, kind, locale)
					f.remove(200)
					f.assertState(false, 1, 2)
					f.assertSnapshots()
					f.deliver(true, true)
					f.remove(404)
					f.assertState(false, 1, 2)
				})
			}
		}
	}
}

// TestFactorNoticesRespectChannelPreferences 在尊重已启用的投递渠道的同时，保留安全审计记录
func TestFactorNoticesRespectChannelPreferences(t *testing.T) {
	for _, mode := range []string{"browser", "machine"} {
		for _, channels := range []struct {
			name       string
			email, sms bool
			count      int
		}{
			{"disabled", false, false, 0}, {"email", true, false, 1}, {"SMS", false, true, 1},
		} {
			t.Run(data.StrConcat(mode, "/", channels.name), func(t *testing.T) {
				f := newFactorNoticeFixture(t, mode, "recovery", "en")
				f.settings.SecurityNotifications, f.settings.SecurityNotificationsSMS = channels.email, channels.sms
				f.saveSettings()
				f.remove(200)
				f.assertState(false, 1, channels.count)
				f.deliver(channels.email, channels.sms)
			})
		}
	}
}

// TestFactorNoticeFailureRollsBackRemoval 在无法记录事务通知时，保留已注册的验证因素和会话
func TestFactorNoticeFailureRollsBackRemoval(t *testing.T) {
	for _, mode := range []string{"browser", "machine"} {
		for _, kind := range []string{"totp", "passkey", "recovery"} {
			t.Run(data.StrConcat(mode, "/", kind), func(t *testing.T) {
				f := newFactorNoticeFixture(t, mode, kind, "en")
				f.exec(data.StrConcat(
					"CREATE FUNCTION reject_factor_notice() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN ",
					"IF NEW.kind IN ('security','security_sms') THEN RAISE EXCEPTION 'isolated notice failure'; END IF; RETURN NEW; END $$",
				))
				f.exec("CREATE TRIGGER reject_factor_notice BEFORE INSERT ON delivery_jobs FOR EACH ROW EXECUTE FUNCTION reject_factor_notice()")
				f.remove(500)
				f.assertState(true, 0, 0)
				f.exec("DROP TRIGGER reject_factor_notice ON delivery_jobs")
				f.remove(200)
				f.assertState(false, 1, 2)
			})
		}
	}
}

// TestRejectedFactorRemovalDoesNotNotify 保留管理员最后一项验证因素和机器能力边界，避免产生错误通知
func TestRejectedFactorRemovalDoesNotNotify(t *testing.T) {
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			f := newFactorNoticeFixture(t, mode, "passkey", "en")
			f.exec("UPDATE users SET admin=true WHERE id=?", f.target.ID)
			status := 409

			if mode == "machine" {
				status = 403
			}

			f.remove(status)
			f.assertState(true, 0, 0)
		})
	}
}

// assertState 检查凭据移除、会话撤销以及恰好一对事务通知
func (f *factorNoticeFixture) assertState(enrolled bool, audits, notices int) {
	f.t.Helper()
	count := 0

	switch f.kind {
	case "totp":
		count = f.count("SELECT count(*) FROM users WHERE uid=$1 AND totp_secret<>''", f.target.UID)
		if codes := f.count("SELECT count(*) FROM recovery_codes WHERE user_id=$1", f.target.ID); (codes > 0) != enrolled {
			f.t.Fatal("TOTP removal and recovery-code cleanup diverged")
		}
	case "passkey":
		count = f.count("SELECT count(*) FROM credentials WHERE user_id=$1", f.target.ID)
	case "recovery":
		count = f.count("SELECT count(*) FROM recovery_codes WHERE user_id=$1", f.target.ID)
	}

	if (count > 0) != enrolled {
		f.t.Fatal("unexpected persisted factor state")
	}

	sessions := f.count("SELECT count(*) FROM sessions WHERE id=$1", f.session.ID)

	if (sessions > 0) != enrolled {
		f.t.Fatal("factor and session changes did not commit together")
	}

	actualAudits := f.count("SELECT count(*) FROM audits WHERE target=$1 AND event=$2 AND outcome='success'", f.target.UID, f.event())
	actualNotices := f.count(data.StrConcat(
		"SELECT count(*) FROM delivery_jobs j JOIN audits a ON j.event_id='audit-'||a.id::text ",
		"WHERE j.kind IN ('security','security_sms') AND a.target=$1 AND a.event=$2",
	), f.target.UID, f.event())

	if actualAudits != audits || actualNotices != notices {
		f.t.Fatal("missing or duplicated removal transition", actualAudits, actualNotices)
	}
}

// assertSnapshots 验证接收方、语言、品牌和固定的路由，同时不会泄露存储的凭据
func (f *factorNoticeFixture) assertSnapshots() {
	f.t.Helper()
	rows, err := database.E.DB().Query("SELECT kind,payload::text FROM delivery_jobs WHERE kind IN ('security','security_sms')")

	if err != nil {
		f.t.Fatal(err)
	}

	defer rows.Close()

	for rows.Next() {
		var kind, raw string

		if err := rows.Scan(&kind, &raw); err != nil {
			f.t.Fatal(err)
		}

		var payload map[string]any

		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			f.t.Fatal(err)
		}

		if payload["type"] != f.event() || payload["locale"] != f.locale || payload["brand"] != f.settings.BrandName {
			f.t.Fatal("notice lost its saved account language or event")
		}

		if kind == "security" && (payload["email"] != *f.target.Email || payload["connector_id"] != f.mailID) ||
			kind == "security_sms" && (payload["phone"] != *f.target.Phone || payload["connector_id"] != f.smsID) {
			f.t.Fatal("notice targeted a different account or sender")
		}

		f.assertPrivate(raw)
	}

	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
}

// assertPrivate 在排队或传递的通知中拒绝凭据材料和管理员联系数据
func (f *factorNoticeFixture) assertPrivate(value string) {
	f.t.Helper()

	for _, secret := range []string{"private-fixture-totp", "private-fixture-recovery", "private-fixture-passkey",
		*f.console.actor.Email, f.session.ID, f.session.TokenHash, f.session.CSRF} {
		if strings.Contains(value, secret) {
			f.t.Fatal("security notice exposed private credential or administrator data")
		}
	}
}

// deliver 清空已提交的消息队列，并验证本地 SMTP 和 SMS 的接收方及描述信息
func (f *factorNoticeFixture) deliver(email, sms bool) {
	f.t.Helper()

	if err := events.DrainMessages(context.Background()); err != nil {
		f.t.Fatal(err)
	}

	// 在检查意外额外消息之前，先检查已完成的交付情况
	if email {
		select {
		case mail := <-f.mail:
			if !strings.Contains(mail, data.StrConcat("To: ", *f.target.Email)) {
				f.t.Fatal("security mail reached a different account")
			}
			if strings.Contains(mail, f.target.UID) || !factorNoticeTime.MatchString(mail) {
				f.t.Fatal("security mail shows an internal identifier or lacks a readable time with its zone")
			}
			f.assertDescription(mail)
		case <-time.After(time.Second):
			f.t.Fatal("security mail was not delivered")
		}
	}

	if sms {
		select {
		case message := <-f.sms:
			if message.To != *f.target.Phone || message.Locale != f.locale || message.TemplateParameters["brand"] != f.settings.BrandName {
				f.t.Fatal("security SMS lost its recipient, language or brand")
			}
			f.assertDescription(message.TemplateParameters["change"])
		case <-time.After(time.Second):
			f.t.Fatal("security SMS was not delivered")
		}
	}

	select {
	case <-f.mail:
		f.t.Fatal("unexpected extra security email")
	default:
	}

	select {
	case <-f.sms:
		f.t.Fatal("unexpected extra security SMS")
	default:
	}
}

// factorNoticeTime 在安全电子邮件中，将本地化的事件时间与其指定的区域进行匹配
var factorNoticeTime = regexp.MustCompile(data.StrConcat(
	`\d{1,2} [A-Z][a-z]+ \d{4} at \d{2}:\d{2} \(UTC([+-]\d{2}:\d{2})?\)|`,
	`\d{4}年\d{1,2}月\d{1,2}日 \d{2}:\d{2}（UTC([+-]\d{2}:\d{2})?）`,
))

// assertDescription 验证特定渲染的验证因素，但不包含内部事件名称或凭据信息
func (f *factorNoticeFixture) assertDescription(text string) {
	f.t.Helper()
	terms := map[string]string{"totp": "authenticator app and recovery codes", "passkey": "a passkey", "recovery": "your recovery codes"}

	if f.locale == "zh-CN" {
		terms = map[string]string{"totp": "动态口令和恢复码", "passkey": "通行密钥", "recovery": "恢复码"}
	}

	if !strings.Contains(text, terms[f.kind]) || strings.Contains(text, f.event()) {
		f.t.Fatal("notice did not explain the removed factor")
	}

	f.assertPrivate(text)
}

// TestFactorNoticeRetainsRecordedContext 在语言和时间偏好发生变化后，通过原始路由传递已承诺的通知
func TestFactorNoticeRetainsRecordedContext(t *testing.T) {
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			f := newFactorNoticeFixture(t, mode, "totp", "en")
			f.remove(200)
			f.assertSnapshots()
			f.exec(`UPDATE instance_settings SET value=value||'{"security_notifications":false,"security_notifications_sms":false,
    "brand_name":"Later brand","default_locale":"zh-CN","message_routes":{"email":{},"sms":{}}}'::jsonb WHERE key='identity'`)
			f.exec("UPDATE users SET profile=CAST(? AS jsonb) WHERE id=?", `{"locale":"zh-CN"}`, f.target.ID)
			f.deliver(true, true)
			f.assertState(false, 1, 2)
		})
	}
}

// TestAbsentRecoveryRemovalDoesNotNotify 当没有恢复凭据时，保持会话和审计历史记录不变
func TestAbsentRecoveryRemovalDoesNotNotify(t *testing.T) {
	for _, mode := range []string{"browser", "machine"} {
		t.Run(mode, func(t *testing.T) {
			f := newFactorNoticeFixture(t, mode, "recovery", "en")
			f.exec("DELETE FROM recovery_codes WHERE user_id=?", f.target.ID)
			f.remove(404)
			if f.count("SELECT count(*) FROM sessions WHERE id=$1", f.session.ID) != 1 ||
				f.count("SELECT count(*) FROM audits WHERE target=$1 AND event=$2", f.target.UID, f.event()) != 0 ||
				f.count("SELECT count(*) FROM delivery_jobs") != 0 {
				t.Fatal("absent recovery removal changed authority or recorded a false security event")
			}
		})
	}
}
