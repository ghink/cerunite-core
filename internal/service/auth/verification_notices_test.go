package auth

import (
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"go.gh.ink/toolbox/data"
)

// TestVerificationLockRespectsNoticePreferences 在两种投递渠道都被禁用时，保留安全审计记录
func TestVerificationLockRespectsNoticePreferences(t *testing.T) {
	fixture := newVerificationFixture(t)
	execVerification(t, fixture, data.StrConcat(
		"UPDATE instance_settings SET ",
		"value=value||'{\"security_notifications\":false,\"security_notifications_sms\":false}'::jsonb WHERE ",
		"key='identity'",
	))
	fixture.wrong(t)
	fixture.wrong(t)

	if valid, err := fixture.verify(t, "failed"); valid || !errors.Is(err, apperrors.ErrSecondFactorLocked) {
		t.Fatal("notice preferences prevented the lock", err)
	}

	fixture.assertGuard(t, "mfa", 3, true)
	fixture.assertNotices(t, "auth.mfa_locked", 1, 0)
}

// TestSecurityNoticeCatalogueRetainsExistingEvents 验证迁移会员资格以及从事件目录中进行的事务路由处理
func TestSecurityNoticeCatalogueRetainsExistingEvents(t *testing.T) {
	fixture := newVerificationFixture(t)
	var count int

	events := auditevent.SecurityNoticeEvents()
	if err := fixture.engine.DB().QueryRow("SELECT count(*) FROM security_notice_events").Scan(&count); err != nil || count != len(events) {
		t.Fatal("security event catalogue changed its migration membership", count, err)
	}

	for _, event := range events {
		var exists bool
		err := fixture.engine.DB().QueryRow("SELECT EXISTS(SELECT 1 FROM security_notice_events WHERE event=$1)", event).Scan(&exists)

		if err != nil || !exists {
			t.Fatal("missing migrated security notice event", event, err)
		}
	}
	recovery, found := auditevent.Find("auth.recovery_code_used")
	if !found || recovery.Label(i18n.English) != "Recovery code used" || recovery.Label(i18n.Chinese) != "使用恢复码" {
		t.Fatal("recovery code event is missing its localised audit labels")
	}
	if notify.SecurityEventLabel(i18n.English, recovery.Name) != "A recovery code was used for your account" ||
		notify.SecurityEventLabel(i18n.Chinese, recovery.Name) != "你的账号使用了一个恢复码" {
		t.Fatal("recovery code event is missing its localised security notices")
	}

	writeAudit := func() {
		if err := database.TransactSQL(t.Context(), fixture.engine.DB().DB, nil, func(tx database.Transaction) error {
			record := repository.AuditRecord(t.Context(), fixture.user.UID, fixture.user.UID, "fixture.security_event", "")
			return repository.WriteAudit(t.Context(), tx, record)
		}); err != nil {
			t.Fatal(err)
		}
	}
	// 确保审计插入时通知的路由遵循目录会员资格
	execVerification(t, fixture, "INSERT INTO security_notice_events(event) VALUES('fixture.security_event')")
	writeAudit()
	fixture.assertNotices(t, "fixture.security_event", 1, 2)
	execVerification(t, fixture, "DELETE FROM security_notice_events WHERE event='fixture.security_event'")
	writeAudit()
	fixture.assertNotices(t, "fixture.security_event", 2, 2)
}
