package notify

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
)

// noticeMembership 在安全通知会员列表中，与某个引用的事件名称匹配
var noticeMembership = regexp.MustCompile(`\('([a-z]+\.[a-z0-9_]+)'\)`)

// internalIdentifier 匹配类似审计事件名称的文本
var internalIdentifier = regexp.MustCompile(`[a-z]+\.[a-z0-9]+_[a-z0-9_]+|\b(account|admin|auth)\.[a-z_]+`)

// noticeEvents 读取所有可能触发通知的事件，这些事件来自迁移过程
func noticeEvents(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "infra", "database", "migrations", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatal("migrations are not readable", err)
	}
	events := []string{}

	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for statement := range strings.SplitSeq(string(raw), ";") {
			if !strings.Contains(statement, "INSERT INTO security_notice_events") {
				continue
			}
			for _, match := range noticeMembership.FindAllStringSubmatch(statement, -1) {
				events = append(events, match[1])
			}
		}
	}
	if len(events) < 20 {
		t.Fatal("security notice membership was not found in the migrations", len(events))
	}
	return events
}

// TestEveryNoticeEventHasALocalisedDescription 检查两种语言中目录的覆盖情况
func TestEveryNoticeEventHasALocalisedDescription(t *testing.T) {
	generic := map[string]string{"en": SecurityEventLabel("en", "unknown.event"), "zh-CN": SecurityEventLabel("zh-CN", "unknown.event")}
	events := append(noticeEvents(t), "admin.notification_test", "admin.sms_notification_test")

	for _, event := range events {
		english, chinese := SecurityEventLabel("en", event), SecurityEventLabel("zh-CN", event)
		if english == generic["en"] || chinese == generic["zh-CN"] {
			t.Errorf("notice event %q has no description of its own", event)
		}
		if strings.ContainsFunc(english, func(r rune) bool { return unicode.Is(unicode.Han, r) }) ||
			!strings.ContainsFunc(chinese, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
			t.Errorf("notice event %q is described in the wrong language", event)
		}
		if internalIdentifier.MatchString(english) || internalIdentifier.MatchString(chinese) {
			t.Errorf("notice event %q is described with an internal identifier", event)
		}
	}

	// 检查不在目录中的事件，该事件不会显示其标识符
	for locale, text := range generic {
		if text == "" || strings.Contains(text, "unknown.event") {
			t.Fatal("unknown event exposed its identifier", locale)
		}
	}
}

// TestSecurityNoticesShowNoInternalIdentifiers 检查每个通知事件中的邮件和短信内容
func TestSecurityNoticesShowNoInternalIdentifiers(t *testing.T) {
	at := time.Date(2026, 11, 14, 2, 11, 9, 0, time.UTC)
	zone := NoticeZone("Asia/Shanghai")

	for _, event := range noticeEvents(t) {
		for _, locale := range []string{"en", "zh-CN"} {
			subject, body := SecurityMail(locale, "Account service", event, at, zone)
			message, err := SecuritySMS(policy.Defaults(), "", locale, "+14155552671", event, at, zone)
			if err != nil {
				t.Fatal(err)
			}

			texts := []string{subject, body, message.TemplateParameters["event"], message.TemplateParameters["time"]}
			texts = append(texts, message.TemplateParameters["message"])
			for _, text := range texts {
				if strings.Contains(text, event) || internalIdentifier.MatchString(text) || strings.Contains(text, "T02:11:09Z") {
					t.Fatalf("notice for %q in %s shows an internal value: %q", event, locale, text)
				}
			}
			if !strings.Contains(body, SecurityEventLabel(locale, event)) || !strings.Contains(subject, "Account service") {
				t.Fatal("notice lost its description or its configured brand", event, locale)
			}
		}
	}
}

// TestSecurityNoticeTimeStatesTheZone 验证接收方区域、实例回退以及偏移量表述
func TestSecurityNoticeTimeStatesTheZone(t *testing.T) {
	previous := instanceZone
	defer func() { instanceZone = previous }()
	instanceZone = func() *time.Location { return time.FixedZone("instance", -3*3600-30*60) }
	at := time.Date(2026, 11, 14, 18, 11, 9, 0, time.UTC)

	cases := []struct{ zoneinfo, locale, mail, sms string }{
		{"Asia/Shanghai", "en", "15 November 2026 at 02:11 (UTC+08:00)", "2026-11-15 02:11 UTC+08:00"},
		{"Asia/Shanghai", "zh-CN", "2026年11月15日 02:11（UTC+08:00）", "2026-11-15 02:11 UTC+08:00"},
		{"America/New_York", "en", "14 November 2026 at 13:11 (UTC-05:00)", "2026-11-14 13:11 UTC-05:00"},
		{"Etc/UTC", "en", "14 November 2026 at 18:11 (UTC)", "2026-11-14 18:11 UTC"},
		{"", "en", "14 November 2026 at 14:41 (UTC-03:30)", "2026-11-14 14:41 UTC-03:30"},
		{"Not/AZone", "zh-CN", "2026年11月14日 14:41（UTC-03:30）", "2026-11-14 14:41 UTC-03:30"},
	}

	for _, test := range cases {
		zone := NoticeZone(test.zoneinfo)
		_, body := SecurityMail(test.locale, "", "account.password_change", at, zone)
		message, err := SecuritySMS(policy.Defaults(), "", test.locale, "+14155552671", "account.password_change", at, zone)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(body, test.mail) || message.TemplateParameters["time"] != test.sms {
			t.Fatalf("zone %q in %s rendered %q and %q", test.zoneinfo, test.locale, body, message.TemplateParameters["time"])
		}
		if len(message.TemplateParameters["time"]) > 26 {
			t.Fatal("SMS time exceeds its compact length")
		}
	}

	// 检查一个缺失的区域和一个缺失的实例区域是否仍然能够产生一个指定的区域
	instanceZone = func() *time.Location { return nil }
	if _, body := SecurityMail("en", "", "account.password_change", at, nil); !strings.Contains(body, "18:11 (UTC)") {
		t.Fatal("notice without any zone did not state UTC", body)
	}
}

// TestVerificationLockNoticesExplainBothFactors 将消息通道中的锁定事件本地化
func TestVerificationLockNoticesExplainBothFactors(t *testing.T) {
	for _, event := range []string{"auth.mfa_locked", "auth.reauthentication_locked"} {
		for _, locale := range []string{"en", "zh-CN"} {
			t.Run(data.StrConcat(event, "/", locale), func(t *testing.T) {
				subject, body := SecurityMail(locale, "Account service", event, time.Unix(0, 0), time.UTC)
				message, err := SecuritySMS(policy.Defaults(), "", locale, "+14155552671", event, time.Unix(0, 0), time.UTC)
				if err != nil {
					t.Fatal(err)
				}

				expected := "temporarily locked after repeated failures; try again later"
				if locale == "zh-CN" {
					expected = "因连续失败已暂时锁定，请稍后再试"
				}
				for _, text := range []string{body, message.TemplateParameters["event"]} {
					if !strings.Contains(text, expected) || strings.Contains(text, event) {
						t.Fatal("lock notice did not explain its recovery action", locale)
					}
				}
				if !strings.Contains(subject, "Account service") {
					t.Fatal("lock notice lost its configured brand")
				}
			})
		}
	}
}
