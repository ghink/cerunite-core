package notify

import (
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"

	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// TestLocalisedTemplatesPreserveConfiguredContent 验证本地化模板是否保留配置内容
func TestLocalisedTemplatesPreserveConfiguredContent(t *testing.T) {
	p := policy.Defaults()
	p.BrandName = "客户 {{code}}"
	mail, err := RenderCode(p, "en-US", "register", "123456")
	if err != nil {
		t.Fatal(err)
	}
	subject, body := mail.Subject, mail.Text
	if !strings.Contains(subject, "客户 {{code}} verification code") || !strings.Contains(body, "registration code is 123456") {
		t.Fatalf("incorrect English template: %q / %q", subject, body)
	}
	if strings.Count(body, "123456") != 1 {
		t.Fatal("reprocessed user brand as template")
	}

	p.CodeMailTemplates["en"] = model.MailTemplate{Subject: p.CodeMailTemplates["en"].Subject, Body: "Custom message: {{code}} / {{brand}}"}
	mail, err = RenderCode(p, "en", "login", "234567")
	if err != nil {
		t.Fatal(err)
	}
	body = mail.Text
	if body != "Custom message: 234567 / 客户 {{code}}" {
		t.Fatal(body)
	}
	mail, err = RenderCode(p, "zh-CN", "login", "345678")
	if err != nil {
		t.Fatal(err)
	}
	body = mail.Text
	if !strings.Contains(body, "验证码是：345678") {
		t.Fatal(body)
	}
}

// TestLinkMailIsBilingualAndBranded 验证中英文链接邮件都会显示指定品牌、正确的地址和有效期
func TestLinkMailIsBilingualAndBranded(t *testing.T) {
	for _, purpose := range []string{"login", "reset", "invite"} {
		subject, _ := LinkMail("en", purpose, "https://example.test", time.Minute, "Customer <brand>")
		if !strings.Contains(subject, "Customer <brand>") || strings.Contains(subject, "Cerunite") {
			t.Fatal("fixed software brand leaked into link mail", subject)
		}

		const address = "https://account.example/link#token=one&more=two"
		for _, locale := range []string{"en", "zh-CN"} {
			subject, body := LinkMail(locale, purpose, address, 10*time.Minute)
			if subject == "" || strings.Count(body, address) != 1 {
				t.Fatal(subject, body)
			}
			if !strings.Contains(SystemMailHTML(body, address), `href="https://account.example/link#token=one&amp;more=two"`) {
				t.Fatal("link missing from HTML email")
			}
			if locale == "en" && !strings.Contains(body, "expires in 10 minutes") {
				t.Fatal(body)
			}
			if locale == "zh-CN" && !strings.Contains(body, "10 分钟") {
				t.Fatal(body)
			}
		}
	}
}

// TestCustomLanguageTemplateAndBrand 验证自定义语言模板和品牌
func TestCustomLanguageTemplateAndBrand(t *testing.T) {
	p := policy.Defaults()
	p.CodeMailTemplates = map[string]model.MailTemplate{
		"fr": {Subject: "Code {{brand}}", Body: "Votre code : {{code}}. {{minutes}} minutes."}, "en": p.CodeMailTemplates["en"],
	}
	p.DefaultLocale = "fr"
	p.BrandNameI18n = map[string]string{"fr": "Mon compte"}
	mail, err := RenderCode(p, "fr-CA", "login", "123456")
	if err != nil {
		t.Fatal(err)
	}
	subject, body := mail.Subject, mail.Text
	if subject != "Code Mon compte" || body != "Votre code : 123456. 10 minutes." {
		t.Fatal(subject, body)
	}

	mail, err = RenderCode(p, "ja", "login", "123456")
	if err != nil {
		t.Fatal(err)
	}
	subject = mail.Subject
	if subject != "Code Mon compte" {
		t.Fatal("did not use configured fallback", subject)
	}
}
