package notify

// cspell:ignore xfmt

import (
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/xfmt"
)

// RenderCode 渲染本地化的验证电子邮件模板
func RenderCode(p policy.Settings, locale, purpose, code string) (Email, error) {
	selected := content.Select(p.CodeMailTemplates, locale, p.DefaultLocale)
	mail := p.CodeMailTemplates[selected]
	subject, body := mail.Subject, mail.Body
	if strings.TrimSpace(body) == "" {
		body = policy.DefaultCodeMailBody(selected)
	}
	purposes := map[string][2]string{
		"register": {"注册", "registration"},
		"login":    {"登录", "sign-in"},
		"reset":    {"重置密码", "password reset"},
		"contact":  {"联系方式验证", "contact verification"},
		"test":     {"投递测试", "delivery test"},
	}
	label := i18n.Text(selected, "验证", "verification")

	if pair, ok := purposes[purpose]; ok {
		label = i18n.Text(selected, pair[0], pair[1])
	}

	// 用已选语言下的品牌名和用途替换模板占位符，主题与正文使用同一组值
	brand := p.BrandNameI18n.Pick(selected, p.BrandName)
	render := strings.NewReplacer("{{brand}}", brand, "{{code}}", code, "{{minutes}}", "10", "{{purpose}}", label)
	rich, err := renderCodeHTML(mail.HTML, codeMailValues{Brand: brand, Code: code, Minutes: "10", Purpose: label})
	if err != nil {
		return Email{}, err
	}
	return Email{Subject: render.Replace(subject), Text: render.Replace(body), HTML: rich}, nil
}

var linkMailBodyEnglish = data.StrConcat(
	"Open the link below to confirm the request in your account centre.\n%s\n\nThis link can be used once ",
	"and expires in %d minutes. Do not forward it. If you did not request this, ignore this email.",
)

// LinkMail 生成一次性账号链接邮件
func LinkMail(locale, purpose, address string, ttl time.Duration, brands ...string) (string, string) {
	brand := "Cerunite"

	if len(brands) > 0 && brands[0] != "" {
		brand = brands[0]
	}

	subjects := map[string][2]string{
		"login":  {"登录%s", "Sign in to %s"},
		"reset":  {"重置%s密码", "Reset your %s password"},
		"invite": {"邀请你创建%s账号", "You are invited to create a %s account"},
	}
	var subject string
	if pair, ok := subjects[purpose]; ok {
		subject = xfmt.SprintfGeneric(i18n.Text(locale, pair[0], pair[1]), brand)
	}
	body := i18n.Text(locale,
		"请打开下方链接，在账号中心确认这次操作。\n%s\n\n链接有效期为 %d 分钟，只能使用一次。转发会让收件人获得这个链接，请勿转发。如果你没有发起请求，可以忽略这封邮件。",
		linkMailBodyEnglish)
	return subject, xfmt.Sprintf(body, address, int(ttl/time.Minute))
}

var securityMailBodyEnglish = data.StrConcat(
	"A security event was recorded on your account.\nEvent: %s\nTime: %s\nIf this was not you, open your trusted account ",
	"centre directly, review your sessions and recover your account. This notice contains no password or ",
	"login link.\n",
)

// SecurityMail 在接收方的时区中，根据事件时间渲染本地化的账号安全通知
func SecurityMail(locale, brand, event string, at time.Time, zone *time.Location) (string, string) {
	if brand == "" {
		brand = "Cerunite"
	}

	subject := data.StrConcat(brand, i18n.Text(locale, " 账号安全通知", " account security notice"))
	body := i18n.Text(locale,
		"你的账号有一项安全变更。\n事件：%s\n时间：%s\n如果这不是你的操作，请自行打开平时使用的账号中心，检查登录设备并找回账号。这封通知不含密码或登录链接。\n",
		securityMailBodyEnglish)
	return subject, xfmt.SprintfGeneric(body, SecurityEventLabel(locale, event), noticeTime(locale, at, zone))
}
