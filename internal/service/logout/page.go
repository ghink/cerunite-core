package logout

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/transport/browserpage"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// CompletePage 消耗一个与浏览器相关的回执，并返回其通知页面内容
func CompletePage(ctx context.Context, engine *xorm.Engine, ticket, browserCookie string) (browserpage.Page, error) {
	if len(ticket) != 43 || browserCookie == "" {
		return browserpage.Page{}, apperrors.WithContext(apperrors.ErrLogoutReceiptExpired, "logout.complete.ticket")
	}

	// 在消费回执之前，先解决品牌问题
	presentation, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	settings, err := policy.GetWithEngine(presentation, engine)
	if err != nil {
		return browserpage.Page{}, apperrors.WithContext(err, "logout.complete.brand")
	}
	p, err := consume(ctx, engine, ticket, security.Digest(browserCookie))
	if errors.Is(err, sql.ErrNoRows) {
		return browserpage.Page{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrLogoutReceiptExpired, err), "logout.complete.consume")
	}
	if err != nil {
		return browserpage.Page{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "logout.complete.consume")
	}
	return logoutPage(p, settings), nil
}

// logoutPage 将重新验证的回执目的地与本地化的运营商品牌相结合
func logoutPage(p page, settings policy.Settings) browserpage.Page {
	brand := settings.BrandNameI18n.Pick(p.Locale, settings.BrandName)
	result := browserpage.Page{
		Locale: p.Locale, Brand: brand, Next: p.Next,
		Title: data.StrConcat(i18n.Text(p.Locale, "已退出 ", "Signed out of "), brand),
		Description: i18n.Text(p.Locale, "正在通知应用退出，随后将自动返回。部分浏览器可能限制应用接收通知。",
			"Notifying applications before continuing. Your browser may restrict some notifications."),
		Action:                i18n.Text(p.Locale, "继续", "Continue"),
		FrameTitle:            i18n.Text(p.Locale, "应用退出通知", "Application logout notification"),
		ContinueAutomatically: true,
	}
	for _, target := range p.Targets {
		result.Targets = append(result.Targets, browserpage.Frame{URL: target.URL, Origin: target.Origin})
	}
	return result
}
