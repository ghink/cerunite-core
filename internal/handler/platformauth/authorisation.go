// Package platformauth 绑定并渲染委托的平台授权请求
package platformauth

// cspell:ignore xfmt

import (
	"context"
	"errors"
	"html"
	"net/url"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/xfmt"
)

// Handler 适配平台授权用例以适应浏览器请求
type Handler struct {
	prepare func(context.Context, string, string) (identity.WechatDelegationLaunch, error)
	receive func(context.Context, identity.DelegatedPlatformGrant) (identity.DelegationSubject, error)
}

// New 为平台启动和返回路径提供使用场景
func New(
	prepare func(context.Context, string, string) (identity.WechatDelegationLaunch, error),
	receive func(context.Context, identity.DelegatedPlatformGrant) (identity.DelegationSubject, error),
) Handler {
	return Handler{prepare: prepare, receive: receive}
}

// WechatLaunch 为有效的未使用微信意图渲染引用页面
func (h Handler) WechatLaunch(c fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(string(c.Request().URI().QueryString()))
	if err != nil || len(query) != 1 || len(query["state"]) != 1 || !identity.ValidDelegationState(query.Get("state")) {
		return platformReturnResult(c, false)
	}
	allowed, err := cache.Allow(c.Context(), "platform-launch-ip", c.IP(), 60, time.Minute)
	if err != nil {
		return err
	}
	if !allowed {
		c.Set("Retry-After", "60")
		return apperrors.ErrRequestRateLimited
	}

	// 查询参数和来源频率通过检查后再准备微信授权，平台返回的拒绝原因走单独的结果页
	launch, err := h.prepare(c.Context(), query.Get("state"), data.StrConcat(config.Get().URLs.API, "/platforms/wechat/return"))
	if errors.Is(err, apperrors.ErrRequestRateLimited) {
		c.Set("Retry-After", "900")
	}
	if err != nil {
		return err
	}
	if launch.Rejection != nil {
		return platformReturnFailure(c, launch.Subject, launch.Rejection)
	}
	return wechatLaunchPage(c, launch.URL, launch.Subject)
}

// PlatformReturn 绑定提供方的回调并展示其授权结果
func (h Handler) PlatformReturn(c fiber.Ctx) error {
	allowed, err := cache.Allow(c.Context(), "platform-return-ip", c.IP(), 60, time.Minute)
	if err != nil {
		return err
	}
	if !allowed {
		return apperrors.ErrRequestRateLimited
	}

	// 不同平台使用不同的授权码字段，两者都必须和本次授权的 state 对应
	platform, field := c.Params("platform"), "app_auth_code"
	switch platform {
	case "wechat":
		field = "auth_code"
	case "alipay":
	default:
		return apperrors.ErrResourceNotFound
	}
	query, err := url.ParseQuery(string(c.Request().URI().QueryString()))
	if err != nil || len(query["state"]) != 1 || len(query[field]) != 1 ||
		!identity.ValidDelegationState(query.Get("state")) || len(query.Get(field)) < 1 || len(query.Get(field)) > 4096 {
		return platformReturnResult(c, false)
	}

	subject, err := h.receive(c.Context(), identity.DelegatedPlatformGrant{
		Platform: platform, State: query.Get("state"), Code: query.Get(field), Address: c.IP(),
	})
	if err != nil {
		return platformReturnFailure(c, subject, err)
	}
	return platformReturnResult(c, true)
}

// platformReturnFailure 记录平台授权失败的情况，并返回结果页面
func platformReturnFailure(c fiber.Ctx, subject identity.DelegationSubject, failure error) error {
	internal := failure != nil && !apperrors.ClientFailure(failure)
	if internal {
		if !apperrors.Known(failure) {
			failure = apperrors.WithCause(apperrors.ErrInternal, failure)
		}
		logger.RetainFailure(c.Context(), failure)
	}
	if subject.ConnectionID != "" || internal {
		audit := repository.AuditRecord(c.Context(), subject.Actor, subject.ConnectionID, auditevent.IdentityPlatformAuthorisationFailed, c.IP())
		audit.ClientID, audit.Outcome = subject.ClientID, "failure"
		repository.AuditFailure(c.Context(), audit, c.Route().Path)
	}
	return platformReturnResult(c, false)
}

// platformReturnResult 将已完成的平台授权结果重定向到账号界面
func platformReturnResult(c fiber.Ctx, success bool) error {
	result := "failed"
	if success {
		result = "received"
	}
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	c.Set("Location", data.StrConcat(config.Get().URLs.API, "/platforms/authorization/", result))
	return c.SendStatus(303)
}

var platformReturnTemplate = data.StrConcat(
	"<!doctype html><html lang=\"%s\"><meta charset=utf-8>",
	"<meta name=viewport content='width=device-width,initial-scale=1'><title>%s</title><h1>%s</h1><p>%s</p></html>",
)

// PlatformReturnPage 呈现委托的平台授权结果
func PlatformReturnPage(c fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	c.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
	c.Set("Content-Type", "text/html; charset=utf-8")
	locale := i18n.Locale(c.Context(), "zh-CN")
	var title, description string

	// 从预定义的回调结果中选择提示文案，再输出相应语言的结果页
	switch c.Params("result") {
	case "received":
		title = i18n.Text(locale, "授权已接收", "Authorisation received")
		description = i18n.Text(locale, "请通知授权发起方，核对 AppID 并启用连接。现在可以关闭此页。",
			"Notify the authorisation requester to review the AppID and activate the connection. You can close this page.")
	case "failed":
		c.Status(400)
		title = i18n.Text(locale, "授权未完成", "Authorisation incomplete")
		description = i18n.Text(locale, "请联系授权发起方重新生成链接，再次确认小程序 AppID 后授权。",
			"Contact the authorisation requester for a new link, then confirm the mini-program AppID before authorising again.")
	default:
		return apperrors.ErrResourceNotFound
	}

	return c.SendString(xfmt.SprintfGeneric(platformReturnTemplate,
		html.EscapeString(locale), html.EscapeString(title), html.EscapeString(title), html.EscapeString(description),
	))
}

var wechatLaunchTemplate = data.StrConcat(
	"<!doctype html><html lang=\"%s\"><meta charset=utf-8>",
	"<meta name=viewport content='width=device-width,initial-scale=1'><title>%s</title><h1>%s</h1>",
	"<p>%s</p><p>%s · %s</p><a href=\"%s\">%s</a></html>",
)

// wechatLaunchPage 生成一条带转义的链接，该链接仅向微信发送实例来源信息
func wechatLaunchPage(c fiber.Ctx, link string, subject identity.DelegationSubject) error {
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.Host != "mp.weixin.qq.com" || u.Path != "/cgi-bin/componentloginpage" || u.User != nil || u.Fragment != "" {
		return apperrors.ErrPlatformAuthorisationUnavailable
	}
	c.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	c.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	c.Set("Content-Type", "text/html; charset=utf-8")
	locale := i18n.Locale(c.Context(), "zh-CN")
	title := i18n.Text(locale, "授权微信小程序", "Authorise a WeChat mini-program")
	description := i18n.Text(locale, "请确认小程序名称和 AppID，然后前往微信完成授权。", "Confirm the mini-program name and AppID, then continue to WeChat to authorise it.")
	label := i18n.Text(locale, "前往微信授权", "Continue to WeChat")
	return c.SendString(xfmt.SprintfGeneric(wechatLaunchTemplate,
		html.EscapeString(locale), html.EscapeString(title), html.EscapeString(title), html.EscapeString(description),
		html.EscapeString(subject.Name), html.EscapeString(subject.AppID), html.EscapeString(link), html.EscapeString(label),
	))
}
