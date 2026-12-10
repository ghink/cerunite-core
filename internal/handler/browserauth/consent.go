package browserauth

import (
	"net/url"

	"git.ghink.net/ghink/cerunite-core/internal/handler/pagehttp"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/oidc"
	browsertransport "git.ghink.net/ghink/cerunite-core/internal/transport/browser"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httprequest"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// browserConsent 绑定用于授权同意的浏览器凭证和标识符
func browserConsent(c fiber.Ctx) (*oidc.Request, error) {
	id := c.Params("id")
	if id == "" {
		id = c.Query("request")
	}
	return oidc.LoadBrowserConsent(c.Context(), id, browsertransport.Binding(c))
}

// Resume 恢复 OIDC 请求的浏览器交互
func Resume(c fiber.Ctx) error {
	request, err := browserConsent(c)
	if err != nil {
		return err
	}
	if request.NativeConnectionID != "" {
		return apperrors.ErrNativeLoginExpired
	}
	if request.Done() {
		return c.Redirect().Status(302).To(consentCallback(request.ID))
	}
	if request.Denied {
		return c.Redirect().Status(302).To(denialURL(c, request.ID))
	}
	hint := ""
	if locale := content.Hints(request.Auth.UILocales.String()); locale != "" {
		hint = data.StrConcat("&ui_locales=", url.QueryEscape(locale))
	}
	return c.Redirect().Status(302).To(data.StrConcat(config.Get().URLs.Account, "/authorize?request=", url.QueryEscape(request.ID), hint))
}

// Interaction 执行当前浏览器的授权同意和身份验证要求
func Interaction(c fiber.Ctx) error {
	request, err := browserConsent(c)
	if err != nil {
		return err
	}
	if request.NativeConnectionID != "" {
		return apperrors.ErrNativeLoginExpired
	}
	prompt, err := oidc.DescribeBrowserConsent(c.Context(), request, c.Cookies(auth.CookieName("account")))
	if err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return c.JSON(prompt)
}

// Decide 绑定已登录用户的选择，并返回其浏览器操作结果
func Decide(c fiber.Ctx) error {
	request, err := browserConsent(c)
	if err != nil {
		return err
	}
	if request.NativeConnectionID != "" {
		return apperrors.ErrNativeLoginExpired
	}

	var input struct {
		Accept *bool `json:"accept"`
	}
	if err := httprequest.BindJSON(c, &input); err != nil {
		return apperrors.WithContext(err, "oidc.decide.bind")
	}
	if input.Accept == nil {
		return apperrors.WithContext(apperrors.ErrConsentDecisionRequired, "oidc.decide")
	}

	session, user := auth.CurrentBrowserAuthority(c.Context())
	if !*input.Accept && (request.Complete || request.Denied) {
		return apperrors.ErrInteractionConsumed
	}

	// 将应用标识绑定到这次审计，随后按用户的允许或拒绝决定完成授权
	c.SetContext(repository.WithAuditClient(c.Context(), request.Auth.ClientID))
	if !*input.Accept {
		if err := oidc.RecordBrowserConsentDenial(c.Context(), request, user, c.IP()); err != nil {
			return err
		}
		return c.JSON(fiber.Map{"redirect_uri": denialURL(c, request.ID)})
	}
	if err := oidc.AcceptBrowserConsent(c.Context(), request, session, user, c.IP()); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"redirect_uri": consentCallback(request.ID)})
}

// consentCallback 为浏览器授权构建相同的同源延续
func consentCallback(id string) string {
	return data.StrConcat(config.Get().URLs.API, "/authorize/callback?id=", url.QueryEscape(id))
}

// denialURL 为浏览器授权拒绝构建相同的同源延续
func denialURL(c fiber.Ctx, id string) string {
	locale := i18n.Locale(c.Context(), "zh-CN")
	return data.StrConcat(config.Get().URLs.API, "/oidc/deny?request=", url.QueryEscape(id), "&ui_locales=", url.QueryEscape(locale))
}

// Deny 接收 OIDC 的拒绝结果，并将结果发送给依赖方
func Deny(c fiber.Ctx) error {
	request, err := browserConsent(c)
	if err != nil {
		return err
	}
	if err := oidc.ConsumeBrowserDenial(c.Context(), request); err != nil {
		return err
	}
	c.Set("Cache-Control", "no-store")
	return sendDenial(c, request)
}

// sendDenial 通过任一支持的响应模式发送相同的失败参数
func sendDenial(c fiber.Ctx, request *oidc.Request) error {
	parameters := url.Values{"error": {"access_denied"}, "state": {request.Auth.State}}
	if issuer := oidc.AuthorisationResponseIssuer(request.Auth.ClientID); issuer != "" {
		parameters.Set("iss", issuer)
	}

	// 授权响应模式决定用表单回传还是跳转，拒绝结果仍返回本次登记的回调地址
	if request.Auth.ResponseMode == "form_post" {
		locale := i18n.PreferredLocales(c.Query("ui_locales"))
		if locale == "" {
			locale = i18n.Locale(c.Context(), "zh-CN")
		}
		body, err := oidc.RenderFormPost(request.Auth.RedirectURI, locale, parameters, c.Set)
		if err != nil {
			return err
		}
		return c.Send(body)
	}

	location, err := redirect.ResponseLocation(request.Auth.RedirectURI, parameters)
	if err != nil {
		return err
	}
	return c.Redirect().Status(302).To(location)
}

// Apps 显示当前账号已连接的应用程序的单页内容
func Apps(c fiber.Ctx) error {
	page, err := pagehttp.Request(c, 25)
	if err != nil {
		return err
	}
	_, user := auth.CurrentBrowserAuthority(c.Context())
	items, total, err := oidc.ListBrowserApplicationGrants(c.Context(), database.ForContext(c.Context()), user.ID, page.Size, page.Offset())
	if err != nil {
		return err
	}
	return c.JSON(pagehttp.Envelope(page, items, total))
}

// RevokeApp 撤销与已连接应用的授权同意
func RevokeApp(c fiber.Ctx) error {
	session, user := auth.CurrentBrowserAuthority(c.Context())
	id, err := url.PathUnescape(c.Params("id"))
	if err != nil {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.revoke_app")
	}
	if err := oidc.RevokeApplicationConsent(c.Context(), database.ForContext(c.Context()), session, user, id, c.IP()); err != nil {
		return err
	}
	return c.JSON(fiber.Map{"ok": true})
}
