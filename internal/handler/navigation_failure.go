package handler

import (
	"context"
	"errors"
	"mime"
	"strconv"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/transport/browserpage"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// browserNavigation 标识显式指向已注册浏览器协议端点的 HTML 导航
func browserNavigation(c fiber.Ctx) bool {
	if c.Method() != "GET" && c.Method() != "POST" {
		return false
	}

	if mode := c.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		return false
	}

	switch c.Path() {
	case "/authorize", "/authorize/callback", "/oidc/resume", "/oidc/deny", "/end_session", "/logout/complete":
		return prefersHTML(c.Get("Accept"))
	default:
		return false
	}
}

// prefersHTML 需要明确的可接受 HTML 表示形式，不得覆盖更严格的 JSON 偏好设置
func prefersHTML(accept string) bool {
	if len(accept) > 4096 {
		return false
	}

	var htmlQuality, jsonQuality float64

	for part := range strings.SplitSeq(accept, ",") {
		kind, parameters, err := mime.ParseMediaType(strings.TrimSpace(part))

		if err != nil {
			continue
		}

		quality := 1.0

		if raw, present := parameters["q"]; present {
			// 读取每种媒体类型的权重，据此决定返回浏览器错误页还是 JSON 响应
			quality, err = strconv.ParseFloat(raw, 64)

			if err != nil || !(quality >= 0 && quality <= 1) {
				continue
			}
		}

		switch kind {
		case "text/html":
			htmlQuality = max(htmlQuality, quality)
		case "application/json":
			jsonQuality = max(jsonQuality, quality)
		}
	}

	return htmlQuality > 0 && htmlQuality >= jsonQuality
}

// renderNavigationFailure 仅替换失败的浏览器导航，同时保留它们的协议状态
func renderNavigationFailure(c fiber.Ctx) error {
	status := c.Response().StatusCode()

	// 只有浏览器导航发生错误时才渲染页面，API 请求沿用自己的错误格式
	if status < 400 || !browserNavigation(c) {
		return nil
	}

	locale := navigationLocale(c)

	ctx, cancel := context.WithTimeout(c.Context(), 500*time.Millisecond)
	defer cancel()
	settings, brandErr := policy.Get(ctx)
	brand := ""

	if brandErr == nil {
		brand = settings.BrandNameI18n.Pick(locale, settings.BrandName)
	} else {
		status = fiber.StatusServiceUnavailable
		brandErr = apperrors.WithContext(brandErr, "browser_page.brand")
	}

	page := navigationFailurePage(c.Path(), locale, brand, status)

	if renderErr := browserpage.Render(c, status, page); renderErr != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrBrowserPageUnavailable, errors.Join(brandErr, renderErr)), "browser_page.present")
	}

	return brandErr
}

// navigationLocale 在协商的接口语言之前选择一个明确的协议语言提示
func navigationLocale(c fiber.Ctx) string {
	values := c.Request().URI().QueryArgs().PeekMulti("ui_locales")
	if len(values) == 0 && c.Method() == "POST" && len(c.Body()) <= 64*1024 &&
		(c.Path() == "/authorize" || c.Path() == "/end_session") {
		values = c.Request().PostArgs().PeekMulti("ui_locales")
	}
	if len(values) == 1 {
		if preferred := i18n.PreferredLocales(string(values[0])); preferred != "" {
			return preferred
		}
	}
	return requestLocale(c)
}

// navigationFailurePage 提供安全的本地恢复指令，无需反映协议输入或错误描述
func navigationFailurePage(path, locale, brand string, status int) browserpage.Page {
	page := browserpage.Page{
		Locale: locale, Brand: brand,
		Next:   data.StrConcat(strings.TrimRight(config.Get().URLs.Account, "/"), "/login"),
		Action: i18n.Text(locale, "返回登录页", "Return to sign in"),
		Title:  i18n.Text(locale, "无法继续登录", "Unable to continue signing in"),
		Description: i18n.Text(locale, "应用无法验证，或登录请求已经失效。请从应用重新发起登录，也可以返回登录页。",
			"The application could not be verified or this request is no longer valid. Start again from the application, or return to sign in."),
	}

	// 退出页面使用适合退出场景的返回入口，其余错误按请求状态提示用户
	if path == "/end_session" || path == "/logout/complete" {
		page.Title = i18n.Text(locale, "无法完成退出", "Unable to complete sign-out")
		page.Description = i18n.Text(locale, "退出请求无效，或此页面已过期、已经使用。请从应用重新发起，也可以返回登录页。",
			"The sign-out request is invalid, or this page has expired or already been used. Start again from the application, or return to sign in.")
	}

	if status == fiber.StatusTooManyRequests {
		page.Title = i18n.Text(locale, "请求过于频繁", "Too many requests")
		page.Description = i18n.Text(locale, "请稍后从应用重新尝试，也可以返回登录页。", "Try again from the application later, or return to sign in.")
	}

	if status >= 500 {
		page.Title = i18n.Text(locale, "服务暂时不可用", "The service is temporarily unavailable")
		page.Description = i18n.Text(locale, "请稍后从应用重新尝试，也可以返回登录页。", "Try again from the application later, or return to sign in.")
	}

	return page
}
