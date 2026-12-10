// Package browserpage 渲染协议续传和完成页面
package browserpage

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/url"
	"slices"
	"strings"
	"sync"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/redirect"
	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
)

// pageSource 包含共享的浏览器错误和注销文档
//
//go:embed page.html
var pageSource string

// pageTemplate 在启动和渲染时解析嵌入文档一次
var pageTemplate = sync.OnceValues(func() (*template.Template, error) {
	page, err := template.New("browser-page").Parse(pageSource)
	return page, apperrors.WithContext(apperrors.WithCause(apperrors.ErrBrowserPageUnavailable, err), "browser_page.template")
})

// Init 在 HTTP 服务启动之前验证嵌入文档
func Init() error {
	_, err := pageTemplate()
	return err
}

// Frame 包含之前已验证的依赖方注销目标
type Frame struct {
	// URL 标识已注册的通知 URL 及其相关的协议参数
	URL string
	// Origin 提供框架策略所允许的验证来源
	Origin string
}

// Page 提供本地化的展示内容以及之前已验证的导航目标
type Page struct {
	// Locale 选择文档语言
	Locale string
	// Brand 包含由运营商撰写的本地化品牌名称
	Brand string
	// Title 描述浏览器操作结果
	Title string
	// Description 提供安全的恢复指南
	Description string
	// Next 标识受信任的账号页面或重新验证后的应用返回 URL
	Next string
	// Action 为可见的导航链接添加标签
	Action string
	// FrameTitle 标记隐藏的注销通知框架
	FrameTitle string
	// Targets 仅包含已注册且经过验证的注销目的地
	Targets []Frame
	// ContinueAutomatically 在现有的通知延迟后，提交一个已提交的注销回执
	ContinueAutomatically bool
}

// pageView 在转义的文档数据中添加一个响应 nonce
type pageView struct {
	Page
	// NextLink 允许在手动导航链接中使用经过验证的私有回调方案
	NextLink any
	// Nonce 将此响应绑定到其允许的内联样式和脚本
	Nonce string
}

// Render 编写一份包含 nonce 保护样式和可选注销通知的独立文档
func Render(c fiber.Ctx, status int, page Page) error {
	document, err := pageTemplate()
	if err != nil {
		return err
	}
	nonce, err := pageNonce()
	if err != nil {
		return err
	}
	page.Locale = i18n.Text(page.Locale, "zh-CN", "en")
	var body bytes.Buffer
	if err := document.Execute(&body, pageView{Page: page, NextLink: navigationLink(page.Next), Nonce: nonce}); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrBrowserPageUnavailable, err), "browser_page.render")
	}

	// 替换已丢弃的错误标头，同时不更改已提交的身份验证 Cookie
	c.Response().Header.Del("Location")
	c.Response().Header.Del("Content-Length")
	c.Set("Cache-Control", "no-store")
	c.Set("Pragma", "no-cache")
	c.Set("Referrer-Policy", "no-referrer")
	c.Set("X-Content-Type-Options", "nosniff")
	c.Set("X-Frame-Options", "DENY")
	c.Set("X-Robots-Tag", "noindex, nofollow")
	c.Set("Content-Language", page.Locale)
	c.Set("Content-Security-Policy", contentPolicy(page, nonce))
	c.Type("html", "utf-8")
	return c.Status(status).Send(body.Bytes())
}

// pageNonce 在不依赖应用签名密钥的情况下，生成特定响应的熵
func pageNonce() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrBrowserPageUnavailable, err), "browser_page.nonce")
	}
	return base64.RawURLEncoding.EncodeToString(value[:]), nil
}

// contentPolicy 仅允许使用文档的 nonce 和已注册的注销框架来源
func contentPolicy(page Page, nonce string) string {
	origins := []string{}

	// 从本次退出目标中收集允许嵌入的来源，生成仅适用于当前页面的内容安全策略
	for _, target := range page.Targets {
		if !slices.Contains(origins, target.Origin) {
			origins = append(origins, target.Origin)
		}
	}
	frames := "'none'"
	if len(origins) > 0 {
		frames = strings.Join(origins, " ")
	}
	scripts := "'none'"
	if page.ContinueAutomatically {
		scripts = data.StrConcat("'nonce-", nonce, "'")
	}
	return data.StrConcat(
		"default-src 'none'; style-src 'nonce-", nonce, "'; script-src ", scripts, "; frame-src ", frames,
		"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
	)
}

// navigationLink 在允许验证后的私有应用回调时，同时保留 HTML 转义功能
func navigationLink(raw string) any {
	u, err := url.Parse(raw)

	if err != nil {
		return raw
	}
	u.RawQuery = ""
	if len(raw) <= 8192 && u.Scheme != "http" && u.Scheme != "https" && redirect.Valid(u.String(), true, false) {
		return template.URL(raw)
	}

	return raw
}
