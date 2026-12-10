// Package content 解决由管理员编写的存储和展示相关翻译
package content

import (
	"context"
	"sort"
	"strings"
	"unicode/utf8"

	translation "go.gh.ink/i18n"
	"go.gh.ink/toolbox/data"
	"golang.org/x/text/language"
)

// Text 存储由规范语言标签索引的内容
type Text map[string]string

// Tag 验证并规范内容语言标签
func Tag(raw string) string {
	tag, ok := parseTag(raw)
	if !ok {
		return ""
	}
	return tag.String()
}

// parseTag 解析一个有限制的、非根的内容语言标签
func parseTag(raw string) (language.Tag, bool) {
	if raw == "" || len(raw) > 64 || strings.ContainsAny(raw, "_ \t\r\n") {
		return language.Und, false
	}
	t, err := translation.ParseLocale(raw)
	tag := language.Tag(t)
	return tag, err == nil && !tag.IsRoot()
}

// Valid 验证本地化内容值及长度限制
func Valid(text Text, limit int) bool {
	if len(text) > 50 {
		return false
	}
	for tag, value := range text {
		parsed, ok := parseTag(tag)
		if !ok || parsed.String() != tag || !utf8.ValidString(value) || len([]rune(value)) > limit {
			return false
		}
	}
	return true
}

// WithHeader 将首选内容语言与上下文关联起来
func WithHeader(ctx context.Context, header string) context.Context {
	if len(header) > 1024 {
		return ctx
	}
	tags, err := translation.ParseAcceptLanguage(header)
	if err != nil || len(tags) == 0 {
		return ctx
	}
	return translation.WithLocales(ctx, tags)
}

// WithLocale 为上下文添加内容本地化覆盖
func WithLocale(ctx context.Context, locale string) context.Context {
	tag, ok := parseTag(locale)
	if !ok {
		return ctx
	}
	return translation.WithLocale(ctx, translation.Tag(tag))
}

// Preferred 选择首选的受支持内容语言
func Preferred(ctx context.Context, fallback string) string {
	tags := translation.GetLocales(ctx)
	if len(tags) > 0 {
		return language.Tag(tags[0]).String()
	}
	return fallback
}

// Select 返回与请求和回退语言最匹配的模板语言
func Select[T any](templates map[string]T, requested, fallback string) string {
	values := make(translation.I18n, len(templates))
	for tag := range templates {
		values[tag] = tag
	}
	prefs := translation.Tags{}
	for _, raw := range []string{requested, fallback} {
		if tag, ok := parseTag(raw); ok {
			prefs = append(prefs, translation.Tag(tag))
		}
	}
	return values.Pick(prefs)
}

// Pick 选择与默认回退值最匹配的本地化值
func (text Text) Pick(locale, base string) string {
	// 对密钥进行排序，使得同等接近的匹配具有稳定的顺序
	keys := data.MapKeys(text)
	sort.Strings(keys)
	candidates := make([]language.Tag, 0, len(keys))
	for _, key := range keys {
		parsed, ok := parseTag(key)
		if ok && parsed.String() == key && strings.TrimSpace(text[key]) != "" {
			candidates = append(candidates, parsed)
		}
	}
	if len(candidates) == 0 {
		return base
	}

	requested, err := language.Parse(locale)
	if err != nil || requested.IsRoot() {
		return base
	}
	_, index, confidence := language.NewMatcher(candidates).Match(requested)
	if confidence == language.No {
		return base
	}
	return text[candidates[index].String()]
}

// Hints 返回排序后的内容语言偏好设置
func Hints(raw string) string {
	if len(raw) > 512 {
		return ""
	}
	tags := []string{}
	for value := range strings.FieldsSeq(raw) {
		if tag := Tag(value); tag != "" {
			tags = append(tags, tag)
		}
	}
	return strings.Join(tags, " ")
}
