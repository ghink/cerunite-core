// Package i18n 本地化产品信息，绝不包含任意用户内容或协议标识符
package i18n

import (
	"context"
	_ "embed"
	"strconv"
	"strings"
	"sync"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"

	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// Chinese 标识简体中文界面语言
const Chinese = "zh-CN"

// English 指定英语界面语言
const English = "en"

type localeKey struct{}

// Normalise 将界面语言设置映射到一个支持的系统语言
func Normalise(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))

	if value == "en" || strings.HasPrefix(value, "en-") {
		return English
	}

	if value == "zh" || strings.HasPrefix(value, "zh-") {
		return Chinese
	}

	return ""
}

// WithLocale 将选定的接口语言附加到上下文中
func WithLocale(ctx context.Context, locale string) context.Context {
	return content.WithLocale(context.WithValue(ctx, localeKey{}, Normalise(locale)), locale)
}

// Locale 读取指定回退语言的接口语言
func Locale(ctx context.Context, fallback string) string {
	if value := Selected(ctx); value != "" {
		return value
	}

	if value := Normalise(fallback); value != "" {
		return value
	}

	return Chinese
}

// Selected 在协商之前返回协商到的语言或空值
func Selected(ctx context.Context) string {
	value, _ := ctx.Value(localeKey{}).(string)
	return value
}

// Negotiate 使用质量权重选择支持的界面语言
func Negotiate(header, fallback string) string {
	if len(header) > 1024 {
		return Normalise(fallback)
	}

	best, quality := "", -1.0

	for part := range strings.SplitSeq(header, ",") {
		fields := strings.Split(strings.TrimSpace(part), ";")
		locale := Normalise(fields[0])

		if locale == "" {
			continue
		}

		// 只接受受支持且权重大于零的语言，等权时保留请求中先出现的一项
		if q, valid := languageQuality(fields[1:]); valid && q > 0 && q > quality {
			best, quality = locale, q
		}
	}

	if best != "" {
		return best
	}

	return Normalise(fallback)
}

// languageQuality 读取一种语言范围的质量权重，并报告其参数是否有效
func languageQuality(parameters []string) (float64, bool) {
	quality := 1.0

	for _, parameter := range parameters {
		key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")

		if !ok || key != "q" {
			return 0, false
		}

		parsed, err := strconv.ParseFloat(value, 64)

		if err != nil || parsed < 0 || parsed > 1 || parsed != parsed {
			return 0, false
		}

		quality = parsed
	}

	return quality, true
}

// PreferredLocales 接受 OIDC 的 ui_locales 提示，按空格分隔的顺序读取语言标签
func PreferredLocales(value string) string {
	if len(value) > 512 {
		return ""
	}

	for tag := range strings.FieldsSeq(value) {
		if locale := Normalise(tag); locale != "" {
			return locale
		}
	}

	return ""
}

// Text 选择中文或英文界面文本
func Text(locale, zh, en string) string {
	if Normalise(locale) == English {
		return en
	}

	return zh
}

//go:embed errors.json
var errorCatalogue []byte

// loadMessages 解码不可变的目录，并对任何解析失败进行分类
var loadMessages = sync.OnceValues(func() (map[string]map[string]string, error) {
	var messages map[string]map[string]string
	if err := json.Unmarshal(errorCatalogue, &messages); err != nil {
		return nil, apperrors.WithCause(apperrors.ErrLocalisationInitialisation, err)
	}
	if len(messages) == 0 {
		return nil, apperrors.ErrLocalisationInitialisation
	}
	return messages, nil
})

// Init 在提供服务之前，验证嵌入的翻译结果
func Init() error {
	_, err := loadMessages()
	return err
}

// Error 将错误代码或 HTTP 状态键转换为选定的接口语言
func Error(locale, key string) string {
	if text, found := Translation(locale, key); found {
		return text
	}

	return key
}

// PasswordLength 在接口语言中描述策略限制
func PasswordLength(locale string, minimumCharacters, maximumBytes int) string {
	minimum, maximum := strconv.Itoa(minimumCharacters), strconv.Itoa(maximumBytes)
	return Text(locale, data.StrConcat("密码至少需要 ", minimum, " 个字符，且不能超过 ", maximum, " 字节。"),
		data.StrConcat("Use at least ", minimum, " characters and at most ", maximum, " bytes for your password."))
}

// Translation 返回某个密钥的目录文本，并报告该目录是否包含该密钥
func Translation(locale, key string) (string, bool) {
	language := Normalise(locale)

	if language == "" {
		language = Chinese
	}

	messages, err := loadMessages()
	if err != nil {
		return "", false
	}
	entry, found := messages[key]

	if !found || entry[language] == "" {
		return "", false
	}

	return entry[language], true
}

// Keys 返回错误目录中的每个密钥
func Keys() []string {
	messages, err := loadMessages()
	if err != nil {
		return nil
	}
	return data.MapKeys(messages)
}
