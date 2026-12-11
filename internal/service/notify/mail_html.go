package notify

import (
	"html"
	"html/template"
	"net/url"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// codeMailValues 向 HTML 渲染器提供文本值，插入时按所在上下文转义
type codeMailValues struct {
	Brand, Code, Minutes, Purpose string
}

// ValidateCodeHTML 检查 HTML 邮件的占位符和渲染上下文
func ValidateCodeHTML(source string) error {
	rich, err := renderCodeHTML(source, codeMailValues{Code: "123456"})
	if err != nil {
		return err
	}
	_, _, err = inlineMailImages(rich)
	return err
}

// renderCodeHTML 只接受四种邮件占位符，不执行管理员输入的模板命令
func renderCodeHTML(source string, values codeMailValues) (string, error) {
	if strings.TrimSpace(source) == "" {
		return "", nil
	}

	var markup strings.Builder
	for {
		prefix, rest, found := strings.Cut(source, "{{")
		markup.WriteString(prefix)
		if !found {
			break
		}
		token, tail, closed := strings.Cut(rest, "}}")
		if !closed {
			return "", apperrors.ErrTemplateVariableInvalid
		}

		switch token {
		case "brand":
			markup.WriteString("{{.Brand}}")
		case "code":
			markup.WriteString("{{.Code}}")
		case "minutes":
			markup.WriteString("{{.Minutes}}")
		case "purpose":
			markup.WriteString("{{.Purpose}}")
		default:
			return "", apperrors.ErrTemplateVariableInvalid
		}
		source = tail
	}

	// 模板变量已映射到固定字段，由 HTML 渲染器按属性或文本位置转义
	tpl, err := template.New("email").Parse(markup.String())
	if err != nil {
		return "", apperrors.ErrMailTemplateInvalid
	}
	var output strings.Builder
	if err := tpl.Execute(&output, values); err != nil {
		return "", apperrors.ErrMailTemplateInvalid
	}
	return output.String(), nil
}

// SystemMailHTML 为内置安全通知和一次性链接邮件排版，不引入外部资源
func SystemMailHTML(text, actionURL string) string {
	target, err := url.Parse(actionURL)
	link := err == nil && target.Host != "" && (target.Scheme == "https" || target.Scheme == "http") && target.User == nil
	var body strings.Builder
	body.WriteString(`<div style="font-family:sans-serif;line-height:1.6">`)

	for line := range strings.SplitSeq(text, "\n") {
		if line == "" {
			continue
		}
		value := html.EscapeString(line)
		body.WriteString("<p>")
		if link && line == actionURL {
			body.WriteString(`<a href="`)
			body.WriteString(value)
			body.WriteString(`">`)
			body.WriteString(value)
			body.WriteString("</a>")
		} else {
			body.WriteString(value)
		}
		body.WriteString("</p>")
	}

	body.WriteString("</div>")
	return body.String()
}
