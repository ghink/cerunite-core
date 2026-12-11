package notify

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
)

// TestHTMLCodeMailDelivery 从真实的 SMTP 会话中解出纯文本和 HTML 两种正文
func TestHTMLCodeMailDelivery(t *testing.T) {
	loadMailConfig(t, true)
	settings := policy.Defaults()
	settings.BrandName = `示例 R&D <Demo>`
	settings.CodeMailTemplates["en"] = model.MailTemplate{
		Subject: "{{brand}} code", Body: "Verify: {{code}}",
		HTML: `<html><style>@media (min-width: 20px){p{font-weight:bold}}</style><p>{{brand}} <strong>{{code}}</strong></p></html>`,
	}
	email, err := RenderCode(settings, "en", "login", "082419")
	if err != nil {
		t.Fatal(err)
	}

	// 通过回环收件端获取实际发送的 MIME 正文
	server := &fakeSMTP{}
	cfg := startFakeSMTP(t, server)
	if err := sendSMTP(t.Context(), cfg, "person@example.test", email); err != nil {
		t.Fatal(err)
	}
	<-server.finished
	msg, err := mail.ReadMessage(strings.NewReader(server.message))
	if err != nil {
		t.Fatal(err)
	}
	typ, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || typ != "multipart/alternative" {
		t.Fatal(typ, err)
	}

	alternatives := multipart.NewReader(msg.Body, params["boundary"])
	for _, want := range []struct{ kind, content string }{
		{"text/plain", "Verify: 082419"}, {"text/html", "<p>示例 R&amp;D &lt;Demo&gt; <strong>082419</strong></p>"},
	} {
		part, err := alternatives.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(part)
		typ, params, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		if err != nil || typ != want.kind || params["charset"] != "UTF-8" || !strings.Contains(string(body), want.content) {
			t.Fatalf("unexpected %s part", want.kind)
		}
	}
	if _, err = alternatives.NextPart(); !errors.Is(err, io.EOF) {
		t.Fatal("unexpected MIME part")
	}
	if err := ValidateCodeHTML(`{{unexpected}}`); !errors.Is(err, apperrors.ErrTemplateVariableInvalid) {
		t.Fatal("unknown action accepted", err)
	}
}

// TestHTMLOnlyInlineLogo 通过回环 SMTP 核对纯文本验证码和仅附带一次的内嵌图片
func TestHTMLOnlyInlineLogo(t *testing.T) {
	loadMailConfig(t, true)
	var pngData bytes.Buffer
	encoder := png.Encoder{CompressionLevel: png.NoCompression}
	if err := encoder.Encode(&pngData, image.NewNRGBA(image.Rect(0, 0, 256, 128))); err != nil {
		t.Fatal(err)
	}
	logo := data.StrConcat(`<img alt="Logo" src="data:image/png;base64,`, base64.StdEncoding.EncodeToString(pngData.Bytes()), `">`)
	if len(logo) <= 64<<10 {
		t.Fatal("fixture must exceed the old HTML limit")
	}

	// 同一张图片在 HTML 中引用两次，实际邮件只应携带一份
	settings := policy.Defaults()
	settings.BrandName = "Example"
	settings.CodeMailTemplates["en"] = model.MailTemplate{Subject: "Code", HTML: data.StrConcat(logo, "<p>{{code}}</p>", logo)}
	email, err := RenderCode(settings, "en", "login", "007531")
	if err != nil {
		t.Fatal(err)
	}

	server := &fakeSMTP{}
	cfg := startFakeSMTP(t, server)
	if err := sendSMTP(t.Context(), cfg, "person@example.test", email); err != nil {
		t.Fatal(err)
	}
	<-server.finished
	message, err := mail.ReadMessage(strings.NewReader(server.message))
	if err != nil {
		t.Fatal(err)
	}

	// 依次核对纯文本验证码、HTML 引用和实际图片
	alternatives := mailParts(t, message.Header.Get("Content-Type"), "multipart/alternative", message.Body)
	plain := nextMailPart(t, alternatives, "text/plain")
	text, err := io.ReadAll(plain)
	if err != nil || !strings.Contains(string(text), "007531") || !strings.Contains(string(text), "Example") {
		t.Fatal("plain text fallback lost the code or brand", err)
	}
	related := nextMailPart(t, alternatives, "multipart/related")
	group := mailParts(t, related.Header.Get("Content-Type"), "multipart/related", related)
	rich, err := io.ReadAll(nextMailPart(t, group, "text/html"))
	if err != nil || !bytes.Contains(rich, []byte("<p>007531</p>")) || bytes.Contains(rich, []byte("data:")) {
		t.Fatal("HTML lost the code or retained the data URL", err)
	}

	picture := nextMailPart(t, group, "image/png")
	id := strings.TrimSuffix(strings.TrimPrefix(picture.Header.Get("Content-ID"), "<"), ">")
	if id == "" || bytes.Count(rich, []byte(data.StrConcat("cid:", id))) != 2 ||
		picture.Header.Get("Content-Disposition") != "inline" || picture.Header.Get("Content-Transfer-Encoding") != "base64" {
		t.Fatal("both image references must point to one inline MIME part")
	}
	decoded, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, picture))
	if err != nil || !bytes.Equal(decoded, pngData.Bytes()) {
		t.Fatal("embedded PNG changed in transit", err)
	}
	for _, parts := range []*multipart.Reader{group, alternatives} {
		if _, err := parts.NextPart(); !errors.Is(err, io.EOF) {
			t.Fatal("unexpected extra MIME part", err)
		}
	}
}

// mailParts 检查多部分邮件声明的类型和边界
func mailParts(t *testing.T, header, expected string, body io.Reader) *multipart.Reader {
	t.Helper()
	kind, params, err := mime.ParseMediaType(header)
	if err != nil || kind != expected || params["boundary"] == "" || kind == "multipart/related" && params["type"] != "text/html" {
		t.Fatal("invalid multipart metadata", kind, err)
	}
	return multipart.NewReader(body, params["boundary"])
}

// nextMailPart 按邮件声明的顺序读取指定媒体类型
func nextMailPart(t *testing.T, parts *multipart.Reader, expected string) *multipart.Part {
	t.Helper()
	part, err := parts.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	kind, _, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
	if err != nil || kind != expected {
		t.Fatal("unexpected MIME type", kind, err)
	}
	return part
}

// TestInlineLogoValidation 拒绝损坏或媒体类型不匹配的内嵌图片
func TestInlineLogoValidation(t *testing.T) {
	// 不转换的图片来源在原文中保持不变
	const other = `<img src="data:image/svg+xml,<svg/>"><img src="https://example.test/logo.png">`
	if rich, files, err := inlineMailImages(other); err != nil || rich != other || len(files) != 0 {
		t.Fatal("unconverted sources changed", err)
	}

	for _, src := range []string{"data:image/png;base64,???", "data:image/png;base64,R0lGODlh", "data:image/png;base64"} {
		if err := ValidateCodeHTML(data.StrConcat(`<img src="`, src, `">{{code}}`)); !errors.Is(err, apperrors.ErrMailTemplateInvalid) {
			t.Fatal("invalid inline image was accepted", err)
		}
	}
}
