package notify

import (
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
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
