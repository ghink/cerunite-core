package apperrors

import (
	"errors"
	"strings"
	"testing"

	"go.gh.ink/toolbox/data"
)

// TestRejectedValueIdentifiesTheEntry 检查包装器是否保留了哨兵、字段以及一个有限的可打印值
func TestRejectedValueIdentifiesTheEntry(t *testing.T) {
	err := WithRejectedValue(ErrWebhookEventUnsupported, "events", "auth.*")
	var detail *RejectedValueError
	if !errors.Is(err, ErrWebhookEventUnsupported) || !errors.As(err, &detail) {
		t.Fatal("rejected value lost its classification", err)
	}
	if detail.Field != "events" || detail.Value != "auth.*" || err.Error() != ErrWebhookEventUnsupported.Error() {
		t.Fatalf("unexpected detail %q in %q with message %q", detail.Value, detail.Field, err.Error())
	}
	var context *ContextError
	if !errors.As(err, &context) || context.Operation != "validation.events" {
		t.Fatal("rejected value lost its operation context")
	}

	// 限制保留值并删除控制字符
	err = WithRejectedValue(ErrWebhookEventUnsupported, "events", data.StrConcat("line\r\nbreak\x00", strings.Repeat("x", 200)))
	if !errors.As(err, &detail) || len([]rune(detail.Value)) != 81 || strings.ContainsAny(detail.Value, "\r\n\x00") {
		t.Fatalf("rejected value was not bounded or cleaned: %q", detail.Value)
	}

	// 保持错误不变，无需有效的字段名称
	if WithRejectedValue(nil, "events", "x") != nil || WithRejectedValue(ErrWebhookEventUnsupported, "bad field", "x") != ErrWebhookEventUnsupported {
		t.Fatal("wrapper changed an absent error or accepted an invalid field name")
	}
}

// TestMailAuthenticationSentinelStaysInternal 验证 SMTP 机制故障是否被分类且不属于公开信息
func TestMailAuthenticationSentinelStaysInternal(t *testing.T) {
	err := WithContext(WithCause(ErrMailDelivery, ErrMailAuthenticationUnsupported), "message.smtp")
	if !errors.Is(err, ErrMailAuthenticationUnsupported) || !errors.Is(err, ErrMailDelivery) {
		t.Fatal("mail authentication failure lost its classification")
	}
	if ErrMailAuthenticationUnsupported.Public() || ErrMailAuthenticationUnsupported.Code() != "mail_authentication_unsupported" {
		t.Fatal("mail authentication failure must stay an internal fault with a stable code")
	}
}
