package events

import (
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"go.gh.ink/toolbox/data"
)

// TestEarlierLinkMail 在显式链接引用之前写入的待处理消息的引用被恢复
func TestEarlierLinkMail(t *testing.T) {
	raw := security.Token()
	digest := security.Digest(raw)
	for _, locale := range []string{"en", "zh-CN"} {
		subject, body := notify.LinkMail(locale, "reset", data.StrConcat("https://account.example.test/link#token=", raw), time.Minute)
		mail := Mail{Purpose: "reset", Subject: subject, Body: body}
		if mail.linkDigest() != digest {
			t.Fatal("earlier message lost its link reference")
		}
	}
}

// TestLinkMailAvailability 验证排队链接的接收方、目的、有效期和消耗情况
func TestLinkMailAvailability(t *testing.T) {
	engine := outcomeFixture(t)
	mail := Mail{Purpose: "reset", To: "recipient@example.test", LinkHash: security.Digest(security.Token())}
	const insert = "INSERT INTO one_time_links(hash,purpose,email,expires_at) VALUES(?,?,?,clock_timestamp()+interval '10 minutes')"
	if _, err := engine.Exec(insert, mail.LinkHash, mail.Purpose, mail.To); err != nil {
		t.Fatal(err)
	}

	// 在更改保存的链接之前，请先检查原始的投递绑定
	requireMailAvailability(t, mail, true)
	other := mail
	other.Purpose = "login"
	requireMailAvailability(t, other, false)
	other = mail
	other.To = "different@example.test"
	requireMailAvailability(t, other, false)

	// 过期后和之后消费会分别独立地取消消息
	for _, statement := range []string{
		"UPDATE one_time_links SET expires_at=clock_timestamp()-interval '1 second' WHERE hash=?",
		"UPDATE one_time_links SET expires_at=clock_timestamp()+interval '10 minutes',used_at=clock_timestamp() WHERE hash=?",
	} {
		if _, err := engine.Exec(statement, mail.LinkHash); err != nil {
			t.Fatal(err)
		}
		requireMailAvailability(t, mail, false)
	}
}

// requireMailAvailability 验证一条待排队消息是否符合预期资格
func requireMailAvailability(t *testing.T, message Mail, expected bool) {
	t.Helper()
	if live, err := message.deliverable(t.Context()); err != nil || live != expected {
		t.Fatal("unexpected mail eligibility", live, err)
	}
}
