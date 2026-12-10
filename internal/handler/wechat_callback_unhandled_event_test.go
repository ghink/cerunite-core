package handler

// cspell:ignore fasteregister

import (
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestWechatCallbackAcknowledgesUnhandledEvents 验证另一种已确认的事件被确认一次，并且不会产生任何变化
func TestWechatCallbackAcknowledgesUnhandledEvents(t *testing.T) {
	f := newCallbackFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	var before string
	const credentials = "SELECT sealed_credentials FROM platform_components WHERE platform='wechat' AND component_app_id=$1"

	// 首先存储票据，这样组件就有凭据了，事件可能会发生变化
	ticket := testutil.WechatEventXML(f.component.AppID, now, "component_verify_ticket", "<ComponentVerifyTicket>stored-ticket-secret</ComponentVerifyTicket>")
	query, raw := f.component.Sign(t, ticket, f.component.AppID, now)

	if status, body, _ := f.send("POST", query.Encode(), string(raw)); status != 200 || body != "success" {
		t.Fatal("ticket event not acknowledged", status)
	}

	if err := database.E.DB().DB.QueryRow(credentials, f.component.AppID).Scan(&before); err != nil || before == "" {
		t.Fatal("ticket not stored", err)
	}

	// 连续两次传递相同类型的未处理事件
	plain := testutil.WechatEventXML(f.component.AppID, now, "notify_third_fasteregister", "<appid>wx0123456789abcdef</appid><status>0</status>")
	query, raw = f.component.Sign(t, plain, f.component.AppID, now)

	for range 2 {
		if status, body, policy := f.send("POST", query.Encode(), string(raw)); status != 200 || body != "success" || policy != "no-store" {
			t.Fatal("unhandled verified event not acknowledged", status, body)
		}
	}

	var receipts int
	var after string

	if err := database.E.DB().DB.QueryRow("SELECT count(*) FROM platform_event_receipts").Scan(&receipts); err != nil || receipts != 2 {
		t.Fatal("ticket and unhandled event did not leave exactly one receipt each", receipts, err)
	}

	if err := database.E.DB().DB.QueryRow(credentials, f.component.AppID).Scan(&after); err != nil || after != before {
		t.Fatal("unhandled event changed the component credentials", err)
	}

	// 即使签名被伪造，同一事件仍然会被拒绝
	query.Set("msg_signature", strings.Repeat("0", 40))

	if status, body, _ := f.send("POST", query.Encode(), string(raw)); status != 400 || body == "success" {
		t.Fatal("unsigned unhandled event acknowledged", status)
	}
}
