package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// TestLoginCodeDeliveryHistory 从登录请求发码，并通过管理 API 核对投递结果与重试限制
func TestLoginCodeDeliveryHistory(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newAdminUserFixture(t, base.app)
	browser := newCodeBrowser(t, base.app)
	phone := *codeRecoveryUser(t, "+14155550142", false).Phone
	var requests atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if requests.Add(1) == 1 {
			_, _ = io.WriteString(w, `{"code":200,"msg":"success","data":null}`)
		} else {
			_, _ = io.WriteString(w, `{"code":1001,"msg":"private gateway detail","data":null}`)
		}
	}))
	defer gateway.Close()
	sender := testutil.Connector(t, "sms", map[string]any{"endpoint": gateway.URL, "webhook_format": "logto"}, map[string]string{})

	// 首次被网关接受，再由同一网关以 HTTP 200 返回业务拒绝
	body := map[string]any{"identifier": phone, "purpose": "login"}
	sent := verificationRequest(t, browser, "en", "/auth/code", body, http.StatusOK)
	read := func(state, result string) map[string]any {
		rows := console.call("GET", data.StrConcat("/deliveries?endpoint_id=", sender.ID, "&state=", state), nil, 200)["items"].([]any)
		if len(rows) != 1 {
			t.Fatal("unexpected number of verification receipts", state, len(rows))
		}
		row := rows[0].(map[string]any)
		if row["kind"] != "sms" || row["purpose"] != "login" || row["endpoint_id"] != sender.ID ||
			row["attempts"] != float64(1) || row["last_status"] != float64(200) || row["last_result"] != result || row["event_id"] == sent.Data["challenge_id"] {
			t.Fatal("wrong delivery metadata", state)
		}
		return row
	}
	read("delivered", "accepted")
	clearDeliveryCooldown(t, phone)
	verificationRequest(t, browser, "en", "/auth/code", body, http.StatusServiceUnavailable)
	failed := read("failed", "provider_rejected")

	// 后台重试和定时任务都不能再次发送用户的验证码
	id := strconv.FormatInt(int64(failed["id"].(float64)), 10)
	console.call("POST", data.StrConcat("/deliveries/", id, "/retry"), nil, http.StatusConflict)
	if err := events.DrainMessages(t.Context()); err != nil || requests.Load() != 2 {
		t.Fatal("one-time code was dispatched again", err)
	}
}
