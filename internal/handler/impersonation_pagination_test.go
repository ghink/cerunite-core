package handler

import (
	"net/http"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"go.gh.ink/toolbox/data"
	"go.gh.ink/toolbox/xfmt"
)

// verifyHistoryPagination 检查稳定页面和超出之前固定结果限制的撤销操作
func (fixture *impersonationFixture) verifyHistoryPagination(t *testing.T) {
	t.Helper()
	_, older := fixture.mint(t)
	fixture.seedImpersonationHistory(t, older)

	for _, suffix := range []string{"?page=0", "?page=100001", "?page=1&page=2", "?page_size=50"} {
		fixture.request(t, fixture.adminReq(t, "GET", data.StrConcat(fixture.path, suffix), nil), http.StatusBadRequest)
	}
	fixture.historyPage(t, 1, 25, "history-51")
	fixture.historyPage(t, 2, 25, "history-26")
	tickets := fixture.historyPage(t, 3, 2, "history-01")
	item := tickets[1].(map[string]any)
	if item["id"] != older || item["revoked_at"] != nil {
		t.Fatal("the older pending ticket was missing from history")
	}
	fixture.historyPage(t, 4, 0, "")

	fixture.request(t, fixture.adminReq(t, "DELETE", data.StrConcat(fixture.path, "/", older), nil), http.StatusOK)
	item = fixture.historyPage(t, 3, 2, "history-01")[1].(map[string]any)
	if item["id"] != older || item["revoked_at"] == nil {
		t.Fatal("the older ticket was not marked revoked on its original page")
	}
}

// seedImpersonationHistory 插入与被撤销的、创建时间戳比待处理工单更新的行相关联
func (fixture *impersonationFixture) seedImpersonationHistory(t *testing.T, older string) {
	t.Helper()
	const seed = `INSERT INTO impersonation_tickets (id,token_hash,subject,actor,client_id,actor_stamp,subject_stamp,client_stamp,
	account_session_id,admin_session_id,scopes,challenge,reason,created_at,expires_at,revoked_at)
	SELECT 'history-' || label, 'history-hash-' || label, subject, actor, client_id, actor_stamp, subject_stamp, client_stamp,
	account_session_id,admin_session_id,scopes,challenge,reason,created_at + interval '1 second', expires_at, clock_timestamp()
	FROM impersonation_tickets CROSS JOIN (SELECT lpad(n::text,2,'0') AS label FROM generate_series(1,51) AS n) labels WHERE id=?`
	if _, err := database.E.Exec(seed, older); err != nil {
		t.Fatal(err)
	}
}

// historyPage 读取一个浏览器页面，并验证其元数据及首条记录
func (fixture *impersonationFixture) historyPage(t *testing.T, page, size int, first string) []any {
	t.Helper()
	path := fixture.path
	if page > 1 {
		path = xfmt.Sprintf("%s?page=%d", path, page)
	}
	envelope, _ := fixture.request(t, fixture.adminReq(t, "GET", path, nil), http.StatusOK)
	data := envelope["data"].(map[string]any)
	items := data["items"].([]any)
	if data["page"] != float64(page) || data["page_size"] != float64(25) || data["total"] != float64(52) || len(items) != size {
		t.Fatalf("history page %d has unexpected pagination metadata", page)
	}
	if first != "" && items[0].(map[string]any)["id"] != first {
		t.Fatalf("history page %d does not use the stable ticket order", page)
	}
	return items
}
