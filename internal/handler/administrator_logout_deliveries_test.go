package handler

import (
	"net/http"
	"testing"

	"go.gh.ink/toolbox/data"
)

// TestAdministratorLogoutDeliveryPagination 在不暴露投递权限的情况下检索旧的失败记录
func TestAdministratorLogoutDeliveryPagination(t *testing.T) {
	base := newBoundaryFixture(t)
	fixture := newManagementFixture(t, base.app)
	const seed = `INSERT INTO oidc_logout_jobs (sid,subject,client_id,logout_version,endpoint,state,last_result)
	SELECT 'delivery-fixture-' || i, 'private-fixture-subject', ?, 1, 'https://receiver.example.test/logout',
	CASE WHEN i = 1 THEN 'failed' ELSE 'delivered' END, CASE WHEN i = 1 THEN 'timeout' ELSE 'ok' END
	FROM generate_series(1,51) AS i ORDER BY i`
	fixture.exec(seed, base.client.ID)
	fixture.exec(`INSERT INTO oidc_logout_jobs (sid,subject,client_id,logout_version,endpoint,state)
	VALUES ('other-delivery','other-subject','other-client',1,'https://other.example.test/logout','delivered')`)
	path := data.StrConcat("/api/v1/admin/clients/", base.client.ID, "/logout-deliveries")

	first := fixture.logoutDeliveryPage(path, "", 1, 25)
	second := fixture.logoutDeliveryPage(path, "?page=2", 2, 25)
	older := fixture.logoutDeliveryPage(path, "?page=3", 3, 1)[0].(map[string]any)
	firstID := first[0].(map[string]any)["id"].(float64)
	secondID := second[0].(map[string]any)["id"].(float64)
	if firstID-secondID != 25 || secondID-older["id"].(float64) != 25 {
		t.Fatal("delivery pages did not follow descending identifiers")
	}
	if older["state"] != "failed" || older["last_result"] != "timeout" {
		t.Fatal("the older delivery failure was missing")
	}
	fixture.logoutDeliveryPage(path, "?page=4", 4, 0)
	for _, suffix := range []string{"?page=0", "?page=100001", "?page=1&page=2", "?page_size=50"} {
		fixture.send(http.MethodGet, data.StrConcat(path, suffix), nil, "", true, "", "", nil, http.StatusBadRequest)
	}
}

// logoutDeliveryPage 验证一个浏览器页面及其被隐去的行形态
func (fixture *managementFixture) logoutDeliveryPage(path, suffix string, page, count int) []any {
	t := fixture.t
	t.Helper()
	data := fixture.send(http.MethodGet, data.StrConcat(path, suffix), nil, "", true, "", "", nil, http.StatusOK).(map[string]any)
	items := data["items"].([]any)
	if data["page"] != float64(page) || data["page_size"] != float64(25) || data["total"] != float64(51) || len(items) != count {
		t.Fatalf("delivery history page %d has unexpected pagination metadata", page)
	}
	for _, raw := range items {
		row := raw.(map[string]any)
		for _, key := range []string{"id", "state", "attempts", "last_result", "updated_at", "next_attempt_at"} {
			if len(row) != 6 || row[key] == nil {
				t.Fatal("delivery history contains an unexpected response field")
			}
		}
	}
	return items
}
