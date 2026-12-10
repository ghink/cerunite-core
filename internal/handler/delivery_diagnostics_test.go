package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// testDeliveryResultDiagnostics 验证持久的非 HTTP 结果能够到达管理 API
func testDeliveryResultDiagnostics(t *testing.T, request func(string, string, any, int) map[string]any) {
	t.Helper()
	var id int64
	err := database.E.DB().QueryRow("INSERT INTO delivery_jobs(kind,event_id,payload,state,last_result) VALUES('email',$1,'{}','failed','dns') RETURNING id",
		security.Token()).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	defer database.E.Exec("DELETE FROM delivery_jobs WHERE id=?", id)
	data := request("GET", "/deliveries?state=failed", nil, 200)
	for _, raw := range data["items"].([]any) {
		item := raw.(map[string]any)
		if item["id"] == float64(id) {
			if item["last_result"] != "dns" || item["last_status"] != float64(0) {
				t.Fatal("delivery result lost at the API boundary", item)
			}
			return
		}
	}
	t.Fatal("delivery record missing from the API", id, data)
}
