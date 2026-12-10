package handler

import (
	"testing"

	"go.gh.ink/toolbox/data"
)

// TestAdministratorListsShareOnePageEnvelope 验证每个分页控制台列表的页码、页面大小和页面有效性
func TestAdministratorListsShareOnePageEnvelope(t *testing.T) {
	base := newBoundaryFixture(t)
	actor := newAdminUserFixture(t, base.app)
	sizes := map[string]float64{
		"/users": 25,
		data.StrConcat("/users/", actor.actor.UID, "/audit"): 25,
		"/audit":             50,
		"/deliveries":        50,
		"/deletion-requests": 20,
		"/dynamic-clients":   50,
	}

	for path, size := range sizes {
		page := actor.call("GET", data.StrConcat(path, "?page=2"), nil, 200)
		_, listed := page["items"].([]any)
		_, counted := page["total"].(float64)

		if !listed || !counted || page["page"] != float64(2) || page["page_size"] != size {
			t.Fatal("paged list does not state its records, total, page and page size", path, page)
		}

		// 页码无效时直接拒绝请求
		for _, query := range []string{"?page=0", "?page=x", "?page=100001", "?page=1&page=2"} {
			actor.call("GET", data.StrConcat(path, query), nil, 400)
		}
	}
}
