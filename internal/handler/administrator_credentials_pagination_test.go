package handler

import (
	"net/http"
	"testing"
)

// TestAdministratorCredentialPagination 优先保留活跃的凭据，并公开较旧的终端历史记录
func TestAdministratorCredentialPagination(t *testing.T) {
	base := newBoundaryFixture(t)
	fixture := newManagementFixture(t, base.app)
	const terminal = `INSERT INTO management_credentials (id,name,secret_hash,created_by,created_at,expires_at,revoked_at)
	SELECT 'terminal-' || lpad(i::text,3,'0'), 'Retired credential', repeat('f',64), ?,
	statement_timestamp() - interval '1 day', statement_timestamp() + interval '1 day', statement_timestamp()
	FROM generate_series(1,205) AS i`
	fixture.exec(terminal, fixture.actor.UID)
	const active = `INSERT INTO management_credentials (id,name,secret_hash,created_by,created_at,expires_at)
	SELECT id, 'Active credential', repeat('e',64), ?, statement_timestamp() - interval '2 days',
	statement_timestamp() + interval '1 day' FROM (VALUES ('live-b'),('live-a')) AS fixture(id)`
	fixture.exec(active, fixture.actor.UID)

	first := fixture.credentialHistoryPage("", 1, 25)
	if first[0].(map[string]any)["client_id"] != "live-a" || first[1].(map[string]any)["client_id"] != "live-b" ||
		first[2].(map[string]any)["client_id"] != "terminal-001" {
		t.Fatal("active credentials did not precede newer revoked records in stable order")
	}
	older := fixture.credentialHistoryPage("?page=9", 9, 7)
	if older[0].(map[string]any)["client_id"] != "terminal-199" || older[6].(map[string]any)["client_id"] != "terminal-205" {
		t.Fatal("credential history was truncated")
	}
	fixture.credentialHistoryPage("?page=10", 10, 0)
	for _, suffix := range []string{"?page=0", "?page=1&page=2", "?page_size=50"} {
		fixture.browser(http.MethodGet, suffix, nil, http.StatusBadRequest)
	}
}

// credentialHistoryPage 检查请求的历史页面中的分页信息和密钥是否存在
func (fixture *managementFixture) credentialHistoryPage(suffix string, page, count int) []any {
	t := fixture.t
	t.Helper()
	data := fixture.browser(http.MethodGet, suffix, nil, http.StatusOK)
	items := data["items"].([]any)
	if data["page"] != float64(page) || data["page_size"] != float64(25) || data["total"] != float64(207) || len(items) != count {
		t.Fatalf("credential history page %d has unexpected pagination metadata", page)
	}
	for _, raw := range items {
		row := raw.(map[string]any)
		for _, key := range []string{"secret_hash", "secret", "client_secret"} {
			if _, found := row[key]; found {
				t.Fatal("credential history exposed secret material")
			}
		}
	}
	return items
}
