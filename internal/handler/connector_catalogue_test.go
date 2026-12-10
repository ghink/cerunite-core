package handler

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"go.gh.ink/toolbox/data"
)

// TestConnectorCataloguePagination 验证范围内的页面和外部连接器查找，通过受众进行
func TestConnectorCataloguePagination(t *testing.T) {
	base := newBoundaryFixture(t)
	console := newManagementFixture(t, base.app)
	console.seedConnectorCatalogue()
	id, secret := console.create()
	token := console.issue(id, secret)
	path := "/api/v1/admin/connectors"
	first := console.connectorCatalogue(data.StrConcat(path, "?category=messaging&enabled=true"), 1, 26)
	last := console.connectorCatalogue(data.StrConcat(path, "?category=messaging&enabled=true&page=2"), 2, 26)
	if len(first) != 25 || first[0]["id"] != "sender000001" || len(last) != 1 || last[0]["id"] != "sender000026" {
		t.Fatal("bounded connector directory lost stable order")
	}
	if last[0]["credentials_unavailable"] != true {
		t.Fatal("an unreadable connector was hidden instead of being repairable")
	}

	selected := "/connectors?ids=retired00001,sender000026&page_size=100"
	references := console.api(http.MethodGet, selected, nil, token, http.StatusOK).(map[string]any)
	if references["total"] != float64(2) || len(references["items"].([]any)) != 2 {
		t.Fatal("off-page or disabled selection disappeared from exact identifier lookup")
	}
	platforms := console.connectorCatalogue("/api/v1/admin/platforms?capability=wechat", 1, 1)
	if len(platforms) != 1 || platforms[0]["id"] != "platform0001" {
		t.Fatal("connector and platform scopes were mixed")
	}
	for _, suffix := range []string{"?page=0", "?category=other", "?enabled=maybe", "?ids=,sender000026", "?q=a&q=b"} {
		console.send(http.MethodGet, data.StrConcat(path, suffix), nil, "", true, "", "", nil, http.StatusBadRequest)
	}
}

// seedConnectorCatalogue 创建的服务连接器不仅限于一个页面和一个独立平台
func (fixture *managementFixture) seedConnectorCatalogue() {
	const emitSenders = `INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets,enabled)
	SELECT 'sender0000' || label,'smtp','email','Sender ' || label,'{}'::jsonb,
	CASE WHEN label='26' THEN 'private-fixture-envelope' ELSE '' END,true
	FROM (SELECT lpad(i::text,2,'0') AS label FROM generate_series(1,26) AS i) AS labels`
	fixture.exec(emitSenders)
	const other = `INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets,enabled)
	VALUES ('retired00001','smtp','email','Retired sender','{}','',false),
	('event0000001','webhook','webhook','Events','{}','',true),('platform0001','wechat','wechat','Platform','{}','',false)`
	fixture.exec(other)
}

// connectorCatalogue 验证页面元数据，独立类别计数和凭据脱敏
func (fixture *managementFixture) connectorCatalogue(path string, page, total int) []map[string]any {
	t := fixture.t
	t.Helper()
	data := fixture.send(http.MethodGet, path, nil, "", true, "", "", nil, http.StatusOK).(map[string]any)
	if data["page"] != float64(page) || data["page_size"] != float64(25) || data["total"] != float64(total) {
		t.Fatal("connector page metadata is incorrect")
	}
	counts := data["capability_counts"].(map[string]any)
	if strings.Contains(path, "category=messaging") && (counts["webhook"] != float64(1) || counts["email"] != float64(26)) {
		t.Fatal("category counts were taken from only the displayed category or page")
	}
	if strings.Contains(fmt.Sprint(data), "private-fixture-envelope") || len(data["drivers"].([]any)) == 0 {
		t.Fatal("connector page leaked a credential or omitted its available drivers")
	}
	items := []map[string]any{}
	for _, raw := range data["items"].([]any) {
		items = append(items, raw.(map[string]any))
	}
	return items
}
