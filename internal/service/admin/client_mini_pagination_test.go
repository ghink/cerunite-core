package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
)

// TestClientMiniProgramPagination 检查应用程序清单中的过滤、提供方覆盖范围和作用域
func TestClientMiniProgramPagination(t *testing.T) {
	fixture := newPlatformFixture(t)
	fixture.adminRoutes.Get("/clients/:id/mini-programs", ClientMiniPrograms)
	fixture.seedConnectionPages(t)
	path := "/clients/mini/mini-programs"

	first := fixture.readMiniProgramPage(t, data.StrConcat(path, "?platform=wechat"), 1, 26)
	last := fixture.readMiniProgramPage(t, data.StrConcat(path, "?platform=wechat&page=2"), 2, 26)
	if len(first) != 25 || first[0]["id"] != "fixture-26" || len(last) != 1 || last[0]["id"] != "fixture-01" {
		t.Fatal("application connections did not follow stable pages")
	}
	searched := fixture.readMiniProgramPage(t, data.StrConcat(path, "?q=Named+connection+01&sort=oldest&page_size=50"), 1, 1)
	if len(searched) != 1 || searched[0]["id"] != "fixture-01" {
		t.Fatal("scoped connection search returned the wrong item")
	}
	filtered := fixture.readMiniProgramPage(t, data.StrConcat(path, "?platform=alipay"), 1, 1)
	if len(filtered) != 1 || filtered[0]["id"] != "fixture-alipay" {
		t.Fatal("connection platform filter selected the wrong item")
	}
	fixture.readMiniProgramPage(t, "/mini-programs", 1, 28)
	for _, suffix := range []string{"?page=0", "?platform=other", "?platform=wechat&platform=alipay"} {
		fixture.adminRequest(t, http.MethodGet, data.StrConcat(path, suffix), nil, http.StatusBadRequest)
	}
}

// seedConnectionPages 创建本页及无关的连接记录，并隐藏它们的私有凭据
func (fixture *platformFixture) seedConnectionPages(t *testing.T) {
	t.Helper()
	fixture.insert(t, &model.Client{ID: "other", Name: "Other", Kind: "public"})
	const seed = `INSERT INTO platform_connections (id,platform,client_id,name,app_id,component_app_id,access_mode,status,sealed_credentials)
	SELECT 'fixture-' || label,'wechat','mini','Named connection ' || label,'appid-' || label,'appid-' || label,
	'direct','revoked','private-fixture-credentials'
	FROM (SELECT lpad(i::text,2,'0') AS label FROM generate_series(1,26) AS i) AS labels`
	if _, err := fixture.engine.Exec(seed); err != nil {
		t.Fatal(err)
	}
	const other = `INSERT INTO platform_connections (id,platform,client_id,name,app_id,component_app_id,access_mode,status)
	VALUES ('fixture-alipay','alipay','mini','Alipay fixture','app-alipay','app-alipay','direct','revoked'),
	('fixture-other','wechat','other','Unrelated connection','app-other','app-other','direct','revoked')`
	if _, err := fixture.engine.Exec(other); err != nil {
		t.Fatal(err)
	}
}

// readMiniProgramPage 验证页面元数据、提供方的覆盖范围以及信息的脱敏处理
func (fixture *platformFixture) readMiniProgramPage(t *testing.T, path string, page, total int) []map[string]any {
	t.Helper()
	raw := fixture.adminRequest(t, http.MethodGet, path, nil, http.StatusOK)
	var result struct {
		Page      int              `json:"page"`
		Total     int              `json:"total"`
		Items     []map[string]any `json:"items"`
		Providers []map[string]any `json:"providers"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}

	if result.Page != page || result.Total != total || len(result.Providers) != 2 {
		t.Fatal("connection page metadata or providers are incomplete")
	}
	if result.Providers[0]["platform"] != "wechat" || result.Providers[1]["platform"] != "alipay" {
		t.Fatal("platform provider choices were filtered with connection rows")
	}
	if bytes.Contains(raw, []byte("private-fixture-credentials")) || bytes.Contains(raw, []byte("sealed_credentials")) {
		t.Fatal("connection page exposed credential material")
	}
	return result.Items
}
