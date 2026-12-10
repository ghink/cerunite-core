package handler

import (
	"fmt"
	"net/url"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"go.gh.ink/toolbox/data"
)

// readAdminCatalogue 请求管理员目录或详细端点信息
type readAdminCatalogue func(string, int) map[string]any

// TestAdministratorCataloguePagination 验证共享的浏览器和机器列表契约
func TestAdministratorCataloguePagination(t *testing.T) {
	issuer := newBoundaryFixture(t)
	console := newAdminUserFixture(t, issuer.app)
	machine := newManagementFixture(t, issuer.app)
	id, secret := machine.create()
	token := machine.issue(id, secret)
	seedAdministratorCatalogues(t)

	for _, audience := range []struct {
		name string
		read readAdminCatalogue
	}{
		{"browser", func(path string, status int) map[string]any { return console.call("GET", path, nil, status) }},
		{"machine", func(path string, status int) map[string]any {
			return machine.api("GET", path, nil, token, status).(map[string]any)
		}},
	} {
		t.Run(audience.name, func(t *testing.T) {
			checkApplicationPages(t, audience.read)
			checkConnectionPages(t, audience.read)
		})
	}
	local := console.call("GET", "/clients/catalogue-07/mini-programs", nil, 200)
	items := assertCataloguePage(t, local, 1, 25, 1, 1)
	if len(local) != 5 || items[0].(map[string]any)["id"] != "mini-catalogue-07" || len(local["providers"].([]any)) != 2 {
		t.Fatal("application settings lost the scoped connection view")
	}
}

// seedAdministratorCatalogues 创建足够多的相同时间戳记录以强制进行确定性的平局处理
func seedAdministratorCatalogues(t *testing.T) {
	t.Helper()
	created := time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC)
	for i := range 30 {
		id := fmt.Sprintf("catalogue-%02d", i)
		client := model.Client{ID: id, Name: "Catalogue application", Kind: "public", CreatedAt: created,
			ApplicationType: "spa", Disabled: i == 0, AllowImpersonation: i < 2}
		if i == 7 {
			client.ApplicationType = "native"
			client.NameI18n = content.Text{"fr": "Catalogue %_ traduit"}
		}
		if _, err := database.E.Insert(&client); err != nil {
			t.Fatal(err)
		}
		platform := "wechat"

		if i%2 == 0 {
			platform = "alipay"
		}

		const sql = "INSERT INTO platform_connections(id,platform,component_app_id,client_id,name,app_id,created_at) VALUES(?,?,?,?,?,?,?)"
		if _, err := database.E.Exec(
			sql, data.StrConcat("mini-", id), platform, "catalogue-component", id,
			"Catalogue connection", data.StrConcat("app-", id), created,
		); err != nil {
			t.Fatal(err)
		}
	}

	dynamic := model.Client{ID: "catalogue-dynamic", Name: "Catalogue dynamic application", Kind: "public", Dynamic: true,
		Redirects: []string{}, LogoutRedirects: []string{}, CreatedAt: created}
	if _, err := database.E.Insert(&dynamic); err != nil {
		t.Fatal(err)
	}
}

// checkApplicationPages 验证投影、字面搜索、服务器过滤器和应用详情
func checkApplicationPages(t *testing.T, read readAdminCatalogue) {
	t.Helper()
	const path = "/clients"
	for _, parameters := range []string{"page=0", "page=1&page=2", "page_size=26", "sort=display", "application_type=web", "disabled=yes", "unknown=1"} {
		read(data.StrConcat(path, "?", parameters), 400)
	}
	first := assertCataloguePage(t, read(data.StrConcat(path, "?q=catalogue"), 200), 1, 25, 30, 25)
	last := assertCataloguePage(t, read(data.StrConcat(path, "?q=catalogue&page=2"), 200), 2, 25, 30, 5)
	for index, item := range append(first, last...) {
		row := item.(map[string]any)
		if len(row) != 10 || row["client_id"] != fmt.Sprintf("catalogue-%02d", 29-index) ||
			row["redirect_uris"] == nil || row["allowed_scopes"] == nil {
			t.Fatal("application directory ordering or projected fields are incorrect")
		}
	}
	query := url.Values{"q": {"%_ traduit"}, "application_type": {"native"}, "page_size": {"50"}, "sort": {"name_descending"}}
	filtered := assertCataloguePage(t, read(data.StrConcat(path, "?", query.Encode()), 200), 1, 50, 1, 1)

	if filtered[0].(map[string]any)["client_id"] != "catalogue-07" {
		t.Fatal("literal translated application search returned the wrong result")
	}
	assertCataloguePage(t, read(data.StrConcat(path, "?q=%25_"), 200), 1, 25, 1, 1)
	eligible := assertCataloguePage(t, read(data.StrConcat(path, "?q=catalogue&allow_impersonation=true&disabled=false"), 200), 1, 25, 1, 1)
	if eligible[0].(map[string]any)["client_id"] != "catalogue-01" {
		t.Fatal("impersonation search included a disabled application")
	}
	assertCataloguePage(t, read(data.StrConcat(path, "?q=catalogue&page=3"), 200), 3, 25, 30, 0)
	if detail := read(data.StrConcat(path, "/catalogue-07"), 200); detail["messaging"] == nil || detail["branding"] == nil {
		t.Fatal("application editor data was missing from detail")
	}
	read(data.StrConcat(path, "/catalogue-dynamic"), 404)
	read(data.StrConcat(path, "/missing"), 404)
}

// checkConnectionPages 验证提供方的可用性、稳定的分页功能和字面连接过滤器
func checkConnectionPages(t *testing.T, read readAdminCatalogue) {
	t.Helper()
	const path = "/mini-programs"
	for _, parameters := range []string{"page=100001", "page_size=0", "platform=unregistered", "platform=alipay&platform=wechat", "unknown=1"} {
		read(data.StrConcat(path, "?", parameters), 400)
	}
	page := read(data.StrConcat(path, "?q=catalogue&sort=oldest&page=2"), 200)
	last := assertCataloguePage(t, page, 2, 25, 30, 5)
	if len(page["providers"].([]any)) != 2 || last[0].(map[string]any)["id"] != "mini-catalogue-25" {
		t.Fatal("connection catalogue lost provider status or its stable order")
	}
	filtered := assertCataloguePage(t, read(data.StrConcat(path, "?platform=alipay&q=app-catalogue-0&page_size=100"), 200), 1, 100, 5, 5)
	for _, item := range filtered {
		if item.(map[string]any)["platform"] != "alipay" {
			t.Fatal("connection catalogue ignored the platform filter")
		}
	}
	assertCataloguePage(t, read(data.StrConcat(path, "?q=%25_"), 200), 1, 25, 0, 0)
}

// assertCataloguePage 验证页面元数据并返回非空项数组
func assertCataloguePage(t *testing.T, result map[string]any, page, size, total, count int) []any {
	t.Helper()
	items, ok := result["items"].([]any)
	if !ok || len(items) != count || result["total"] != float64(total) || result["page"] != float64(page) || result["page_size"] != float64(size) {
		t.Fatalf("catalogue page length %d, total %v, page %v and size %v", len(items), result["total"], result["page"], result["page_size"])
	}
	return items
}
