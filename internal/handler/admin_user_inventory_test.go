package handler

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/toolbox/data"
)

// TestAdminUserInventoryPagination 验证一个账号在浏览器和机器上的有限视图
func TestAdminUserInventoryPagination(t *testing.T) {
	base := newBoundaryFixture(t)
	fixture := newAdminUserFixture(t, base.app)
	fixture.seedInventoryPages()
	machine := newManagementFixture(t, base.app)
	id, secret := machine.create()
	token := machine.issue(id, secret)

	detail := fixture.call(http.MethodGet, fixture.base, nil, http.StatusOK)
	if detail["session_count"] != float64(26) || detail["app_count"] != float64(26) {
		t.Fatal("profile inventory counts do not match the scoped records")
	}
	for _, field := range []string{"sessions", "apps", "platform_identities"} {
		if _, present := detail[field]; present {
			t.Fatal("profile response contains an unbounded inventory")
		}
	}

	for _, inventory := range []struct{ name, field string }{{"sessions", "id"}, {"apps", "client_id"}, {"identities", "id"}} {
		path := data.StrConcat(fixture.base, "/", inventory.name)
		first := fixture.call(http.MethodGet, path, nil, http.StatusOK)
		fixture.verifyInventoryPage(first, 1, 25, inventory.field, "inventory-26")
		last := fixture.call(http.MethodGet, data.StrConcat(path, "?page=2"), nil, http.StatusOK)
		fixture.verifyInventoryPage(last, 2, 1, inventory.field, "inventory-01")
		external := machine.api(http.MethodGet, data.StrConcat(path, "?page=2"), nil, token, http.StatusOK).(map[string]any)
		fixture.verifyInventoryPage(external, 2, 1, inventory.field, "inventory-01")

		fixture.call(http.MethodGet, data.StrConcat(path, "?page=2&page=3"), nil, http.StatusBadRequest)
		machine.api(http.MethodGet, data.StrConcat(path, "?page_size=100"), nil, token, http.StatusBadRequest)
		machine.api(http.MethodGet, path, nil, "", http.StatusUnauthorized)
	}
}

// seedInventoryPages 为该账号创建一条关联的活跃记录和一个过期的会话
func (fixture *adminUserFixture) seedInventoryPages() {
	t := fixture.t
	t.Helper()
	email := "inventory@example.test"
	user := model.User{ID: security.UUID(), UID: security.UID(), Email: &email, DisplayName: "Inventory account"}
	fixture.insert(&user)
	fixture.base = data.StrConcat("/users/", user.UID)
	now := time.Now().UTC().Truncate(time.Second)
	for index := 1; index <= 26; index++ {
		id := fmt.Sprintf("inventory-%02d", index)
		fixture.insert(&model.Session{ID: id, UserID: user.ID, TokenHash: security.Digest(id), CSRF: "private-fixture-csrf",
			Proof: model.NewAuthenticationProof(model.FactorPassword), Audience: "account", AuthTime: now, ExpiresAt: now.Add(time.Hour), CreatedAt: now})
		fixture.insert(&model.Client{ID: id, Name: id, Kind: "public"})
		fixture.insert(&identity.AccountIdentity{ID: id, UserID: user.ID, Platform: "wechat", AppID: id,
			SubjectKind: "openid", SubjectHash: "private-fixture-subject", CreatedAt: now})
		if _, err := database.E.Exec("INSERT INTO consents(user_id,client_id,scopes,created_at) VALUES (?,?,'[\"openid\"]',?)", user.ID, id, now); err != nil {
			t.Fatal(err)
		}
	}
	fixture.insert(&model.Session{ID: "old-session", UserID: user.ID, TokenHash: security.Digest("old-session"), CSRF: "old-fixture-csrf",
		Proof: model.NewAuthenticationProof(model.FactorPassword), Audience: "account", AuthTime: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)})
}

// verifyInventoryPage 检查稳定的分页设置以及是否存在私有记录字段
func (fixture *adminUserFixture) verifyInventoryPage(envelope map[string]any, page, count int, field, expected string) {
	t := fixture.t
	t.Helper()
	items := envelope["items"].([]any)
	if envelope["page"] != float64(page) || envelope["page_size"] != float64(25) || envelope["total"] != float64(26) || len(items) != count {
		t.Fatalf("inventory page %d has unexpected pagination metadata", page)
	}
	if items[0].(map[string]any)[field] != expected {
		t.Fatalf("inventory page %d lost stable record order", page)
	}
	for _, item := range items {
		row := item.(map[string]any)
		for _, name := range []string{"token_hash", "csrf", "user_id", "subject_hash"} {
			if _, present := row[name]; present {
				t.Fatal("inventory page exposed a private field")
			}
		}
	}
}
