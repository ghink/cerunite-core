package handler

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"go.gh.ink/toolbox/xfmt"
)

// TestBrowserAccountInventoryPagination 验证稳定页面以及超出以往限制的记录访问权限
func TestBrowserAccountInventoryPagination(t *testing.T) {
	fixture := newBoundaryFixture(t)
	fixture.seedBrowserAccountInventory(t)
	first := fixture.browserAccountPage(t, "/sessions", 1, 102, 25)
	if first[0]["current"] != true || first[0]["method"] != "password" {
		t.Fatal("session summary lost the current device marker")
	}
	fixture.browserAccountPage(t, "/sessions", 6, 102, 0)

	for _, inventory := range []struct {
		path, key, id     string
		page, total, size int
	}{
		{"/sessions", "id", "inventory-001", 5, 102, 2},
		{"/apps", "client_id", "inventory-001", 2, 26, 1},
		{"/identities", "id", "inventory-001", 2, 26, 1},
		{"/personal-tokens", "id", "inventory-101", 5, 101, 1},
	} {
		items := fixture.browserAccountPage(t, inventory.path, inventory.page, inventory.total, inventory.size)
		last := items[len(items)-1]
		if last[inventory.key] != inventory.id {
			t.Fatalf("%s page omitted the older row", inventory.path)
		}

		for _, field := range []string{"user_id", "token_hash", "auth_stamp", "csrf", "authentication", "subject_hash"} {
			if _, present := last[field]; present {
				t.Fatal("account inventory returned a private field")
			}
		}
	}

	fixture.checkPersonalTokenUsability(t)
}

// checkPersonalTokenUsability 验证列表和轮换是否对当前账号凭据一致
func (fixture *boundaryFixture) checkPersonalTokenUsability(t *testing.T) {
	t.Helper()
	const renew = "UPDATE personal_tokens SET expires_at=clock_timestamp()+interval '1 day',revoked_at=NULL WHERE id IN (?,?)"
	metadataTestExec(t, renew, "inventory-001", "inventory-002")
	metadataTestExec(t, "UPDATE personal_tokens SET auth_stamp=? WHERE id=?", auth.CredentialStamp(fixture.u), "inventory-002")

	items := fixture.browserAccountPage(t, "/personal-tokens", 1, 101, 25)
	if items[0]["id"] != "inventory-002" || items[0]["usable"] != true || items[1]["usable"] != false {
		t.Error("the usable credential must precede inactive credentials")
	}
	status, _ := fixture.api(t, http.MethodPost, "/account/personal-tokens/inventory-001/rotate", nil, fixture.accountOrigin, fixture.csrf)
	if status != http.StatusNotFound {
		t.Errorf("rotating an inactive credential returned status %d", status)
	}
}

// seedBrowserAccountInventory 插入旧的保留令牌和具有稳定时间戳关联的活动会话
func (fixture *boundaryFixture) seedBrowserAccountInventory(t *testing.T) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Hour)
	for index := 1; index <= 101; index++ {
		id := fmt.Sprintf("inventory-%03d", index)
		session := &model.Session{ID: id, UserID: fixture.u.ID, Audience: "account", CSRF: "private-fixture-csrf",
			Proof: model.NewAuthenticationProof(model.FactorPassword), TokenHash: security.Digest(id),
			AuthTime: now, ExpiresAt: now.Add(4 * time.Hour), CreatedAt: now}
		if _, err := database.E.NoAutoTime().Insert(session); err != nil {
			t.Fatal(err)
		}
		const token = `INSERT INTO personal_tokens (id,user_id,name,token_hash,auth_stamp,created_at,expires_at,revoked_at)
		VALUES (?,?,'Old credential',?,repeat('a',64),?,?,?)`
		if _, err := database.E.Exec(token, id, fixture.u.ID, security.Digest(id), now, now.Add(time.Hour), now); err != nil {
			t.Fatal(err)
		}
	}
	fixture.seedBrowserAccountLinks(t, now)
}

// seedBrowserAccountLinks 插入跨多个页面的应用授权和平台身份信息
func (fixture *boundaryFixture) seedBrowserAccountLinks(t *testing.T, created time.Time) {
	t.Helper()
	for index := 1; index <= 26; index++ {
		id := fmt.Sprintf("inventory-%03d", index)
		client := &model.Client{ID: id, Kind: "public", Name: id, CreatedAt: created}
		linked := &identity.AccountIdentity{ID: id, UserID: fixture.u.ID, Platform: "wechat", AppID: id,
			SubjectKind: "openid", SubjectHash: "private-fixture-subject", CreatedAt: created}
		for _, row := range []any{client, linked} {
			if _, err := database.E.NoAutoTime().Insert(row); err != nil {
				t.Fatal(err)
			}
		}
		const grant = `INSERT INTO consents(user_id,client_id,scopes,created_at) VALUES (?,?,'["openid"]',?)`
		if _, err := database.E.Exec(grant, fixture.u.ID, id, created); err != nil {
			t.Fatal(err)
		}
	}
}

// browserAccountPage 验证一个授权的页面并解包其公开的行数据
func (fixture *boundaryFixture) browserAccountPage(t *testing.T, resource string, page, total, size int) []map[string]any {
	t.Helper()
	path := xfmt.Sprintf("/account%s?page=%d", resource, page)
	status, payload := fixture.api(t, http.MethodGet, path, nil, fixture.accountOrigin, "")
	if status != http.StatusOK {
		t.Fatalf("%s returned status %d", resource, status)
	}
	data := payload["data"].(map[string]any)
	rows := data["items"].([]any)
	if data["page"] != float64(page) || data["page_size"] != float64(25) || data["total"] != float64(total) || len(rows) != size {
		t.Fatalf("%s returned unexpected page metadata", resource)
	}
	items := make([]map[string]any, 0, size)
	for _, row := range rows {
		items = append(items, row.(map[string]any))
	}
	return items
}
