package handler

import (
	"net/http"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestAccountProfileRejectsAnOutdatedRevision 在调用者重新加载并重试之前，保持并发更改
func TestAccountProfileRejectsAnOutdatedRevision(t *testing.T) {
	fixture := newBoundaryFixture(t)
	session, response := fixture.api(t, "GET", "/auth/session", nil, fixture.accountOrigin, "")
	if session != http.StatusOK {
		t.Fatal("could not load the initial profile revision", session)
	}
	initial := response["data"].(map[string]any)["user"].(map[string]any)
	first := map[string]any{"expected_updated_at": initial["updated_at"], "profile": map[string]any{"locale": "en"}}
	status, response := fixture.api(t, "PATCH", "/account/profile", first, fixture.accountOrigin, fixture.csrf)
	if status != http.StatusOK {
		t.Fatal("first profile change failed", status)
	}
	stored := response["data"].(map[string]any)["user"].(map[string]any)
	if stored["updated_at"] == initial["updated_at"] {
		t.Fatal("the profile revision did not advance")
	}

	// 第二个标签页提交上一次修订中的字段
	second := map[string]any{"expected_updated_at": initial["updated_at"], "display_name": "Edited profile"}
	status, _ = fixture.api(t, "PATCH", "/account/profile", second, fixture.accountOrigin, fixture.csrf)
	if status != http.StatusConflict {
		t.Fatal("outdated profile change was not rejected", status)
	}

	// 使用最新版本，并保留原始标签的语言选择
	second["expected_updated_at"] = stored["updated_at"]
	status, response = fixture.api(t, "PATCH", "/account/profile", second, fixture.accountOrigin, fixture.csrf)
	if status != http.StatusOK {
		t.Fatal("rebased profile change failed", status)
	}
	saved := response["data"].(map[string]any)["user"].(map[string]any)
	if saved["display_name"] != second["display_name"] || saved["profile"].(map[string]any)["locale"] != "en" {
		t.Fatal("profile update replaced fields edited in another tab")
	}
}

// TestAccountProfileAvatar 需要一个活跃的个人信息，并在拒绝时保留该资料
func TestAccountProfileAvatar(t *testing.T) {
	fixture := newBoundaryFixture(t)
	const prefix = "http://localhost:8080/media/avatars/"
	avatar := data.StrConcat(prefix, seedPublicAvatar(t, fixture))
	other := &model.User{ID: security.UUID(), UID: security.UID()}
	email := data.StrConcat(other.UID, "@example.test")
	other.Email = &email
	if _, err := database.E.Insert(other); err != nil {
		t.Fatal(err)
	}

	// 在同一连接器中为另一个账号存储一个独立的活跃资产
	foreignID := security.UID()
	foreign := data.StrConcat(prefix, foreignID)
	const insert = `INSERT INTO media_assets(id,user_id,connector_id,object_key,url,state)
 SELECT ?,?,connector_id,?,?,'active' FROM media_assets WHERE url=?`
	if _, err := database.E.Exec(insert, foreignID, other.ID, data.StrConcat(foreignID, ".png"), foreign, avatar); err != nil {
		t.Fatal(err)
	}

	// 检查每个请求更改的协议状态及稳定的错误代码
	change := func(address string, want int) {
		t.Helper()
		status, result := fixture.api(t, "PATCH", "/account/profile", map[string]string{"avatar_url": address}, fixture.accountOrigin, fixture.csrf)
		if status != want || want == http.StatusBadRequest && result["error_code"] != "avatar_url_invalid" {
			t.Fatal("unexpected profile avatar result", status, result["error_code"])
		}
	}

	change(avatar, http.StatusOK)
	change(foreign, http.StatusBadRequest)
	change(data.StrConcat(prefix, security.UID()), http.StatusBadRequest)
	var user model.User
	if found, err := database.E.ID(fixture.u.ID).Get(&user); err != nil || !found || user.AvatarURL != avatar {
		t.Fatal("rejected change replaced the active avatar", err)
	}
	change("", http.StatusOK)
	change(avatar, http.StatusBadRequest)
}
