package handler

import (
	"context"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/geolocation"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/personal"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm/contexts"
)

// pageSnapshotHook 在读取其表表的第一次之后，提交一个测试数据变更
type pageSnapshotHook struct {
	table  string
	change func()
}

// BeforeProcess 保留原始事务上下文
func (h *pageSnapshotHook) BeforeProcess(query *contexts.ContextHook) (context.Context, error) {
	return query.Ctx, nil
}

// AfterProcess 在首次读取后，通过单独的连接更改实时集合
func (h *pageSnapshotHook) AfterProcess(query *contexts.ContextHook) error {
	statement := strings.ToLower(strings.ReplaceAll(query.SQL, `"`, ""))
	if h.change != nil && strings.Contains(statement, data.StrConcat("from ", h.table)) {
		h.change()
		h.change = nil
	}
	return nil
}

// verifySessionSnapshot 验证并发的到期时间，不能从记录中分割计数
func (fixture *personalFixture) verifySessionSnapshot(id string) {
	t := fixture.t
	t.Helper()
	reader, err := database.Open(database.E.DataSourceName())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	hook := &pageSnapshotHook{table: "sessions", change: func() {
		fixture.exec("UPDATE sessions SET expires_at=statement_timestamp() WHERE id=?", id)
	}}
	reader.AddHook(hook)

	// 在独立提交的过期时间前后，读取整个测试数据
	request := personal.Request{Bearer: fixture.pat, Address: "127.0.0.1"}
	resolver := new(geolocation.Resolver)
	for _, want := range []int64{54, 53} {
		result, err := personal.ReadSessions(t.Context(), reader, request, model.Page{Number: 1, Size: 100}, resolver.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		page := result.Data.(model.PageResult)
		if hook.change != nil || page.Total != want || int64(len(page.Items.([]map[string]any))) != want {
			t.Fatal("session records and total did not share a snapshot")
		}
	}
}

// TestPersonalTokenPageSnapshot 在并发插入过程中，验证页面为空及其总数
func TestPersonalTokenPageSnapshot(t *testing.T) {
	base := newBoundaryFixture(t)
	reader, err := database.Open(database.E.DataSourceName())
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	// 通过独立连接创建一个活跃的个人信息凭据
	insert := func() {
		id := security.Token()
		const query = "INSERT INTO personal_tokens(id,user_id,name,token_hash,auth_stamp,expires_at) VALUES (?,?,?,?,?,now()+interval '1 day')"
		metadataTestExec(t, query, id, base.u.ID, "fixture", security.Digest(id), auth.CredentialStamp(base.u))
	}
	insert()
	hook := &pageSnapshotHook{table: "personal_tokens", change: insert}
	reader.AddHook(hook)

	for _, want := range []int64{1, 2} {
		rows, total, err := personal.ListBrowserTokens(t.Context(), reader, base.u, 1, 1)
		if err != nil || hook.change != nil || total != want || int64(len(rows)) != want-1 {
			t.Fatal("personal token records and total did not share a snapshot", err, total, len(rows))
		}
		if len(rows) != 0 && (!rows[0].Usable || rows[0].Name != "fixture") {
			t.Fatal("personal token metadata changed")
		}
	}
}
