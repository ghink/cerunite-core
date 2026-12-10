package admin

import (
	"context"
	"database/sql/driver"
	"errors"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// TestConnectorDirectorySnapshot 验证页面、总数量和类别数量在已承诺的插入中的情况
func TestConnectorDirectorySnapshot(t *testing.T) {
	writer := testutil.PostgreSQL(t)
	reader := snapshotReader(t, writer, "ORDER BY", func() error {
		_, err := writer.Exec("INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets) VALUES(?,?,?,?,'{}','')",
			"sender000001", "smtp", "email", "Snapshot sender")
		return err
	})
	filter := url.Values{"q": {"Snapshot sender"}, "category": {"messaging"}}
	for _, want := range []int64{0, 1} {
		result, err := ListConnectors(t.Context(), reader, filter, false)
		if err != nil {
			t.Fatal(err)
		}
		if rows := len(result.Items.([]connector.Public)); int64(rows) != want || result.Total != want || result.CapabilityCounts["email"] != want {
			t.Fatalf("expected %d senders, got %d rows, total %d and email count %d", want, rows, result.Total, result.CapabilityCounts["email"])
		}
	}
}

// TestApplicationPageReadsOneSnapshot 验证一个空页面在单次阅读中仍保持其总览
func TestApplicationPageReadsOneSnapshot(t *testing.T) {
	reads := 0
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			reads++
			return testutil.SQLRows([]string{"id", "total"}, []driver.Value{nil, int64(7)}), nil
		},
	})
	page, err := ListClients(context.Background(), engine, url.Values{"page": {"2"}})
	if err != nil || reads != 1 || page.Total != 7 || len(page.Items.([]applicationSummary)) != 0 {
		t.Fatal("empty application page did not retain its single snapshot", reads, page, err)
	}
}

// TestUserPageReadsOneSnapshot 验证一次查询中的 Unicode 字面搜索及其空页面总数
func TestUserPageReadsOneSnapshot(t *testing.T) {
	reads := 0
	prefix := strings.Repeat("界", 196)
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(_ context.Context, _ string, args []driver.NamedValue) (driver.Rows, error) {
			reads++
			if len(args) == 0 || args[0].Value != data.StrConcat("%", prefix, `'\_\%\\%`) {
				t.Fatal("search text did not reach the query as a literal pattern")
			}
			return testutil.SQLRows([]string{"id", "total"}, []driver.Value{nil, int64(25)}), nil
		},
	})
	page, err := ListUsers(t.Context(), engine, url.Values{"q": {data.StrConcat(prefix, `'_%\`)}, "page": {"2"}})
	if err != nil || reads != 1 || page.Total != 25 || len(page.Items.([]UserSummary)) != 0 {
		t.Fatal("directory window and total did not share a snapshot", reads, page, err)
	}
}

// TestUserDirectoryRejectsInvalidSearch 在到达存储之前，检查无法使用的搜索文本会失败
func TestUserDirectoryRejectsInvalidSearch(t *testing.T) {
	engine := testutil.SQLEngine(t, testutil.SQLFixture{})
	for _, sample := range []struct {
		query string
		want  error
	}{
		{strings.Repeat("界", 201), apperrors.ErrSearchTextTooLong},
		{"a\x00b", apperrors.ErrRequestInvalid},
		{"\xff", apperrors.ErrRequestInvalid},
	} {
		if _, err := ListUsers(t.Context(), engine, url.Values{"q": {sample.query}}); !errors.Is(err, sample.want) {
			t.Errorf("unexpected directory search classification: %v", err)
		}
	}
}

// TestDynamicApplicationPageReadsOneSnapshot 检查注册表计数和窗口共享情况，只需一个查询
func TestDynamicApplicationPageReadsOneSnapshot(t *testing.T) {
	reads := 0
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(context.Context, string, []driver.NamedValue) (driver.Rows, error) {
			reads++
			return testutil.SQLRows([]string{"total", "items"}, []driver.Value{int64(7), []byte("[]")}), nil
		},
	})
	items, total, err := ListDynamicClients(context.Background(), engine, model.Page{Number: 2, Size: 50})
	if err != nil || reads != 1 || total != 7 || items == nil || len(items) != 0 {
		t.Fatal("registry page did not retain its total in one read", err)
	}
}
