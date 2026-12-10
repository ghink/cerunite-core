package admin

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// TestAuditClientFilter 接受完整的元数据标识符用于列出和导出
func TestAuditClientFilter(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	const prefix = "https://client.example/"
	id := data.StrConcat(prefix, strings.Repeat("a", cimd.MaxURLBytes-len(prefix)))
	if _, err := engine.Exec("INSERT INTO audits(event,client_id) VALUES('oidc.consent',?)", id); err != nil {
		t.Fatal(err)
	}

	filter := url.Values{"client_id": {id}}
	page := model.Page{Number: 1, Size: 25}
	rows, total, err := ListAudit(t.Context(), engine, filter, page)
	if err != nil || total != 1 || len(rows) != 1 || rows[0].ClientID != id {
		t.Fatal("missing audit record for the metadata identifier", err)
	}
	export, err := ExportAudit(t.Context(), engine, filter)
	if err != nil || !strings.Contains(string(export), id) {
		t.Fatal("export omitted the metadata identifier", err)
	}

	for _, invalid := range []url.Values{{"client_id": {data.StrConcat(id, "a")}}, {"event": {strings.Repeat("e", 129)}}} {
		if _, _, err := ListAudit(t.Context(), engine, invalid, page); !errors.Is(err, apperrors.ErrRequestInvalid) {
			t.Fatal("accepted an oversized audit filter", err)
		}
	}
}
