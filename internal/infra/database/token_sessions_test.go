package database

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"go.gh.ink/toolbox/data"
)

// TestTokenSessionContract 验证令牌会话契约
func TestTokenSessionContract(t *testing.T) {
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")
	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := data.StrConcat("token_contract_", security.UID())
	if _, err = admin.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE"))
	uri, err := url.Parse(dsn)

	if err != nil {
		t.Fatal(err)
	}
	query := uri.Query()
	query.Set("search_path", schema)
	uri.RawQuery = query.Encode()
	engine, err := Open(uri.String())
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()

	if err = Migrate(engine); err != nil {
		t.Fatal(err)
	}
	if err = Migrate(engine); err != nil {
		t.Fatal("migration is not idempotent", err)
	}
	uid, userID, clientID := security.UID(), security.UUID(), security.Token()
	if _, err = engine.Exec("INSERT INTO users(id,uid,email) VALUES(?,?,?)", userID, uid, "contract@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Exec("INSERT INTO oidc_clients(id,name,kind,redirects,logout_redirects) VALUES(?,?,'public','[]','[]')", clientID,
		"Current contract"); err != nil {
		t.Fatal(err)
	}
	// 来源浏览器会话自然过期后，归属信息依然有效
	// 每一行都必须显式记录归属信息，即使对应令牌已撤销
	source := security.Token()

	for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
		key := "id"
		if table == "oidc_refresh" {
			key = "hash"
		}
		for _, revoked := range []bool{false, true} {
			if _, err = engine.Exec(data.StrConcat(
				"INSERT INTO ", table, "(", key,
				",subject,client_id,family,data,expires_at,revoked) VALUES(?,?,?,?,?,now()+interval '1 hour',?)",
			),
				security.Token(), uid, clientID, "missing", fmt.Sprintf(`{"SessionID":%q}`, source), revoked); err == nil {
				t.Fatal("accepted missing source session", table, revoked)
			}

			for _, value := range []any{nil, "", "short", "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"} {
				if _, err = engine.Exec(
					data.StrConcat(
						"INSERT INTO ", table, "(", key,
						",subject,client_id,family,data,expires_at,revoked,session_id) VALUES(?,?,?,?,?,now()+interval '1 hour',?,?)",
					),
					security.Token(), uid, clientID, "invalid", "{}", revoked, value); err == nil {
					t.Fatal("accepted invalid source session", table, revoked, value)
				}
			}

			id := security.Token()
			if _, err = engine.Exec(
				data.StrConcat(
					"INSERT INTO ", table, "(", key,
					",subject,client_id,family,data,expires_at,revoked,session_id) VALUES(?,?,?,?,?,now()+interval '1 hour',?,?)",
				),
				id, uid, clientID, "valid", "{}", revoked, source); err != nil {
				t.Fatal("valid offline attribution rejected", err)
			}

			var got string
			if err = engine.DB().QueryRow(data.StrConcat("SELECT session_id FROM ", table, " WHERE ", key, "=$1"), id).Scan(&got); err != nil || got != source {
				t.Fatal("source attribution lost", got, err)
			}
		}
	}
}
