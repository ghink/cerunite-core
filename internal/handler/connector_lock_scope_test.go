package handler

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"go.gh.ink/toolbox/data"
)

// TestIndependentConnectorMutationsSharePolicyGuard 验证分别更新两个连接器时都必须遵守设置的并发写入保护
func TestIndependentConnectorMutationsSharePolicyGuard(t *testing.T) {
	f := newAdministratorLockFixture(t)
	configuration := map[string]any{"host": "mail.example.test", "port": 587, "tls": "starttls", "from": "sender@example.test"}
	input := map[string]any{"kind": "smtp", "name": "First connector", "enabled": true, "configuration": configuration}
	first := f.console.call("POST", "/connectors", input, 200)
	input["name"] = "Second connector"
	second := f.console.call("POST", "/connectors", input, 200)
	tx, err := database.E.DB().Begin()

	if err != nil {
		t.Fatal(err)
	}

	defer tx.Rollback()
	var pid int

	if err := tx.QueryRow("SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}

	if _, err := tx.Exec("SELECT id FROM connectors WHERE id=$1 FOR UPDATE", first["id"]); err != nil {
		t.Fatal(err)
	}

	update := map[string]any{"kind": "smtp", "name": "Renamed first", "enabled": true, "revision": 1, "configuration": configuration}
	blocked := f.start("browser", "PATCH", data.StrConcat("/connectors/", first["id"].(string)), update)
	waitReauthenticationLock(t, pid)
	other := map[string]any{"kind": "smtp", "name": "Renamed second", "enabled": false, "revision": 1, "configuration": configuration}
	f.await(f.start("browser", "PATCH", data.StrConcat("/connectors/", second["id"].(string)), other), 200)

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	f.await(blocked, 200)
}

// TestConnectorCapacityIsAtomic 在并发管理员创建时，保留连接器目录限制
func TestConnectorCapacityIsAtomic(t *testing.T) {
	f := newAdministratorLockFixture(t)
	const query = `INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets,enabled)
		SELECT substr(replace(gen_random_uuid()::text,'-',''),1,12),'webhook','webhook','Capacity fixture','{}','',false
		FROM generate_series(1,98)`

	if _, err := database.E.Exec(query); err != nil {
		t.Fatal(err)
	}

	configuration := map[string]any{"host": "mail.example.test", "port": 587, "tls": "starttls", "from": "sender@example.test"}
	input := map[string]any{"kind": "smtp", "name": "Competing sender", "enabled": true, "configuration": configuration}
	first, second := f.start("browser", "POST", "/connectors", input), f.start("browser", "POST", "/connectors", input)
	statuses := map[int]int{}
	statuses[f.await(first, 0).status]++
	statuses[f.await(second, 0).status]++

	if statuses[200] != 1 || statuses[409] != 1 {
		t.Fatal("connector capacity was not retained", statuses)
	}

	var count int

	if _, err := database.E.SQL("SELECT count(*) FROM connectors").Get(&count); err != nil || count != 100 {
		t.Fatal("connector catalogue exceeded its capacity", count, err)
	}
}
