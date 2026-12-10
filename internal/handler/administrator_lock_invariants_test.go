package handler

import (
	"encoding/json"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestConcurrentAdministratorMembership 保护最后启用管理员，以应对队列中的破坏性更改
func TestConcurrentAdministratorMembership(t *testing.T) {
	for _, operation := range []string{"demote", "disable", "delete"} {
		t.Run(operation, func(t *testing.T) {
			// 在任一管理员被撤销之前，先保留原有的两个管理员权限
			f := newAdministratorLockFixture(t)
			second := newAdminUserFixture(t, f.console.app)
			other := &administratorLockFixture{t: t, console: second, machine: &managementFixture{
				app: second.app, actor: second.actor, session: second.actorSession, accountRaw: second.accountRaw, adminRaw: second.adminRaw,
			}}
			tx, err := database.E.DB().Begin()

			if err != nil {
				t.Fatal(err)
			}

			defer tx.Rollback()
			var pid int

			if err := tx.QueryRow("SELECT pg_backend_pid()").Scan(&pid); err != nil {
				t.Fatal(err)
			}

			if _, err := tx.Exec("SELECT pg_advisory_xact_lock($1)", database.AdministratorSetLockKey); err != nil {
				t.Fatal(err)
			}

			method, firstInput, secondInput := "PATCH", map[string]any{"admin": false}, map[string]any{"admin": false}

			if operation == "disable" {
				firstInput, secondInput = map[string]any{"disabled": true}, map[string]any{"disabled": true}
			}

			if operation == "delete" {
				method = "DELETE"
				firstInput, secondInput = map[string]any{"confirm_uid": second.actor.UID}, map[string]any{"confirm_uid": f.machine.actor.UID}
			}

			first := f.start("browser", method, data.StrConcat("/users/", second.actor.UID), firstInput)
			next := other.start("browser", method, data.StrConcat("/users/", f.machine.actor.UID), secondInput)
			waitAdministratorContenders(t, pid, 2)

			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}

			statuses := map[int]int{}
			statuses[f.await(first, 0).status]++
			statuses[other.await(next, 0).status]++

			if statuses[200] != 1 || statuses[401]+statuses[403] != 1 {
				t.Fatal("competing administrator changes escaped authority checks", statuses)
			}

			var active int

			if _, err := database.E.SQL("SELECT count(*) FROM users WHERE admin AND NOT disabled").Get(&active); err != nil || active != 1 {
				t.Fatal("last administrator invariant changed", active, err)
			}
		})
	}
}

// waitAdministratorContenders 在释放成员资格保护之前，观察每个排队中的变更
func waitAdministratorContenders(t *testing.T, pid, wanted int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)

	for time.Now().Before(deadline) {
		var count int

		if err := database.E.DB().QueryRow("SELECT count(*) FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))", pid).Scan(&count); err != nil {
			t.Fatal(err)
		}

		if count >= wanted {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("administrator mutations did not reach the membership guard")
}

// TestManagementCredentialCapacityIsAtomic 达到凭据数量上限时，仅将并发创建操作串行处理
func TestManagementCredentialCapacityIsAtomic(t *testing.T) {
	f := newAdministratorLockFixture(t)
	const query = `INSERT INTO management_credentials(id,name,secret_hash,created_by,expires_at)
		SELECT 'mc_'||replace(gen_random_uuid()::text,'-',''),'Capacity fixture',repeat('a',64),?,now()+interval '1 day'
		FROM generate_series(1,98)`

	if _, err := database.E.Exec(query, f.machine.actor.UID); err != nil {
		t.Fatal(err)
	}

	first := f.start("browser", "POST", "/management-credentials", map[string]any{"name": "First competing worker", "expires_in_days": 1})
	second := f.start("browser", "POST", "/management-credentials", map[string]any{"name": "Second competing worker", "expires_in_days": 1})
	statuses := map[int]int{}
	statuses[f.await(first, 0).status]++
	statuses[f.await(second, 0).status]++

	if statuses[201] != 1 || statuses[409] != 1 {
		t.Fatal("credential capacity was not retained", statuses)
	}

	var count int

	if _, err := database.E.SQL("SELECT count(*) FROM management_credentials WHERE revoked_at IS NULL AND expires_at>clock_timestamp()").Get(
		&count,
	); err != nil || count != 100 {
		t.Fatal("credential capacity exceeded", count, err)
	}
}

// TestManagementCredentialConcurrentRotation 推进每个已提交的凭据版本，仅保留最新的密钥
func TestManagementCredentialConcurrentRotation(t *testing.T) {
	f := newAdministratorLockFixture(t)
	path := data.StrConcat("/management-credentials/", f.machine.id, "/rotate")
	first, second := f.start("browser", "POST", path, map[string]any{}), f.start("browser", "POST", path, map[string]any{})
	revisions := map[int64]string{}

	for _, result := range []administratorLockResult{f.await(first, 200), f.await(second, 200)} {
		var envelope struct {
			Data struct {
				Secret     string `json:"client_secret"`
				Credential struct {
					Revision int64 `json:"revision"`
				} `json:"credential"`
			} `json:"data"`
		}

		if err := json.Unmarshal(result.body, &envelope); err != nil {
			t.Fatal(err)
		}

		revisions[envelope.Data.Credential.Revision] = envelope.Data.Secret
	}

	if len(revisions) != 2 || revisions[2] == "" || revisions[3] == "" || revisions[2] == revisions[3] {
		t.Fatal("credential rotations reused a revision")
	}

	var record struct {
		Revision   int64
		SecretHash string `xorm:"'secret_hash'"`
	}

	if _, err := database.E.SQL("SELECT revision,secret_hash FROM management_credentials WHERE id=?", f.machine.id).Get(&record); err != nil {
		t.Fatal(err)
	}

	if record.Revision != 3 || record.SecretHash != security.Digest(revisions[3]) || record.SecretHash == security.Digest(revisions[2]) {
		t.Fatal("the final revision does not identify the sole current secret")
	}
}
