package dynamic

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// expiredRegistration 保留未使用的已验证应用程序，其缓存文档已过期
func expiredRegistration(t *testing.T, db *sql.DB, id string) *Snapshot {
	t.Helper()
	snapshot, err := commitSnapshot(context.Background(), id, 2, nil, document(id, "Unused"))

	if err != nil {
		t.Fatal(err)
	}

	mustExec(t, db, "UPDATE oidc_client_metadata SET fetched_at=now()-interval '3 days',expires_at=now()-interval '2 days' WHERE client_id=$1", id)
	return snapshot
}

// deleteRegistration 执行管理员和管理路由所使用的相同版本化的删除操作
func deleteRegistration(t *testing.T, db *sql.DB, snapshot *Snapshot, commit bool) error {
	t.Helper()
	tx, err := db.Begin()

	if err != nil {
		t.Fatal(err)
	}

	defer tx.Rollback()

	if _, err := DeleteUnusedSQL(context.Background(), tx, snapshot.ID, snapshot.Version); err != nil {
		return err
	}

	if commit {
		return tx.Commit()
	}

	return tx.Rollback()
}

// TestUnusedRegistrationRemoval 在不恢复旧注册状态的情况下重新申请容量
func TestUnusedRegistrationRemoval(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	const id = "https://unused.example/metadata"
	snapshot := expiredRegistration(t, db, id)

	if err := deleteRegistration(t, db, snapshot, false); err != nil {
		t.Fatal(err)
	}

	if current, err := read(context.Background(), db, id, false); err != nil || current == nil {
		t.Fatal("rolled-back deletion removed the application", err)
	}

	if err := deleteRegistration(t, db, snapshot, true); err != nil {
		t.Fatal(err)
	}

	var count int

	if err := db.QueryRow("SELECT count(*) FROM oidc_clients WHERE id=$1", id).Scan(&count); err != nil || count != 0 {
		t.Fatal("unused registration still consumed a client slot", err)
	}

	recreated, err := commitSnapshot(context.Background(), id, 2, nil, document(id, "Rediscovered"))

	if err != nil || recreated.ID == snapshot.ID || recreated.Version != 1 {
		t.Fatal("rediscovery restored an old registration identity", err)
	}
}

// protectRegistration 存在一种原因，使得自动或手动移除操作必须保留某个应用
func protectRegistration(t *testing.T, db *sql.DB, snapshot *Snapshot, kind string) {
	t.Helper()

	if kind == "blocked" || kind == "fresh" {
		if kind == "blocked" {
			mustExec(t, db, "UPDATE oidc_client_metadata SET blocked=true WHERE client_id=$1", snapshot.ClientID)
		} else {
			mustExec(t, db, "UPDATE oidc_client_metadata SET expires_at=now()+interval '1 hour' WHERE client_id=$1", snapshot.ClientID)
		}

		return
	}

	seedGrant(t, db, snapshot.ClientID)

	for _, table := range []string{"consents", "oidc_tokens", "oidc_refresh", "oidc_requests"} {
		if table == kind {
			continue
		}

		condition := "client_id=$1"

		if table == "oidc_requests" {
			condition = data.StrConcat(requestClientIDExpression, "=$1")
		}

		mustExec(t, db, data.StrConcat("DELETE FROM ", table, " WHERE ", condition), snapshot.ClientID)
	}

	if kind == "RP session" {
		mustExec(t, db, `INSERT INTO oidc_rp_sessions(sid,subject,session_id,client_id,logout_version,backchannel_uri,expires_at)
			VALUES($1,$2,$3,$4,1,'',now()+interval '1 day')`, security.Token(), security.UID(), security.Token(), snapshot.ClientID)
	}
}

// TestRegistrationRetentionBoundaries 保留所有待决或已完成的权限来源及相关区块
func TestRegistrationRetentionBoundaries(t *testing.T) {
	for _, kind := range []string{"blocked", "fresh", "consents", "oidc_tokens", "oidc_refresh", "oidc_requests", "RP session"} {
		t.Run(kind, func(t *testing.T) {
			db := registryFixture(t)
			enabled(t, db, true)
			snapshot := expiredRegistration(t, db, "https://retained.example/metadata")
			protectRegistration(t, db, snapshot, kind)

			if err := deleteRegistration(t, db, snapshot, true); !errors.Is(err, apperrors.ErrDynamicClientRetained) {
				t.Fatal("manual removal ignored retained authority", err)
			}

			if removed, err := PruneUnused(context.Background()); err != nil || removed != 0 {
				t.Fatal("automatic retention removed a protected application", removed, err)
			}
		})
	}
}

// TestRegistrationPruningIsAtomic 只有在审计记录提交时，才会回收未使用的槽位
func TestRegistrationPruningIsAtomic(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	expiredRegistration(t, db, "https://prune.example/metadata")
	mustExec(t, db, `ALTER TABLE audits ADD CONSTRAINT reject_metadata_expiry CHECK(event<>'oidc.dynamic_metadata_expired') NOT VALID`)

	if _, err := PruneUnused(context.Background()); err == nil {
		t.Fatal("registration pruning committed without its audit record")
	}

	var count int

	if err := db.QueryRow("SELECT count(*) FROM oidc_client_metadata").Scan(&count); err != nil || count != 1 {
		t.Fatal("failed pruning consumed a registration", err)
	}

	mustExec(t, db, "ALTER TABLE audits DROP CONSTRAINT reject_metadata_expiry")

	if removed, err := PruneUnused(context.Background()); err != nil || removed != 1 {
		t.Fatal("unused registration was not reclaimed", removed, err)
	}
}

// TestRegistrationCleanupSerialisesWithConsent 在删除操作等待客户端锁定期间，保留已承诺的权限
func TestRegistrationCleanupSerialisesWithConsent(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	snapshot := expiredRegistration(t, db, "https://busy.example/metadata")
	email := data.StrConcat(security.UID(), "@example.test")
	user := model.User{ID: security.UUID(), UID: security.UID(), Email: &email}

	if _, err := database.E.Insert(&user); err != nil {
		t.Fatal(err)
	}

	grant, err := db.Begin()

	if err != nil {
		t.Fatal(err)
	}

	defer grant.Rollback()

	if _, err := grant.Exec("SELECT id FROM oidc_clients WHERE id=$1 FOR SHARE", snapshot.ClientID); err != nil {
		t.Fatal(err)
	}

	if _, err := grant.Exec("INSERT INTO consents(user_id,client_id,scopes) VALUES($1,$2,'[\"openid\"]')", user.ID, snapshot.ClientID); err != nil {
		t.Fatal(err)
	}

	if removed, err := PruneUnused(context.Background()); err != nil || removed != 0 {
		t.Fatal("retention did not skip an application with a live grant transaction", removed, err)
	}

	// 手动删除需要等待客户端锁定，然后确认已提交的授权同意
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, process := make(chan error, 1), make(chan int, 1)
	go removeRegistrationAfterLock(ctx, db, snapshot, process, result)
	awaitRegistrationLock(t, db, <-process)

	if err := grant.Commit(); err != nil {
		t.Fatal(err)
	}

	if err := <-result; !errors.Is(err, apperrors.ErrDynamicClientRetained) {
		t.Fatal("deletion discarded newly committed consent", err)
	}
}

// removeRegistrationAfterLock 在尝试进行冲突的删除操作之前，报告其数据库处理状态
func removeRegistrationAfterLock(ctx context.Context, db *sql.DB, snapshot *Snapshot, process chan<- int, result chan<- error) {
	tx, err := db.BeginTx(ctx, nil)

	if err != nil {
		process <- 0
		result <- err
		return
	}

	defer tx.Rollback()
	var id int

	if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&id); err != nil {
		process <- 0
		result <- err
		return
	}

	process <- id
	_, err = DeleteUnusedSQL(ctx, tx, snapshot.ID, snapshot.Version)
	result <- err
}

// awaitRegistrationLock 在释放竞争授权之前，观察真实数据库中的锁定等待情况
func awaitRegistrationLock(t *testing.T, db *sql.DB, process int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)

	for time.Now().Before(deadline) {
		var waiting bool

		if err := db.QueryRow("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')", process).Scan(&waiting); err != nil {
			t.Fatal(err)
		}

		if waiting {
			return
		}

		time.Sleep(5 * time.Millisecond)
	}

	t.Fatal("registration deletion did not reach its expected lock wait")
}
