package dynamic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	instance "git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"
	"go.gh.ink/toolbox/data"
)

// registryFixture 创建独立的动态应用程序注册数据库
func registryFixture(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")

	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES for isolated registry integration tests")
	}

	base, err := sql.Open("postgres", dsn)

	if err != nil {
		t.Fatal(err)
	}

	schema := data.StrConcat("cimd_", security.UID())

	if _, err := base.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}

	u, err := url.Parse(dsn)

	if err != nil {
		t.Fatal(err)
	}

	q := u.Query()
	q.Set("search_path", schema)
	q.Set("timezone", "UTC")
	u.RawQuery = q.Encode()
	engine, err := database.Open(u.String())

	if err != nil {
		t.Fatal(err)
	}

	database.E = engine
	t.Cleanup(func() {
		engine.Close()
		database.E = nil
		base.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE"))
		base.Close()
	})
	// 在暴露隔离的注册表之前，先应用并重复迁移操作
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}

	if err := database.Migrate(engine); err != nil {
		t.Fatal("non-idempotent migration", err)
	}

	return engine.DB().DB
}

// mustExec 在测试数据库中执行必需的语句
func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()

	if _, err := db.Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

// enabled 设置隔离的动态注册策略
func enabled(t *testing.T, db *sql.DB, value bool) {
	t.Helper()
	testutil.ChangeIdentitySettings(t, database.E, func(settings *instance.Settings) {
		settings.ClientIDMetadataEnabled = value
	})
}

// document 构建经过验证的测试数据元数据文档
func document(id, name string) cimd.Document {
	return cimd.Document{
		Metadata: cimd.Metadata{
			ClientID:  id,
			Name:      name,
			Redirects: []string{"https://client.example/cb"},
			Scopes:    []string{"openid", "profile", "offline_access"},
			Refresh:   true,
		},
		FetchedAt: time.Now().UTC(), ExpiresAt: time.Now().Add(5 * time.Minute).UTC(),
	}
}

// resolver 创建包含受控元数据获取结果的注册表
func resolver(fetch func(context.Context, string) (cimd.Document, error)) *Registry {
	return &Registry{fetch: fetch, allow: func(context.Context, string) (bool, error) { return true, nil }}
}

// seedGrant 插入与测试数据元数据版本相关联的授权信息
func seedGrant(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	email := data.StrConcat(security.UID(), "@example.test")
	u := &model.User{ID: security.UUID(), UID: security.UID(), Email: &email, DisplayName: "CIMD fixture"}

	if _, err := database.E.Insert(u); err != nil {
		t.Fatal(err)
	}

	for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
		column := "id"

		if table == "oidc_refresh" {
			column = "hash"
		}

		mustExec(
			t,
			db,
			data.StrConcat(
				"INSERT INTO ", table, "(", column,
				",subject,client_id,family,data,expires_at,session_id) VALUES($1,$2,$3,'family','{}',now()+interval '1 hour',$4)",
			),
			security.Token(),
			u.UID,
			id,
			security.Token(),
		)
	}

	mustExec(t, db, "INSERT INTO consents(user_id,client_id,scopes) VALUES($1,$2,'[\"openid\"]')", u.ID, id)
	// 模拟升级期间仍有两种字段名的待处理请求
	for _, field := range []string{"auth", "Auth"} {
		raw, _ := json.Marshal(map[string]any{field: map[string]string{"client_id": id}})
		mustExec(t, db, "INSERT INTO oidc_requests(id,data,expires_at) VALUES($1,$2,now()+interval '10 minutes')", security.Token(), string(raw))
	}
}

// assertGrants 检查测试数据中的授权状态
func assertGrants(t *testing.T, db *sql.DB, id string, revoked bool) {
	t.Helper()

	for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
		var total, active int

		if err := db.QueryRow(data.StrConcat(
			"SELECT count(*),count(*) FILTER(WHERE NOT revoked) FROM ",
			table,
			" WHERE client_id=$1",
		), id).Scan(&total, &active); err != nil {
			t.Fatal(err)
		}

		if total == 0 || revoked && active != 0 || !revoked && active == 0 {
			t.Fatalf("%s total=%d active=%d revoked=%v", table, total, active, revoked)
		}
	}

	for _, query := range []string{
		"SELECT count(*) FROM consents WHERE client_id=$1",
		data.StrConcat("SELECT count(*) FROM oidc_requests WHERE ", requestClientIDExpression, "=$1"),
	} {
		var count int

		if err := db.QueryRow(query, id).Scan(&count); err != nil {
			t.Fatal(err)
		}

		if revoked && count != 0 || !revoked && count == 0 {
			t.Fatal("incorrect consent/pending-request revocation", count, revoked)
		}
	}
}

// validate 在其事务范围内验证测试数据快照的有效性
func validate(t *testing.T, db *sql.DB, s *Snapshot, want bool) {
	t.Helper()
	tx, err := db.Begin()

	if err != nil {
		t.Fatal(err)
	}

	defer tx.Rollback()
	var id string

	if err := tx.QueryRow("SELECT id FROM oidc_clients WHERE id=$1 FOR SHARE", s.ClientID).Scan(&id); err != nil {
		t.Fatal(err)
	}

	err = ValidateSQL(context.Background(), tx, s.ClientID, s.Version, s.PolicyVersion, true)

	if (err == nil) != want {
		t.Fatal("locked snapshot validation", s.Version, s.PolicyVersion, err, want)
	}
}

// TestRegistryLifecycle 验证注册表生命周期
func TestRegistryLifecycle(t *testing.T) {
	db := registryFixture(t)
	ctx := context.Background()
	const id = "https://client.example/metadata"
	var calls atomic.Int64
	r := resolver(func(context.Context, string) (cimd.Document, error) { calls.Add(1); return document(id, "First"), nil })

	if _, err := r.Resolve(ctx, id); !errors.Is(err, apperrors.ErrDynamicClientUnavailable) || calls.Load() != 0 {
		t.Fatal("default-off fetch", err, calls.Load())
	}

	enabled(t, db, true)
	s, err := r.Resolve(ctx, id)

	if err != nil || s.Version != 1 || s.Revision != 1 || s.PolicyVersion != 2 || !strings.HasPrefix(s.ID, "dc_") {
		t.Fatalf("initial registration: %+v %v", s, err)
	}

	validate(t, db, s, true)
	second, err := r.Resolve(ctx, id)

	if err != nil || second.Version != s.Version || calls.Load() != 1 {
		t.Fatal("fresh cache not reused", err, calls.Load())
	}

	seedGrant(t, db, id)
	assertGrants(t, db, id, false)
	// 在临时失败的情况下，中止过期的缓存请求，同时保留其验证记录，并授予授权
	mustExec(t, db, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 second' WHERE client_id=$1", id)
	r.fetch = func(context.Context, string) (cimd.Document, error) {
		return cimd.Document{}, apperrors.ErrClientMetadataUnavailable
	}

	if _, err := r.Resolve(ctx, id); !errors.Is(err, apperrors.ErrClientMetadataUnavailable) {
		t.Fatal(err)
	}

	assertGrants(t, db, id, false)
	validate(t, db, s, true)
	r.fetch = func(context.Context, string) (cimd.Document, error) { return document(id, "First"), nil }
	renewed, err := r.Resolve(ctx, id)

	if err != nil || renewed.Version != s.Version || renewed.Revision != s.Revision+1 {
		t.Fatal("unchanged renewal", renewed, err)
	}

	assertGrants(t, db, id, false)
	// 元数据发生实质变化时，在同一事务中使待处理授权和授权同意失效
	// 同时使访问授权和刷新授权失效，内容相同的续期不会触发失效
	mustExec(t, db, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 second' WHERE client_id=$1", id)
	r.fetch = func(context.Context, string) (cimd.Document, error) { return document(id, "Second"), nil }
	changed, err := r.Resolve(ctx, id)

	if err != nil || changed.Version != s.Version+1 || changed.ID != s.ID {
		t.Fatal("changed metadata", changed, err)
	}

	assertGrants(t, db, id, true)
	validate(t, db, s, false)
	validate(t, db, changed, true)
	// 无论远程元数据是否相同，Off/on 都是一个新的策略时期
	enabled(t, db, false)
	validate(t, db, changed, false)
	enabled(t, db, true)
	validate(t, db, changed, false)
	newEpoch, err := r.Resolve(ctx, id)

	if err != nil || newEpoch.PolicyVersion != changed.PolicyVersion+2 || newEpoch.Version != changed.Version+1 {
		t.Fatal("policy epoch", newEpoch, err)
	}

	validate(t, db, newEpoch, true)
	// 在标识符不匹配后撤销授权，这样即使恢复文档也无法恢复他们的权限
	seedGrant(t, db, id)
	mustExec(t, db, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 second' WHERE client_id=$1", id)
	r.fetch = func(context.Context, string) (cimd.Document, error) {
		return cimd.Document{}, apperrors.ErrClientMetadataIdentity
	}

	if _, err := r.Resolve(ctx, id); !errors.Is(err, apperrors.ErrClientMetadataIdentity) {
		t.Fatal("mismatch", err)
	}

	assertGrants(t, db, id, true)
	validate(t, db, newEpoch, false)
	r.fetch = func(context.Context, string) (cimd.Document, error) { return document(id, "Second"), nil }
	restored, err := r.Resolve(ctx, id)

	if err != nil || restored.Version != newEpoch.Version+2 {
		t.Fatal("restored metadata", restored, err)
	}

	assertGrants(t, db, id, true)
	validate(t, db, restored, true)
	// 读取刷新后的实际客户端，验证元数据入口只能创建无密钥的公共应用
	var client model.Client
	if ok, err := database.E.ID(id).Get(&client); err != nil || !ok || !client.Dynamic || client.Kind != "public" ||
		client.SecretHash != "" || client.AllowDeviceAuthorisation || client.AllowImpersonation ||
		client.FrontchannelLogoutURI != "" || client.BackchannelLogoutURI != "" || len(client.LogoutRedirects) != 0 {
		t.Fatal("dynamic registration acquired unsupported authority", err)
	}
}

// TestRegistryRacesAndBlocking 验证注册表中的竞争项和阻塞情况
func TestRegistryRacesAndBlocking(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	ctx := context.Background()
	const id = "https://race.example/metadata"
	r := resolver(func(context.Context, string) (cimd.Document, error) { return document(id, "Initial"), nil })
	s, err := r.Resolve(ctx, id)

	if err != nil {
		t.Fatal(err)
	}

	startSlow := func() (chan struct{}, <-chan *Snapshot, <-chan error) {
		mustExec(t, db, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 second' WHERE client_id=$1", id)
		started, release := make(chan struct{}), make(chan struct{})
		results, failures := make(chan *Snapshot, 1), make(chan error, 1)
		slow := resolver(func(context.Context, string) (cimd.Document, error) {
			close(started)
			<-release
			return document(id, "Obsolete"), nil
		})
		go func() { out, e := slow.Resolve(ctx, id); results <- out; failures <- e }()
		<-started
		return release, results, failures
	}
	release, results, failures := startSlow()
	r.fetch = func(context.Context, string) (cimd.Document, error) { return document(id, "New"), nil }
	fresh, err := r.Resolve(ctx, id)

	if err != nil {
		t.Fatal(err)
	}

	close(release)
	late := <-results

	if err := <-failures; err != nil || late == nil || late.Metadata.Name != "New" || late.Version != fresh.Version {
		t.Fatal("late response overwrote new snapshot", late, err)
	}
	// 在有效的获取请求仍未处理时，保持管理员阻止生效
	release, results, failures = startSlow()
	tx, err := db.Begin()

	if err != nil {
		t.Fatal(err)
	}

	blocked, err := SetBlockedSQL(ctx, tx, s.ID, fresh.Version, true)

	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	close(release)
	<-results

	if err := <-failures; !errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
		t.Fatal("late fetch undid block", err)
	}

	validate(t, db, fresh, false)

	if _, err := r.Resolve(ctx, id); !errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
		t.Fatal("blocked app fetched", err)
	}
	// 乐观管理版本可以防止旧的屏幕解锁客户端
	tx, err = db.Begin()

	if err != nil {
		t.Fatal(err)
	}

	if _, err := SetBlockedSQL(ctx, tx, s.ID, fresh.Version, false); !errors.Is(err, apperrors.ErrDynamicClientConflict) {
		t.Fatal("stale management version", err)
	}

	tx.Rollback()
	tx, err = db.Begin()

	if err != nil {
		t.Fatal(err)
	}

	unblocked, err := SetBlockedSQL(ctx, tx, s.ID, blocked.Version, false)

	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	if !unblocked.Invalid {
		t.Fatal("unblock trusted old metadata")
	}

	validated, err := r.Resolve(ctx, id)

	if err != nil || validated.Version <= unblocked.Version {
		t.Fatal("unblock did not force fresh validation", validated, err)
	}

	validate(t, db, validated, true)
}

// TestRegistryAuditRollbackAndDisconnect 验证注册表的审计回滚和断开连接操作
func TestRegistryAuditRollbackAndDisconnect(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	ctx := context.Background()
	const id = "https://audit.example/metadata"
	r := resolver(func(context.Context, string) (cimd.Document, error) { return document(id, "Initial"), nil })
	s, err := r.Resolve(ctx, id)

	if err != nil {
		t.Fatal(err)
	}

	seedGrant(t, db, id)
	mustExec(t, db, "UPDATE oidc_client_metadata SET expires_at=now()-interval '1 second' WHERE client_id=$1", id)
	mustExec(t, db, `CREATE FUNCTION reject_cimd_audit() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN IF NEW.event='oidc.dynamic_metadata_changed' THEN RAISE EXCEPTION 'test audit unavailable'; END IF; RETURN NEW; END $$`)
	mustExec(t, db, "CREATE TRIGGER reject_cimd_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION reject_cimd_audit()")
	r.fetch = func(context.Context, string) (cimd.Document, error) { return document(id, "Uncommitted"), nil }

	if _, err := r.Resolve(ctx, id); err == nil {
		t.Fatal("metadata change succeeded without audit")
	}

	assertGrants(t, db, id, false)
	validate(t, db, s, true)
	current, err := read(ctx, db, id, false)

	if err != nil || current.Metadata.Name != "Initial" || current.Revision != s.Revision {
		t.Fatal("audit failure changed registry", current, err)
	}

	var name string

	if err := db.QueryRow("SELECT name FROM oidc_clients WHERE id=$1", id).Scan(&name); err != nil || name != "Initial" {
		t.Fatal("audit failure changed client", name, err)
	}

	mustExec(t, db, "DROP TRIGGER reject_cimd_audit ON audits")
	// 在发现不匹配后进行的取消操作不得撤销其撤销操作
	cancelContext, cancel := context.WithCancel(ctx)
	r.fetch = func(context.Context, string) (cimd.Document, error) {
		cancel()
		return cimd.Document{}, apperrors.ErrClientMetadataIdentity
	}

	if _, err := r.Resolve(cancelContext, id); !errors.Is(err, apperrors.ErrClientMetadataIdentity) && !errors.Is(err, context.Canceled) {
		t.Fatal("mismatch disconnect", err)
	}

	awaitInvalidMetadata(t, db, id)
	assertGrants(t, db, id, true)
	validate(t, db, s, false)
}
