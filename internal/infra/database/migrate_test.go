package database_test

// cspell:ignore tgrelid tgisinternal

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// TestPostgresMigrationAndUserRevocation 验证 Postgres 迁移和用户撤销操作
func TestPostgresMigrationAndUserRevocation(t *testing.T) {
	engine, schema := migrationDatabase(t)
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	var routines, triggers int
	const objects = `SELECT (SELECT count(*) FROM pg_proc WHERE pronamespace=$1::regnamespace),
		(SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
		WHERE c.relnamespace=$1::regnamespace AND NOT t.tgisinternal)`
	if err := engine.DB().QueryRow(objects, schema).Scan(&routines, &triggers); err != nil || routines != 0 || triggers != 0 {
		t.Fatalf("initial schema contains %d application routines and %d triggers: %v", routines, triggers, err)
	}
	u := createMigrationUser(t, engine)
	seedMigrationCredentials(t, engine, u)
	if err := database.Migrate(engine); err != nil {
		t.Fatalf("migration not idempotent: %v", err)
	}
	assertUserRevocationTransactions(t, engine, schema, u)
}

// TestInitialMigrationCanRetry 验证建表失败时回滚已创建的对象和版本记录，排除故障后可重新安装
func TestInitialMigrationCanRetry(t *testing.T) {
	engine, _ := migrationDatabase(t)
	if _, err := engine.Exec("CREATE TABLE oidc_clients (id text PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(engine); !errors.Is(err, apperrors.ErrDatabaseMigration) {
		t.Fatalf("initial migration with a conflicting table returned %v", err)
	}
	var rolledBack bool
	const query = "SELECT to_regclass('account_deletion_requests') IS NULL AND NOT EXISTS (SELECT 1 FROM schema_migrations)"
	if err := engine.DB().QueryRow(query).Scan(&rolledBack); err != nil || !rolledBack {
		t.Fatal("initial migration left a partial schema or version record", err)
	}

	if _, err := engine.Exec("DROP TABLE oidc_clients"); err != nil {
		t.Fatal(err)
	}
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	if err := database.RequireCurrentSchema(engine); err != nil {
		t.Fatal(err)
	}
}

// TestMigrationRejectsUnknownVersion 在进一步迁移之前，会先验证较新的模式是否失败
func TestMigrationRejectsUnknownVersion(t *testing.T) {
	engine, _ := migrationDatabase(t)
	if err := database.RequireCurrentSchema(engine); !errors.Is(err, apperrors.ErrDatabaseSchemaUpgradeRequired) {
		t.Fatalf("empty schema returned %v", err)
	}
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	if err := database.RequireCurrentSchema(engine); err != nil {
		t.Fatal(err)
	}

	if _, err := engine.Exec("INSERT INTO schema_migrations(version) VALUES (?)", "999_future.sql"); err != nil {
		t.Fatal(err)
	}
	for _, check := range []func(*xorm.Engine) error{database.Migrate, database.RequireCurrentSchema} {
		err := check(engine)
		if !errors.Is(err, apperrors.ErrDatabaseSchemaVersionUnknown) {
			t.Fatalf("newer schema returned %v", err)
		}
	}
}

// TestUsernameMigrationPreservesDisplayAndEnforcesUniqueness 检查折叠后的查找和约束条件
func TestUsernameMigrationPreservesDisplayAndEnforcesUniqueness(t *testing.T) {
	engine, _ := migrationDatabase(t)
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	user := createMigrationUser(t, engine)
	if _, err := engine.Exec("UPDATE users SET username=? WHERE id=?", "Alice", user.ID); err != nil {
		t.Fatal(err)
	}
	session := engine.NewSession()
	defer session.Close()
	resolved, err := repository.NewUserRepository(session).ByLoginIdentifier("aLiCe")
	if err != nil || resolved.Username == nil || *resolved.Username != "Alice" {
		t.Fatalf("username lookup lost the display form: %v", err)
	}
	_, err = engine.Exec("INSERT INTO users(id,uid,email,username) VALUES(?,?,?,?)",
		security.UUID(), security.UID(), "another@example.test", "ALICE")
	if constraint, ok := database.UniqueViolation(err); !ok || constraint != "users_username_folded" {
		t.Fatalf("mixed-case username collision returned %v", err)
	}
}

// migrationDatabase 准备一个独立的模式，无需运行迁移操作
func migrationDatabase(t *testing.T) (*xorm.Engine, string) {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")
	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES for PostgreSQL integration tests")
	}
	admin, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })

	// 在一次性模式中断开迁移影响
	schema := data.StrConcat("cerunite_test_", security.UID())
	if _, err := admin.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE")); err != nil {
			t.Error(err)
		}
	})

	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	engine, err := database.Open(data.StrConcat(dsn, separator, "search_path=", schema))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Close() })
	database.E = engine
	t.Cleanup(func() { database.E = nil })
	return engine, schema
}

// createMigrationUser 验证存储库的创建以及公共标识符的查找
func createMigrationUser(t *testing.T, engine *xorm.Engine) *model.User {
	t.Helper()
	email := "user@example.com"
	u := &model.User{Email: &email, DisplayName: "Test user"}
	s := engine.NewSession().Context(t.Context())
	defer s.Close()
	if err := repository.NewUserRepository(s).Create(u); err != nil {
		t.Fatal(err)
	}

	found, err := repository.ByUID(context.Background(), u.UID)
	if err != nil || found.ID != u.ID || found.Email == nil || *found.Email != email {
		t.Fatalf("public UID lookup failed: %#v %v", found, err)
	}
	byEmail, err := repository.ByIdentifier(context.Background(), "USER@example.com")
	if err != nil || byEmail.UID != u.UID {
		t.Fatalf("email lookup failed: %#v %v", byEmail, err)
	}
	if _, err := repository.ByUID(context.Background(), security.UID()); !errors.Is(err, apperrors.ErrRecordNotFound) {
		t.Fatal("missing user did not return ErrNotFound")
	}
	return u
}

// seedMigrationCredentials 创建会话及其访问凭证和刷新凭证
func seedMigrationCredentials(t *testing.T, engine *xorm.Engine, u *model.User) {
	t.Helper()
	client := &model.Client{
		ID: security.Token(), Name: "Test", Kind: "public",
		Redirects: []string{"https://app.example.com/callback"}, LogoutRedirects: []string{},
	}

	if _, err := engine.Insert(client); err != nil {
		t.Fatal(err)
	}

	session := &model.Session{Proof: model.AuthenticationProof{Version: 1, Primary: model.FactorPassword},
		ID: security.Token(), UserID: u.ID, TokenHash: security.Digest(security.Token()), CSRF: security.Token(),
		Audience: "account", Method: "password", AuthTime: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
	}

	if _, err := engine.Insert(session); err != nil {
		t.Fatal(err)
	}

	// 在检查全局撤销之前，先移除过期的同级资源
	expired := *session
	expired.ID = security.Token()
	expired.TokenHash = security.Digest(security.Token())
	expired.ExpiresAt = time.Now().Add(-time.Hour)

	if _, err := engine.Insert(&expired); err != nil {
		t.Fatal(err)
	}

	if _, err := engine.Exec("DELETE FROM sessions WHERE id=? AND expires_at<now()", expired.ID); err != nil {
		t.Fatal(err)
	}

	access := "INSERT INTO oidc_tokens(id,subject,client_id,family,data,expires_at,session_id) VALUES(?,?,?,?,?,?,?)"

	if _, err := engine.Exec(access, "access", u.UID, client.ID, "family", "{}", time.Now().Add(time.Hour), session.ID); err != nil {
		t.Fatal(err)
	}

	refresh := "INSERT INTO oidc_refresh(hash,subject,client_id,family,data,expires_at,session_id) VALUES(?,?,?,?,?,?,?)"

	if _, err := engine.Exec(refresh, "refresh", u.UID, client.ID, "family", "{}", time.Now().Add(time.Hour), session.ID); err != nil {
		t.Fatal(err)
	}
}

// assertUserRevocationTransactions 验证回滚和已提交的凭据撤销操作
func assertUserRevocationTransactions(t *testing.T, engine *xorm.Engine, schema string, u *model.User) {
	t.Helper()
	tx := engine.NewSession()
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := repository.RevokeUser(context.Background(), tx, u); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	count, err := engine.Where("user_id = ?", u.ID).Count(new(model.Session))
	if err != nil || count != 1 {
		t.Fatal("revocation did not participate in caller transaction")
	}

	// 执行相同的撤销操作，并检查所有凭据存储
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := repository.RevokeUser(context.Background(), tx, u); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	count, err = engine.Where("user_id = ?", u.ID).Count(new(model.Session))
	if err != nil || count != 0 {
		t.Fatal("user session not revoked")
	}

	for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
		var active int
		query := data.StrConcat("SELECT count(*) FROM ", schema, ".", table, " WHERE subject = $1 AND NOT revoked")
		if err := engine.DB().QueryRow(query, u.UID).Scan(&active); err != nil || active != 0 {
			t.Fatalf("%s token not revoked: %d %v", table, active, err)
		}
	}
	if _, err := engine.ID(u.ID).Delete(new(model.User)); err != nil {
		t.Fatal(err)
	}
}
