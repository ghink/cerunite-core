package database_test

import (
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
)

// TestRegistrationHistory 验证注册按上海时区计日，注销保留记录，事务回滚则取消计数
func TestRegistrationHistory(t *testing.T) {
	engine, _ := migrationDatabase(t)
	if err := database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 5, 1, 15, 59, 0, 0, time.UTC)
	create := func(tx *xorm.Session, email string, at time.Time) (*model.User, error) {
		user := &model.User{Email: &email, CreatedAt: at}
		return user, repository.NewUserRepository(tx).Create(user)
	}

	if err := database.Transact(t.Context(), engine, func(tx *xorm.Session) error {
		if _, err := create(tx, "first@example.test", first); err != nil {
			return err
		}
		closed, err := create(tx, "closed@example.test", first.Add(11*time.Minute))
		if err != nil {
			return err
		}
		return repository.DeleteUser(tx, closed)
	}); err != nil {
		t.Fatal(err)
	}

	if err := database.Inspect(t.Context(), engine, func(tx *xorm.Session) error {
		_, err := create(tx, "pending@example.test", first.Add(16*time.Minute))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var total, firstDay, secondDay int
	const counts = `SELECT count(*), count(*) FILTER (WHERE registered_on=DATE '2026-05-01'),
 count(*) FILTER (WHERE registered_on=DATE '2026-05-02') FROM account_registrations`
	if err := engine.DB().QueryRow(counts).Scan(&total, &firstDay, &secondDay); err != nil || total != 2 || firstDay != 1 || secondDay != 1 {
		t.Fatal("unexpected registration history", total, firstDay, secondDay, err)
	}
}
