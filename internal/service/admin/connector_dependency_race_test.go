package admin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// connectorDependencyRace 为不同的策略和操作提供方的事务保留独立的记录
type connectorDependencyRace struct {
	t      *testing.T
	engine *xorm.Engine
	record connector.Record
	client model.Client
	scope  string
	input  ConnectorInput
	driver connector.Driver
}

// newConnectorDependencyRace 创建真实的加密记录，无需预先存在的路由引用
func newConnectorDependencyRace(t *testing.T, scope string) *connectorDependencyRace {
	t.Helper()
	_, engine := settingsFixture(t)
	key := base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))

	if err := security.Init(key, 2); err != nil {
		t.Fatal(err)
	}

	kind, configuration := "smtp", map[string]any{"host": "smtp.example.test", "port": float64(587), "tls": "starttls", "from": "sender@example.test"}

	if scope == "breach" {
		kind, configuration = "hibp", map[string]any{}
	}

	record := testutil.Connector(t, kind, configuration, map[string]string{})

	if _, err := engine.Exec("DELETE FROM instance_settings WHERE key='identity'"); err != nil {
		t.Fatal(err)
	}

	client := model.Client{ID: security.UID(), Name: "Route race", Kind: "public", Redirects: []string{"https://app.example.test/callback"}}

	if _, err := engine.Insert(&client); err != nil {
		t.Fatal(err)
	}

	driver, _ := connector.DriverFor(kind)
	return &connectorDependencyRace{t: t, engine: engine, record: record, client: client, scope: scope, driver: driver,
		input: ConnectorInput{Kind: kind, Name: "Provider race", Configuration: configuration, Enabled: false, Revision: 1}}
}

// transaction 打开一个有界会话并返回其 PostgreSQL 进程标识符
func (f *connectorDependencyRace) transaction() (*xorm.Session, int) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	f.t.Cleanup(cancel)
	tx := f.engine.NewSession().Context(ctx)
	f.t.Cleanup(func() { tx.Rollback(); tx.Close() })

	if err := tx.Begin(); err != nil {
		f.t.Fatal(err)
	}

	var pid int

	if _, err := tx.SQL("SELECT pg_backend_pid()").Get(&pid); err != nil {
		f.t.Fatal(err)
	}

	return tx, pid
}

// assign 验证并持久化具有生产锁顺序的竞争引用
func (f *connectorDependencyRace) assign(tx *xorm.Session) error {
	// 保留每种依赖项所有者的真实验证和行级锁定
	routes := model.MessageRoutes{Email: map[string]string{"reset": f.record.ID}}

	if f.scope == "application" {
		client := f.client
		input := ApplicationInput{Messaging: &model.ApplicationMessaging{Routes: routes}}

		if err := applyApplicationMessaging(tx, &input, &client); err != nil {
			return err
		}

		_, err := tx.ID(client.ID).Cols("messaging").Update(&client)
		return err
	}

	if err := lockIdentityPolicy(tx); err != nil {
		return err
	}

	patch := map[string]any{"message_routes": routes}

	if f.scope == "breach" {
		patch = map[string]any{"breach_check": true}
	}

	raw, err := json.Marshal(patch)

	if err != nil {
		return err
	}

	settings, _, err := prepareSettingsPatch(tx, raw, 0)

	if err != nil {
		return err
	}

	raw, err = json.Marshal(settings.Settings)

	if err != nil {
		return err
	}

	_, err = tx.Exec("INSERT INTO instance_settings(key,value,revision) VALUES('identity',?::jsonb,1)", string(raw))
	return err
}

// disable 调用管理员端点使用的相同 mutation，但省略了其不相关的全局写入锁
func (f *connectorDependencyRace) disable(tx *xorm.Session) error {
	_, err := saveConnectorRecord(tx, f.record.ID, &f.input, f.driver, false, &model.Audit{})
	return err
}

// waitBlocked 确认第二次事务已到达由第一次事务拥有的 PostgreSQL 锁
func (f *connectorDependencyRace) waitBlocked(pid int) {
	f.t.Helper()
	deadline := time.Now().Add(5 * time.Second)

	for time.Now().Before(deadline) {
		var waiting bool
		err := f.engine.DB().QueryRow("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", pid).Scan(&waiting)

		if err != nil {
			f.t.Fatal(err)
		}

		if waiting {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	f.t.Fatal("competing mutation did not wait for its dependency transaction")
}

// TestConnectorDependencyTransactions 验证无论哪个事务先提交，新增引用和停用操作都会依次执行
func TestConnectorDependencyTransactions(t *testing.T) {
	for _, scope := range []string{"breach", "instance", "application"} {
		for _, order := range []string{"reference_first", "disable_first"} {
			t.Run(data.StrConcat(scope, "/", order), func(t *testing.T) {
				// 在释放成功的事务之前，先观察与之冲突的数据库锁
				f := newConnectorDependencyRace(t, scope)
				first, pid := f.transaction()
				second, _ := f.transaction()
				firstAction, secondAction := f.assign, f.disable
				want := apperrors.ErrMessageConnectorReferenced

				if scope == "breach" {
					want = apperrors.ErrConnectorPolicyReferenced
				}

				if order == "disable_first" {
					firstAction, secondAction = f.disable, f.assign
					want = apperrors.ErrMessageRoutesInvalid

					if scope == "breach" {
						want = apperrors.ErrBreachConnectorRequired
					}
				}

				if err := firstAction(first); err != nil {
					t.Fatal(err)
				}

				result := make(chan error, 1)
				go func() { result <- secondAction(second) }()
				f.waitBlocked(pid)

				if err := first.Commit(); err != nil {
					t.Fatal(err)
				}

				select {
				case err := <-result:
					if !errors.Is(err, want) {
						t.Fatalf("competing mutation returned %v, wanted %v", err, want)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("dependency transactions did not finish after the first commit")
				}

				if err := second.Rollback(); err != nil {
					t.Fatal(err)
				}

				var record connector.Record

				if found, err := f.engine.ID(f.record.ID).Get(&record); err != nil || !found || record.Enabled != (order == "reference_first") {
					t.Fatal("dependency authority changed after rejected mutation", err)
				}
			})
		}
	}
}
