package testutil

import (
	"context"
	"testing"
	"time"

	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
)

// Connector 将加密的连接器测试数据插入调用者的隔离数据库中
func Connector(t *testing.T, kind string, values map[string]any, secrets map[string]string) connector.Record {
	t.Helper()
	d, ok := connector.DriverFor(kind)
	if !ok {
		t.Fatal("unknown test driver")
	}

	// 存储发送方配置及其加密的凭据
	r := connector.Record{
		ID: security.UID(), Kind: kind, Capability: d.Capability, Name: data.StrConcat("Test ", kind),
		Configuration: values, Enabled: true, Revision: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if e := r.Seal(secrets); e != nil {
		t.Fatal(e)
	}
	if _, e := database.E.Insert(&r); e != nil {
		t.Fatal(e)
	}

	// 配置发送方连接器的测试数据投递策略
	if r.Capability == "email" || r.Capability == "sms" {
		p, err := policy.Get(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if p.MessageRoutes.Email == nil {
			p.MessageRoutes.Email = map[string]string{}
		}
		if p.MessageRoutes.SMS == nil {
			p.MessageRoutes.SMS = map[string]string{}
		}
		if r.Capability == "email" {
			p.MessageRoutes.Email["default"] = r.ID
		} else {
			p.MessageRoutes.SMS["default"] = r.ID
		}

		// 使用选定的默认连接器存储测试策略
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		const setPolicy = "INSERT INTO instance_settings(key,value) VALUES('identity',?::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value"
		if _, err = database.E.Exec(setPolicy, string(raw)); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// ChangeIdentitySettings 在测试实例中通过业务写入入口修改设置和对应的授权版本
func ChangeIdentitySettings(t *testing.T, engine *xorm.Engine, change func(*policy.Settings)) {
	t.Helper()
	if err := database.Transact(context.WithoutCancel(t.Context()), engine, func(tx *xorm.Session) error {
		current, _, err := policy.ReadRevision(tx)
		if err != nil {
			return err
		}
		change(&current)
		return policy.SaveIdentity(tx, current)
	}); err != nil {
		t.Fatal(err)
	}
}
