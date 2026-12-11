package media

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// lifecycleFixture 维护一个独立的数据库、一个媒体目录以及一个用于头像生命周期测试的账号
type lifecycleFixture struct {
	t         *testing.T
	engine    *xorm.Engine
	directory string
	user      *model.User
}

// newLifecycleFixture 迁移一个独立的数据库模式，并配置一个临时的本地媒体目录
func newLifecycleFixture(t *testing.T) *lifecycleFixture {
	t.Helper()
	engine := testutil.PostgreSQL(t)
	previous := database.E
	database.E = engine
	t.Cleanup(func() { database.E = previous })
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); err != nil {
		t.Fatal(err)
	}

	// 将本地存储驱动指向由测试拥有的目录
	directory := t.TempDir()
	loadMediaConfig(t, directory)
	user := &model.User{ID: security.UUID(), UID: security.UID()}
	if _, err := engine.Exec("INSERT INTO users(id,uid,email) VALUES(?,?,?)", user.ID, user.UID, data.StrConcat(user.UID, "@example.test")); err != nil {
		t.Fatal(err)
	}
	return &lifecycleFixture{t: t, engine: engine, directory: directory, user: user}
}

// loadMediaConfig 在指定的媒体目录中安装最小配置
func loadMediaConfig(t *testing.T, directory string) {
	t.Helper()
	data := fmt.Sprintf(`development: true
urls:
  api: http://localhost:8080
  account: http://localhost:3000
security:
  encryption_key: MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=
  signing_key_file: unused.pem
  rp_id: localhost
media:
  directory: %q
`, directory)
	path := filepath.Join(t.TempDir(), "config.yaml")

	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}
}

// localConnector 插入启用的本地头像存储连接器
func (f *lifecycleFixture) localConnector() connector.Record {
	f.t.Helper()
	return testutil.Connector(f.t, "local", map[string]any{}, map[string]string{})
}

// detachStorage 暂时移走媒体根目录，返回恢复原目录及其文件的操作
func (f *lifecycleFixture) detachStorage() func() {
	f.t.Helper()
	offline := filepath.Join(f.t.TempDir(), "media")
	if err := os.Rename(f.directory, offline); err != nil {
		f.t.Fatal(err)
	}
	return func() {
		f.t.Helper()
		if err := os.Rename(offline, f.directory); err != nil {
			f.t.Fatal(err)
		}
	}
}

// unreadableConnector 插入一个禁用的本地连接器，其存储的凭据无法解密
func (f *lifecycleFixture) unreadableConnector() connector.Record {
	f.t.Helper()
	record := f.localConnector()
	if _, err := f.engine.Exec("UPDATE connectors SET enabled=false,sealed_secrets='damaged' WHERE id=?", record.ID); err != nil {
		f.t.Fatal(err)
	}
	return record
}

// retiredAsset 插入一个资产，该资产在给定分钟前应被移除，并记录其对象信息
func (f *lifecycleFixture) retiredAsset(record connector.Record, minutes int, stored bool) Asset {
	f.t.Helper()
	asset := Asset{ID: security.UID(), ConnectorID: record.ID}
	asset.ObjectKey = data.StrConcat(record.ID, "/", asset.ID, ".png")
	asset.URL = data.StrConcat("https://api.example.com/media/avatars/", asset.ID)
	const statement = `INSERT INTO media_assets(id,connector_id,object_key,url,state,created_at,retired_at) VALUES(?,?,?,?,'retired',
		now()-make_interval(mins => ?),now()-make_interval(mins => ?))`
	if _, err := f.engine.Exec(statement, asset.ID, asset.ConnectorID, asset.ObjectKey, asset.URL, minutes+60, minutes); err != nil {
		f.t.Fatal(err)
	}

	if stored {
		path := filepath.Join(f.directory, asset.ObjectKey)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			f.t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("image"), 0600); err != nil {
			f.t.Fatal(err)
		}
	}
	return asset
}

// attempts 返回记录的移除尝试次数以及剩余的延迟时间（以分钟为单位），如果资产已被移除，则返回 false
func (f *lifecycleFixture) attempts(id string) (int, float64, bool) {
	f.t.Helper()
	var row struct {
		Attempts int
		Delay    float64
	}
	const query = "SELECT cleanup_attempts AS attempts,EXTRACT(EPOCH FROM next_cleanup_at-now())/60 AS delay FROM media_assets WHERE id=?"
	found, err := f.engine.SQL(query, id).Get(&row)
	if err != nil {
		f.t.Fatal(err)
	}
	return row.Attempts, row.Delay, found
}

// count 返回符合条件的媒体资产数量
func (f *lifecycleFixture) count(condition string, args ...any) int64 {
	f.t.Helper()
	total, err := f.engine.Where(condition, args...).Count(new(Asset))
	if err != nil {
		f.t.Fatal(err)
	}
	return total
}

// stored 报告某个资产的对象是否存在于媒体目录中
func (f *lifecycleFixture) stored(asset Asset) bool {
	_, err := os.Stat(filepath.Join(f.directory, asset.ObjectKey))
	return err == nil
}
