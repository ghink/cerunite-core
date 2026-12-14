package installation

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// TestStoredDeployment 读取升级前的部署快照，保留原有实例标识和配置键
func TestStoredDeployment(t *testing.T) {
	dir := t.TempDir()
	const stored = `{"ID":"existing","Values":{"urls.api":"https://api.example.test"}}`
	if err := publishFile(dir, "deployment.json", []byte(stored)); err != nil {
		t.Fatal(err)
	}
	if err := finish(dir); err != nil {
		t.Fatal(err)
	}
	state, complete, err := readState(dir)
	if err != nil || !complete || state.ID != "existing" || state.Values["urls.api"] != "https://api.example.test" {
		t.Fatal("the deployment lost its settings", err)
	}
}

// TestFirstAccountTransaction 验证并发安装只能创建一个管理员，其凭据可用且提交后可恢复安装
func TestFirstAccountTransaction(t *testing.T) {
	db := testutil.PostgreSQL(t)
	source := func(v map[string]any) (*config.Config, error) { return config.Read("", nil, v) }
	cfg, err := source(map[string]any{"urls.api": "https://api.example.test", "urls.account": "https://account.example.test", "security.rp_id": "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	rand.Read(key[:])
	cfg.Security.EncryptionKey = base64.StdEncoding.EncodeToString(key[:])
	cfg.Security.SigningKeyFile = "operator.pem"
	if err := security.Init(cfg.Security.EncryptionKey, 2); err != nil {
		t.Fatal(err)
	}
	s := startup{options: Options{Directory: t.TempDir()}, source: source}
	var seed [20]byte
	rand.Read(seed[:])
	o := owner{email: "operator@example.test", password: data.StrConcat("C!", security.Token()), secret: base32.StdEncoding.EncodeToString(seed[:])}

	// 并发创建时只有一个事务成功写入账号、审计记录和实例标识
	result := make(chan error, 2)
	for range 2 {
		go func() { result <- s.create(t.Context(), db, cfg, o) }()
	}
	first, second := <-result, <-result
	if first != nil && second != nil || first == nil && second == nil {
		t.Fatal("expected one successful claim", first, second)
	}
	if !errors.Is(errors.Join(first, second), apperrors.ErrInstallationConflict) {
		t.Fatal("unexpected claim failure", first, second)
	}
	var hash, sealed string
	if err := db.DB().DB.QueryRow("SELECT password_hash,totp_secret FROM users WHERE email=$1 AND admin", o.email).Scan(&hash, &sealed); err != nil {
		t.Fatal(err)
	}
	actual, err := security.Open(sealed)
	if err != nil || actual != o.secret || !security.VerifyPassword(hash, o.password) {
		t.Fatal("administrator credentials were unusable")
	}

	// 数据库已提交时，重启应保留管理员凭据并补写本地安装回执
	effective, err := s.read()
	if err != nil || s.complete || s.local.ID == "" {
		t.Fatal("missing staged facilities", err)
	}
	row, err := findInstance(t.Context(), db.DB().DB)
	if err != nil || row == nil {
		t.Fatal("missing database receipt", err)
	}
	if _, err = s.reopen(effective, row); err != nil {
		t.Fatal(err)
	}
	state, complete, err := readState(s.options.Directory)
	if err != nil || !complete || state.ID != row.id {
		t.Fatal("incomplete installation", err)
	}
	effective.Security.EncryptionKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := row.apply(effective, state); !errors.Is(err, apperrors.ErrInstallationConflict) {
		t.Fatal("incorrect master key accepted", err)
	}
}

// TestWizardBlankDeploymentFields 验证部署字段留空时，重启会沿用安装向导保存的设置
func TestWizardBlankDeploymentFields(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, name := range []string{"CERUNITE_DATABASE_HOST", "CERUNITE_DATABASE_PASSWORD", "CERUNITE_URLS_API", "CERUNITE_REDIS_PASSWORD"} {
		t.Setenv(name, "")
	}
	s := startup{options: Options{Directory: t.TempDir()}, source: func(v map[string]any) (*config.Config, error) { return config.Read("", nil, v) }}
	base, err := s.read()
	if err != nil || base.ValidateSetup() != nil {
		t.Fatal("installation listener could not start", err)
	}
	form := url.Values{
		"database.host": {"db.test"}, "database.name": {"cerunite"}, "database.user": {"cerunite"}, "database.port": {"5432"},
		"database.password": {"database fixture"}, "database.ssl_mode": {"verify-full"}, "redis.password": {"cache fixture"},
		"redis.address": {"cache.test:6379"}, "redis.db": {"0"}, "urls.api": {"https://api.example.test"},
		"urls.account": {"https://account.example.test"}, "security.rp_id": {"example.test"},
	}
	chosen, err := s.formConfig(base, form)
	if err != nil {
		t.Fatal(err)
	}

	// 按服务重启时使用的部署设置重新加载已保存的字段
	reopened, err := resolveFacilities(s.source, deploymentValues(chosen))
	if err != nil || reopened.Database.Host != form.Get("database.host") || reopened.Database.Password != form.Get("database.password") ||
		reopened.Redis.Password != form.Get("redis.password") || reopened.URLs.API != form.Get("urls.api") {
		t.Fatal("blank deployment fields masked an installation setting", err)
	}
}

// TestWizardEntry 验证未安装时可查询安装状态，只有提交安装凭据才能进入配置表单
func TestWizardEntry(t *testing.T) {
	t.Chdir(t.TempDir())
	source := func(v map[string]any) (*config.Config, error) { return config.Read("", nil, v) }
	dir := t.TempDir()
	token, err := operatorToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	view, err := template.New("setup").Parse(setupHTML)
	if err != nil {
		t.Fatal(err)
	}
	w := wizard{startup: &startup{options: Options{Directory: dir}, source: source}, token: token, view: view}
	server := httptest.NewServer(w.server(context.Background()).Handler)
	defer server.Close()

	for _, tc := range []struct {
		path     string
		status   int
		contains string
	}{
		{"/", 200, "setup-token"}, {"/setup/status", 200, "installation_required"}, {"/healthz", 503, ""}, {"/api/v1/account", 404, ""},
	} {
		res, err := http.Get(data.StrConcat(server.URL, tc.path))
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != tc.status || !strings.Contains(string(data), tc.contains) {
			t.Fatal("unexpected installation route", tc.path, err)
		}
	}

	// 确认公开的安装状态响应省略数据库和缓存的连接信息
	for _, v := range []string{"", token} {
		res, err := http.PostForm(data.StrConcat(server.URL, "/setup"), url.Values{"token": {v}})
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || (res.StatusCode == 200) != (v == token) || strings.Contains(string(data), "name=\"admin_totp\"") != (v == token) {
			t.Fatal("invalid setup form access", err)
		}
	}
	if info, err := os.Stat(filepath.Join(dir, "setup-token")); err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("setup credential was not private", err)
	}
}
