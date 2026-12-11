package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"go.gh.ink/toolbox/data"
)

// patchBody 通过管理员边界提交部分应用文档
func (f *clientAdminFixture) patchBody(t *testing.T, id, body string, status int) {
	t.Helper()
	req := httptest.NewRequest("PATCH", data.StrConcat("/clients/", id), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: f.accountRaw})
	response, err := f.request(req)

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()

	if response.StatusCode != status {
		t.Fatalf("application patch returned %d, want %d", response.StatusCode, status)
	}
}

// patchClient 创建带有授权策略的应用，供后续请求更新
func (f *clientAdminFixture) patchClient(t *testing.T) model.Client {
	t.Helper()
	client := model.Client{ID: security.Token(), Name: "Patch fixture", Kind: "public", Disabled: true,
		Redirects: []string{"https://app.example.com/callback"}, LogoutRedirects: []string{"https://app.example.com/bye"},
		BackchannelLogoutURI: "https://app.example.com/logout", AllowDeviceAuthorisation: true, AllowImpersonation: true}

	if _, err := f.engine.Insert(&client); err != nil {
		t.Fatal(err)
	}

	return f.readClient(t, client.ID)
}

// readClient 重新加载已提交的应用，包括其生成的策略修订版
func (f *clientAdminFixture) readClient(t *testing.T, id string) model.Client {
	t.Helper()
	var result model.Client

	if found, err := f.engine.ID(id).Get(&result); err != nil || !found {
		t.Fatal("application row unavailable", err)
	}

	return result
}

// TestClientPatchWaitsForDatabase 验证更新请求能等到数据库连接可用并提交修改
func TestClientPatchWaitsForDatabase(t *testing.T) {
	f := newClientAdminFixture(t)
	client := f.patchClient(t)
	pool := f.engine.DB().DB
	pool.SetMaxOpenConns(1)
	conn, err := pool.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	// 占用唯一连接超过 Fiber 默认的一秒超时，让请求在取得连接后继续执行
	released := make(chan error, 1)
	time.AfterFunc(1500*time.Millisecond, func() { released <- conn.Close() })
	t.Cleanup(func() {
		if err := <-released; err != nil {
			t.Error(err)
		}
	})

	f.patchBody(t, client.ID, `{"name":"Delayed update"}`, http.StatusOK)
	if saved := f.readClient(t, client.ID); saved.Name != "Delayed update" || saved.Revision != client.Revision+1 {
		t.Fatalf("delayed patch saved name %q and revision %d", saved.Name, saved.Revision)
	}
}

// TestClientPatchRevision 保护从相同保存的配置中编辑的回调
func TestClientPatchRevision(t *testing.T) {
	f := newClientAdminFixture(t)
	client := f.patchClient(t)
	f.patchBody(t, client.ID, `{"expected_revision":0,"redirect_uris":["https://one.example.test/callback"]}`, 200)
	f.patchBody(t, client.ID, `{"expected_revision":0,"redirect_uris":["https://two.example.test/callback"]}`, 409)
	f.patchBody(t, client.ID, `{"expected_revision":1,"redirect_uris":["https://one.example.test/callback"]}`, 200)
	stored := f.readClient(t, client.ID)
	if stored.Revision != 1 || len(stored.Redirects) != 1 || stored.Redirects[0] != "https://one.example.test/callback" {
		t.Fatal("stale or unchanged configuration altered the saved revision")
	}
}

// TestClientPatchPreservesOmittedFields 区分遗漏与明确的虚假和空洞的集合
func TestClientPatchPreservesOmittedFields(t *testing.T) {
	f := newClientAdminFixture(t)
	before := f.patchClient(t)
	f.patchBody(t, before.ID, `{"name":"  Renamed  "}`, 200)
	after := f.readClient(t, before.ID)

	if after.Name != "Renamed" || !after.Disabled || !reflect.DeepEqual(after.LogoutRedirects, before.LogoutRedirects) ||
		!reflect.DeepEqual(after.Redirects, before.Redirects) || !before.SameGrantAuthority(after) || after.DeviceVersion != before.DeviceVersion {
		t.Fatal("display-only patch changed omitted application authority")
	}

	f.patchBody(t, before.ID, `{"disabled":false,"post_logout_redirect_uris":[]}`, 200)
	after = f.readClient(t, before.ID)

	if after.Disabled || len(after.LogoutRedirects) != 0 || after.Name != "Renamed" || after.DeviceVersion != before.DeviceVersion+1 {
		t.Fatal("explicit false or empty collection was not applied")
	}

	f.patchBody(t, before.ID, `{}`, 200)

	if current := f.readClient(t, before.ID); !reflect.DeepEqual(after, current) {
		t.Fatal("empty patch changed the application")
	}

	for _, body := range []string{`{"name":""}`, `{"kind":"confidential"}`, `{"access_token_seconds":0}`} {
		f.patchBody(t, before.ID, body, 400)

		if current := f.readClient(t, before.ID); !reflect.DeepEqual(after, current) {
			t.Fatal("rejected patch changed the application")
		}
	}
}

// TestPublicClientPersistsEmptyCallbacks 验证省略的回调列表是否保持数组形态
func TestPublicClientPersistsEmptyCallbacks(t *testing.T) {
	f := newClientAdminFixture(t)
	req := httptest.NewRequest("POST", "/clients", strings.NewReader(`{"name":"No callbacks","kind":"public"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: f.accountRaw})
	response, err := f.request(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var created model.Client
	if err := json.NewDecoder(response.Body).Decode(&created); err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("public application creation returned %d, %v", response.StatusCode, err)
	}

	if created.Redirects == nil || created.LogoutRedirects == nil {
		t.Fatal("creation returned a null callback collection")
	}
	f.patchBody(t, created.ID, `{"name":"Renamed"}`, http.StatusOK)
	stored := f.readClient(t, created.ID)
	if stored.Redirects == nil || len(stored.Redirects) != 0 ||
		stored.LogoutRedirects == nil || len(stored.LogoutRedirects) != 0 {
		t.Fatal("stored callback collection changed shape after patch")
	}
}

// seedClientGrants 记录用于撤销检查的访问权限、刷新权限以及依赖方权限
func (f *clientAdminFixture) seedClientGrants(t *testing.T, client model.Client) {
	t.Helper()

	for _, table := range []struct{ name, key string }{{"oidc_tokens", "id"}, {"oidc_refresh", "hash"}} {
		query := data.StrConcat(
			"INSERT INTO ", table.name, "(", table.key, ",subject,client_id,family,data,session_id,expires_at) ",
			"VALUES(?,?,?,?,'{}',?,now()+interval '1 hour')",
		)

		if _, err := f.engine.Exec(query, security.Token(), f.actor.UID, client.ID, security.Token(), f.adminSession.ID); err != nil {
			t.Fatal(err)
		}
	}

	query := data.StrConcat(
		"INSERT INTO oidc_rp_sessions(sid,subject,session_id,client_id,logout_version,backchannel_uri,expires_at) ",
		"VALUES(?,?,?,?,?,?,now()+interval '1 hour')",
	)

	if _, err := f.engine.Exec(query, security.Token(), f.actor.UID, f.adminSession.ID, client.ID,
		client.LogoutVersion, client.BackchannelLogoutURI); err != nil {
		t.Fatal(err)
	}
}

// assertClientGrants 验证所有预置的权限，并执行注销操作，无需打印凭据
func (f *clientAdminFixture) assertClientGrants(t *testing.T, id string, revoked bool) {
	t.Helper()

	for _, query := range []string{
		"SELECT revoked FROM oidc_tokens WHERE client_id=$1",
		"SELECT revoked FROM oidc_refresh WHERE client_id=$1",
		"SELECT ended_at IS NOT NULL FROM oidc_rp_sessions WHERE client_id=$1",
		"SELECT EXISTS(SELECT 1 FROM oidc_logout_jobs WHERE client_id=$1)",
	} {
		var result bool

		if err := f.engine.DB().QueryRow(query, id).Scan(&result); err != nil || result != revoked {
			t.Fatal("application authority has an unexpected revocation state", err)
		}
	}
}

// TestClientPatchRevokesOnlyChangedAuthority 保留授权和策略，以便展示和保持策略不变
func TestClientPatchRevokesOnlyChangedAuthority(t *testing.T) {
	f := newClientAdminFixture(t)
	client := f.patchClient(t)
	f.seedClientGrants(t, client)

	for _, body := range []string{
		`{}`, `{"name":"Renamed","description":"Updated description","name_i18n":{"en":"New label"}}`,
		`{"branding":{"display_name":"Updated brand"}}`, `{"disabled":true}`, `{"messaging":{"routes":{"email":{},"sms":{}}}}`,
		`{"allowed_scopes":["offline_access","address","phone","email","profile","openid"]}`,
	} {
		f.patchBody(t, client.ID, body, 200)
		f.assertClientGrants(t, client.ID, false)

		if after := f.readClient(t, client.ID); after.DeviceVersion != client.DeviceVersion {
			t.Fatal("non-policy edit advanced device authority")
		}
	}

	f.patchBody(t, client.ID, `{"access_token_seconds":601}`, 200)
	f.assertClientGrants(t, client.ID, true)

	if after := f.readClient(t, client.ID); after.DeviceVersion != client.DeviceVersion+1 {
		t.Fatal("policy edit retained device authority")
	}
}

// TestClientPatchRollbackPreservesAuthority 在审计持久性失败的情况下，会回滚策略、令牌和注销操作
func TestClientPatchRollbackPreservesAuthority(t *testing.T) {
	f := newClientAdminFixture(t)
	before := f.patchClient(t)
	f.seedClientGrants(t, before)
	query := "CREATE FUNCTION reject_client_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'isolated audit failure'; END $$"

	if _, err := f.engine.Exec(query); err != nil {
		t.Fatal(err)
	}

	if _, err := f.engine.Exec("CREATE TRIGGER reject_client_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION reject_client_audit()"); err != nil {
		t.Fatal(err)
	}

	f.patchBody(t, before.ID, `{"disabled":false}`, 500)
	f.assertClientGrants(t, before.ID, false)

	if after := f.readClient(t, before.ID); !reflect.DeepEqual(before, after) {
		t.Fatal("failed audit persisted application changes")
	}
}

// TestClientGrantPolicyVersions 验证逐次提交的展示修改和授权修改分别推进对应版本
func TestClientGrantPolicyVersions(t *testing.T) {
	f := newClientAdminFixture(t)
	start := f.patchClient(t)
	current := f.readClient(t, start.ID)
	for _, change := range []struct {
		body             string
		revision, device int64
	}{
		{`{"name":"Display only"}`, 1, 0},
		{`{"name":"Display only"}`, 0, 0},
		{`{"frontchannel_logout_uri":"https://app.example.com/front","frontchannel_logout_session_required":true}`, 1, 1},
		{`{"backchannel_logout_session_required":true,"require_mfa":true,"max_session_age_seconds":120}`, 1, 1},
	} {
		f.patchBody(t, start.ID, change.body, 200)
		next := f.readClient(t, start.ID)
		if next.Revision != current.Revision+change.revision || next.DeviceVersion != current.DeviceVersion+change.device {
			t.Fatal("unexpected application or device policy revision", next.Revision, next.DeviceVersion)
		}
		current = next
	}
}

// TestClientPatchSecurityFieldsRevokeGrants 验证每个可编辑的策略责任是否与实际保存的授权相匹配
func TestClientPatchSecurityFieldsRevokeGrants(t *testing.T) {
	f := newClientAdminFixture(t)

	for _, change := range []struct{ name, body string }{
		{"disabled", `{"disabled":false}`},
		{"callback", `{"redirect_uris":["https://app.example.com/new-callback"]}`},
		{"logout return", `{"post_logout_redirect_uris":[]}`},
		{"access lifetime", `{"access_token_seconds":601}`},
		{"identity lifetime", `{"id_token_seconds":601}`},
		{"refresh lifetime", `{"refresh_token_days":31}`},
		{"authentication age", `{"max_session_age_seconds":120}`},
		{"authentication strength", `{"require_mfa":true}`},
		{"scopes", `{"allowed_scopes":["openid"]}`},
		{"device opt-in", `{"allow_device_authorization":false}`},
		{"delegation opt-in", `{"allow_impersonation":false}`},
		{"application category", `{"application_type":"native"}`},
		{"browser logout", `{"frontchannel_logout_uri":"https://app.example.com/front"}`},
		{"server logout", `{"backchannel_logout_uri":"https://app.example.com/new-logout"}`},
	} {

		// 分离每个策略职责并检查其对应的撤销效果
		t.Run(change.name, func(t *testing.T) {
			before := f.patchClient(t)
			f.seedClientGrants(t, before)
			f.patchBody(t, before.ID, change.body, 200)
			f.assertClientGrants(t, before.ID, true)
			after := f.readClient(t, before.ID)

			if after.DeviceVersion != before.DeviceVersion+1 {
				t.Fatal("policy edit failed to advance device authority")
			}
		})
	}
}

// TestConcurrentClientPatchesPreserveIndependentFields 在不覆盖已省略的并发更改的情况下，应用不重叠的文档
func TestConcurrentClientPatchesPreserveIndependentFields(t *testing.T) {
	f := newClientAdminFixture(t)
	client := f.patchClient(t)
	var requests sync.WaitGroup
	start := make(chan struct{})

	for _, body := range []string{`{"name":"Concurrent name"}`, `{"description":"Concurrent description"}`} {
		req := httptest.NewRequest("PATCH", data.StrConcat("/clients/", client.ID), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.CookieName("account"), Value: f.accountRaw})
		requests.Go(func() {
			<-start
			response, err := f.request(req)

			if err != nil {
				t.Error(err)
				return
			}

			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Errorf("concurrent application patch returned %d", response.StatusCode)
			}
		})
	}

	close(start)
	requests.Wait()
	if t.Failed() {
		return
	}

	after := f.readClient(t, client.ID)

	if after.Name != "Concurrent name" || after.Description != "Concurrent description" || !after.SameGrantAuthority(client) ||
		after.DeviceVersion != client.DeviceVersion {
		t.Fatal("partial application update lost an independent concurrent change")
	}
}

// TestClientFullDocumentDisplayPreservesGrants 验证提交完整文档时保留未发生变化的授权
func TestClientFullDocumentDisplayPreservesGrants(t *testing.T) {
	f := newClientAdminFixture(t)
	before := f.patchClient(t)
	f.seedClientGrants(t, before)
	body := data.StrConcat(
		`{"name":"Full document display","kind":"public","disabled":true,`,
		`"redirect_uris":["https://app.example.com/callback"],"post_logout_redirect_uris":["https://app.example.com/bye"]}`,
	)
	f.patchBody(t, before.ID, body, 200)
	f.assertClientGrants(t, before.ID, false)
	after := f.readClient(t, before.ID)
	if after.Name != "Full document display" || after.DeviceVersion != before.DeviceVersion {
		t.Fatal("display edit changed device authority")
	}
}
