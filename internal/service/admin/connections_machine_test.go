package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/handler/managementapi"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"

	"github.com/gofiber/fiber/v3"
	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
)

// machineConnectionFixture 保留机器凭据和委托的连接
type machineConnectionFixture struct {
	parent *platformFixture
	id     string
	secret string
	issued struct {
		// Token 持有颁发的管理载体
		Token string `json:"access_token"`
	}
	conn identity.Connection
}

// verifyMachineLifecycle 检查与版本相关的委托管理和机器连接管理
func (parent *platformFixture) verifyMachineLifecycle(t *testing.T) {
	fixture := newMachineConnectionFixture(t, parent)
	fixture.issue(t)
	fixture.verifyDraft(t)
	fixture.verifyRevisionAuthority(t)
	fixture.verifyActiveLifecycle(t)
}

// newMachineConnectionFixture 创建凭据并注册管理路由
func newMachineConnectionFixture(t *testing.T, parent *platformFixture) *machineConnectionFixture {
	t.Helper()
	id, secret := data.StrConcat("mc_", security.Token()), data.StrConcat("mcs_", security.Token())
	fixture := &machineConnectionFixture{parent: parent, id: id, secret: secret}
	insert := "INSERT INTO management_credentials(id,name,secret_hash,created_by,expires_at) VALUES(?,'test worker',?,?,now()+interval '1 day')"
	if _, err := fixture.parent.engine.Exec(insert, fixture.id, security.Digest(fixture.secret), fixture.parent.actor.UID); err != nil {
		t.Fatal(err)
	}
	fixture.parent.app.Post("/management/token", managementapi.Token)
	machine := fixture.parent.app.Group("/management/v1", managementapi.Boundary)
	machine.Get("/mini-programs", managementapi.Read, Connections)
	machine.Post("/mini-programs", managementapi.Write(management.CreatePlatformConnection), CreateConnection)
	machine.Post("/mini-programs/:id/authorize", managementapi.Write(management.StartPlatformAuthorisation), AuthoriseConnection)
	machine.Post("/mini-programs/:id/activate", managementapi.Write(management.ActivatePlatformConnection), ActivateConnection)
	machine.Post("/mini-programs/:id/disconnect", managementapi.Write(management.DisconnectPlatformConnection), DisconnectConnection)
	machine.Delete("/mini-programs/:id", managementapi.Write(management.DeletePlatformConnection), DeletePendingConnection)
	return fixture
}

// issue 使用当前的凭据版本获取管理持有者
func (fixture *machineConnectionFixture) issue(t *testing.T) {
	t.Helper()
	req := httptest.NewRequest("POST", "/management/token", strings.NewReader("grant_type=client_credentials"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(fixture.id, fixture.secret)
	res, err := fixture.parent.app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(res.Body).Decode(&fixture.issued)
	res.Body.Close()
	if err != nil || res.StatusCode != 200 || fixture.issued.Token == "" {
		t.Fatal("machine issuance failed")
	}
}

// api 提交机器连接请求，并检查状态和密钥边界
func (fixture *machineConnectionFixture) api(t *testing.T, method, path string, input any, want int) []byte {
	t.Helper()
	var body io.Reader
	if input != nil {
		encoded, _ := json.Marshal(input)
		body = bytes.NewReader(encoded)
	}
	r := httptest.NewRequest(method, data.StrConcat("/management/v1/mini-programs", path), body)
	r.Header.Set("Authorization", data.StrConcat("Bearer ", fixture.issued.Token))
	if input != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	response, e := fixture.parent.app.Test(r, fiber.TestConfig{Timeout: 10 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()

	raw, _ := io.ReadAll(response.Body)
	if response.StatusCode != want {
		t.Fatalf("machine %s %s status %d want %d", method, path, response.StatusCode, want)
	}
	if bytes.Contains(raw, []byte("secret-access")) || bytes.Contains(raw, []byte("secret-refresh")) {
		t.Fatal("machine response leaked grant")
	}
	return raw
}

// startMachine 验证委托意图是否与机器凭据权限绑定
func (fixture *machineConnectionFixture) startMachine(t *testing.T, id string) string {
	t.Helper()
	var value struct {
		URL string `json:"authorization_url"`
	}
	if json.Unmarshal(fixture.api(t, "POST", data.StrConcat("/", id, "/authorize"), nil, 200), &value) != nil {
		t.Fatal("machine authorisation reply malformed")
	}
	link, e := url.Parse(value.URL)
	if e != nil || link.Host != "localhost:8080" || !identity.ValidDelegationState(link.Query().Get("state")) {
		t.Fatal("machine authorisation link malformed")
	}
	var intent platformAuthorisation
	ok, e := fixture.parent.engine.ID(security.Digest(link.Query().Get("state"))).Get(&intent)
	if e != nil || !ok || intent.ManagementCredentialID == "" || !intent.validAuthority() || intent.ActorID != "" {
		t.Fatal("delegation not purpose bound", e)
	}
	return link.Query().Get("state")
}

// advanceRevision 在受控的权限竞赛中推进凭据修订
func (fixture *machineConnectionFixture) advanceRevision(t *testing.T) {
	if _, e := fixture.parent.engine.Exec("UPDATE management_credentials SET revision=revision+1 WHERE id=?", fixture.id); e != nil {
		t.Error(e)
	}
}

// verifyDraft 验证机器草稿的 CRUD 操作以及授权委托约束
func (fixture *machineConnectionFixture) verifyDraft(t *testing.T) {
	var draft identity.Connection
	if json.Unmarshal(fixture.api(t, "POST", "", map[string]any{
		"name": "Machine draft", "platform": "wechat", "app_id": "machine-draft", "client_id": "mini",
	}, 200), &draft) != nil || draft.ID == "" {
		t.Fatal("machine draft failed")
	}
	fixture.api(t, "GET", "", nil, 200)
	fixture.api(t, "DELETE", data.StrConcat("/", draft.ID), nil, 200)
	if ok, e := fixture.parent.engine.Where("platform='wechat' AND app_id='customer-wechat'").Get(&fixture.conn); e != nil || !ok {
		t.Fatal("missing platform fixture", e)
	}
	insert := data.StrConcat(
		"INSERT INTO platform_authorisations(hash,connection_id,actor_id,session_id,auth_stamp,authority_epoch,",
		"management_credential_id,expires_at) VALUES(?,?,NULL,NULL,'',0,?,now()+interval '1 minute')",
	)
	if _, e := fixture.parent.engine.Exec(insert, security.Digest(security.Token()), fixture.conn.ID, fixture.id); e == nil {
		t.Fatal("database accepted machine delegation without a credential revision")
	} else if pg := new(pq.Error); !errors.As(e, &pg) || pg.Code != "23514" || pg.Constraint != "platform_authorisation_authority" {
		t.Fatal("delegation rejected for an unrelated reason", e)
	}
}

// verifyRevisionAuthority 在平台交换前后检查凭据变更
func (fixture *machineConnectionFixture) verifyRevisionAuthority(t *testing.T) {
	state := fixture.startMachine(t, fixture.conn.ID)
	before := fixture.parent.wechat.exchanges.Load()
	fixture.advanceRevision(t)
	fixture.parent.callback(t, "wechat", state, "native-code", false)
	if fixture.parent.wechat.exchanges.Load() != before {
		t.Fatal("stale delegation reached the platform")
	}
	fixture.issue(t)
	state = fixture.startMachine(t, fixture.conn.ID)
	fixture.parent.wechat.hook = func() { fixture.advanceRevision(t) }
	fixture.parent.callback(t, "wechat", state, "native-code", false)
	fixture.parent.wechat.hook = nil
	if current := fixture.parent.load(t, fixture.conn.ID); current.Status != "revoked" || current.SealedCredentials != "" {
		t.Fatal("stale delegation committed the exchanged platform grant")
	}
}

// verifyActiveLifecycle 在验证过程中检查激活、断开连接以及凭据撤销的情况
func (fixture *machineConnectionFixture) verifyActiveLifecycle(t *testing.T) {
	fixture.issue(t)
	state := fixture.startMachine(t, fixture.conn.ID)
	fixture.parent.callback(t, "wechat", state, "native-code", true)
	fixture.conn = fixture.parent.load(t, fixture.conn.ID)
	fixture.api(
		t,
		"POST",
		data.StrConcat("/", fixture.conn.ID, "/activate"),
		map[string]any{"app_id": fixture.conn.AppID, "authority_epoch": fixture.conn.AuthorityEpoch},
		200,
	)
	if fixture.parent.load(t, fixture.conn.ID).Status != "active" {
		t.Fatal("machine activation failed")
	}
	fixture.api(t, "POST", data.StrConcat("/", fixture.conn.ID, "/disconnect"), nil, 200)
	if current := fixture.parent.load(t, fixture.conn.ID); current.Status != "revoked" || current.SealedCredentials != "" {
		t.Fatal("machine disconnect retained platform credentials")
	}

	state = fixture.startMachine(t, fixture.conn.ID)
	fixture.parent.callback(t, "wechat", state, "native-code", true)
	fixture.conn = fixture.parent.load(t, fixture.conn.ID)
	fixture.parent.wechat.validateHook = func() {
		if _, e := fixture.parent.engine.Exec("UPDATE management_credentials SET revoked_at=clock_timestamp(),revision=revision+1 WHERE id=?", fixture.id); e != nil {
			t.Error(e)
		}
	}
	fixture.api(
		t,
		"POST",
		data.StrConcat("/", fixture.conn.ID, "/activate"),
		map[string]any{"app_id": fixture.conn.AppID, "authority_epoch": fixture.conn.AuthorityEpoch},
		401,
	)
	fixture.parent.wechat.validateHook = nil
	if fixture.parent.load(t, fixture.conn.ID).Status != "authorized" {
		t.Fatal("revocation during upstream call escaped final authorisation check")
	}
}
