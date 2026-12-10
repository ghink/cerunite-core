package identity

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestAlipayGrantReconciliation 验证支付宝授权和对账
func TestAlipayGrantReconciliation(t *testing.T) {
	identityTestDatabase(t)
	database.E.SetMaxOpenConns(1)
	p, key := alipayFixture(t)
	connections := seedAlipayReconciliation(t, p)
	var calls atomic.Int32
	p.http.Transport = alipayReconciliationTransport(t, key, connections, &calls)
	assertAlipayReconciliation(t, p, &calls)
	assertAlipayReconciliationLease(t, p, key)
}

// seedAlipayReconciliation 创建具有不同对账结果的授权
func seedAlipayReconciliation(t *testing.T, p *AlipayPlatform) map[string]*Connection {
	t.Helper()
	if _, err := database.E.Exec("INSERT INTO oidc_clients(id,name,kind) VALUES('mini','Mini','public')"); err != nil {
		t.Fatal(err)
	}

	started := time.Now().Add(-time.Hour)
	connections := map[string]*Connection{}
	for _, id := range []string{"valid-app", "invalid-app", "untrusted-app", "replaced-app"} {
		c := &Connection{
			ID: id, Platform: "alipay", ComponentAppID: p.appID, ClientID: "mini", Name: id, AppID: id,
			Status: "active", AuthorisedAt: &started, GrantStartedAt: &started, UpdatedAt: time.Now(),
		}
		sealed, err := SealConnectionGrant(c, &CustomerGrant{AppID: id, Alipay: &AlipayGrant{AppID: id, Token: id, RefreshToken: "refresh-secret"}})
		if err != nil {
			t.Fatal(err)
		}
		c.SealedCredentials = sealed

		if _, err := database.E.Insert(c); err != nil {
			t.Fatal(err)
		}
		connections[id] = c
	}
	direct := &Connection{
		ID: "direct-app", Platform: "alipay", ComponentAppID: p.appID, ClientID: "mini", Name: "Direct", AppID: "direct-app",
		AccessMode: "direct", Status: "active", SealedCredentials: "direct-fixture", AuthorisedAt: &started, UpdatedAt: time.Now(),
	}
	if _, err := database.E.Insert(direct); err != nil {
		t.Fatal(err)
	}
	return connections
}

// alipayReconciliationTransport 返回签名、不可信任且过期的授权响应
func alipayReconciliationTransport(
	t *testing.T, key *rsa.PrivateKey, connections map[string]*Connection, calls *atomic.Int32,
) platformTransport {
	t.Helper()
	return platformTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		var business map[string]string
		if err := json.Unmarshal([]byte(r.PostForm.Get("biz_content")), &business); err != nil {
			t.Fatal(err)
		}

		// 模拟已签署的撤销、无效的签名以及并发授权替换
		token := business["app_auth_token"]
		id, status := token, "valid"
		if token == "untrusted-app" {
			return platformReply(`{"alipay_open_auth_token_app_query_response":{"auth_app_id":"untrusted-app","status":"invalid"},"sign":"bad"}`), nil
		}
		if token == "invalid-app" {
			status = "invalid"
		}

		if token == "replaced-app" {
			c := connections[token]
			grant := &CustomerGrant{
				AppID: c.AppID, Alipay: &AlipayGrant{AppID: c.AppID, Token: "replacement-token", RefreshToken: "new-refresh"},
			}
			sealed, err := SealConnectionGrant(c, grant)
			if err != nil {
				t.Fatal(err)
			}
			update := "UPDATE platform_connections SET authority_epoch=authority_epoch+1,sealed_credentials=?,last_checked_at=NULL,last_check_result='' WHERE id=?"
			if _, err := database.E.Exec(update, sealed, c.ID); err != nil {
				t.Fatal(err)
			}
			status = "invalid"
		}

		if token == "replacement-token" {
			id = "replaced-app"
		}
		body, _ := json.Marshal(map[string]string{"code": "10000", "auth_app_id": id, "status": status})
		return alipayReply(t, key, "alipay.open.auth.token.app.query", string(body)), nil
	})
}

// assertAlipayReconciliation 验证授权权限、数据的新鲜度以及审计的唯一性
func assertAlipayReconciliation(t *testing.T, p *AlipayPlatform, calls *atomic.Int32) {
	t.Helper()
	err := p.ReconcileDelegatedAuthorisations(context.Background())
	if !errors.Is(err, apperrors.ErrPlatformUnavailable) {
		t.Fatal("untrusted result must remain unavailable", err)
	}
	diagnostic := apperrors.Describe(err)
	if !slices.Contains(diagnostic.ResourceIDs, "untrusted-app") || !slices.Contains(diagnostic.Operations, "identity.alipay.reconcile.query") {
		t.Fatalf("untrusted result lacks diagnostic context: %+v", diagnostic)
	}
	load := func(id string) Connection {
		t.Helper()
		var c Connection
		ok, err := database.E.ID(id).Get(&c)
		if err != nil || !ok {
			t.Fatal(err)
		}
		return c
	}

	// 在检查新鲜度和审计唯一性之前，先检查权限变更
	if c := load("valid-app"); c.Status != "active" || c.LastCheckResult != "valid" {
		t.Fatal("valid grant changed")
	}
	if c := load("invalid-app"); c.Status != "revoked" || c.SealedCredentials != "" || c.LastCheckResult != "invalid" || c.AuthorityEpoch != 1 {
		t.Fatal("signed invalid grant not revoked")
	}
	if c := load("untrusted-app"); c.Status != "active" || c.SealedCredentials == "" || c.LastCheckResult != "unavailable" {
		t.Fatal("untrusted response revoked an app")
	}
	if c := load("replaced-app"); c.Status != "active" || c.AuthorityEpoch != 1 || c.LastCheckedAt != nil {
		t.Fatal("old query overwrote a newer grant")
	}
	if c := load("direct-app"); c.LastCheckedAt != nil || c.LastCheckResult != "" {
		t.Fatal("direct connection entered delegated reconciliation")
	}

	if err := p.ReconcileDelegatedAuthorisations(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := calls.Load()
	if err := p.ReconcileDelegatedAuthorisations(context.Background()); err != nil || calls.Load() != before {
		t.Fatal("fresh checks were repeated")
	}
	var audits int
	if err := database.E.DB().DB.QueryRow("SELECT count(*) FROM audits WHERE event='identity.platform_revoked'").Scan(&audits); err != nil || audits != 1 {
		t.Fatal("revocation audit not exactly once", err)
	}
}

// assertAlipayReconciliationLease 验证另一个副本是否跳过了活跃批次
func assertAlipayReconciliationLease(t *testing.T, p *AlipayPlatform, key *rsa.PrivateKey) {
	t.Helper()
	if _, err := database.E.Exec("UPDATE platform_connections SET last_checked_at=NULL WHERE id='valid-app'"); err != nil {
		t.Fatal(err)
	}
	entered, resume := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(resume) }) }
	defer release()

	// 在另一个进程尝试租约时，将第一个副本保留在平台调用内部
	p.http.Transport = platformTransport(func(r *http.Request) (*http.Response, error) {
		close(entered)
		select {
		case <-resume:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return alipayReply(t, key, "alipay.open.auth.token.app.query", `{"code":"10000","auth_app_id":"valid-app","status":"valid"}`), nil
	})

	finished := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { finished <- p.ReconcileDelegatedAuthorisations(ctx) }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("reconciliation never started")
	}
	var current Connection
	found, err := database.E.ID("valid-app").Get(&current)
	if err != nil || !found || current.LastCheckedAt == nil || current.LastCheckResult != "valid" {
		t.Fatalf("in-flight reconciliation changed the completed result: found=%v checked=%v result=%q err=%v", found, current.LastCheckedAt,
			current.LastCheckResult, err)
	}

	second, stop := context.WithTimeout(context.Background(), time.Second)
	err = p.ReconcileDelegatedAuthorisations(second)
	stop()
	if err != nil {
		t.Fatal("second replica did not skip the existing lease", err)
	}
	release()
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
}
