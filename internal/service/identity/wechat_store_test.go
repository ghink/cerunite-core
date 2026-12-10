package identity

// cspell:ignore synctest

import (
	"context"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
)

// identityTestDatabase 创建独立的平台身份数据库模式
func identityTestDatabase(t *testing.T) {
	t.Helper()
	engine := testutil.PostgreSQL(t)
	previous := database.E
	database.E = engine
	t.Cleanup(func() { database.E = previous })
	if err := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); err != nil {
		t.Fatal(err)
	}
}

// TestWechatStoredTicketsRefreshAndRevocation 验证微信存储的票据刷新和撤销功能
func TestWechatStoredTicketsRefreshAndRevocation(t *testing.T) {
	identityTestDatabase(t)
	f := &wechatStoreFixture{component: wechatFixture(t), ctx: context.Background(), now: time.Now().UTC().Truncate(time.Second)}
	newest := f.verifyTicketStorage(t)
	f.verifyConcurrentRefresh(t)
	f.verifyRevocationOrder(t)
	f.verifyEventProvenance(t, newest)
	f.verifyAuditRollback(t)
}

// wechatStoreFixture 负责存储相关的组件和共享事件时钟校验
type wechatStoreFixture struct {
	component *WechatComponent
	ctx       context.Context
	now       time.Time
}

// store 验证并持久化加密的组件事件
func (f *wechatStoreFixture) store(t *testing.T, kind, appID, ticket string, at time.Time) *WechatEvent {
	t.Helper()
	pattern := data.StrConcat(
		"<xml><AppId>%s</AppId><CreateTime>%d</CreateTime><InfoType>%s</InfoType>",
		"<ComponentVerifyTicket>%s</ComponentVerifyTicket><AuthorizerAppid>%s</AuthorizerAppid></xml>",
	)
	plain := fmt.Sprintf(pattern, f.component.appID, at.Unix(), kind, ticket, appID)
	query, raw := encryptedWechat(t, f.component, plain, f.component.appID, f.now)
	event, err := f.component.VerifyEvent(query, raw, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.component.StoreVerifiedEvent(f.ctx, database.E.DB().DB, event, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	return event
}

// verifyTicketStorage 验证票据的排序、去重以及组件绑定加密
func (f *wechatStoreFixture) verifyTicketStorage(t *testing.T) *WechatEvent {
	t.Helper()
	if _, err := f.component.StoredComponentToken(f.ctx); !errors.Is(err, apperrors.ErrPlatformUnavailable) {
		t.Fatal("token minted without verified ticket", err)
	}
	newest := f.store(t, "component_verify_ticket", "", "latest-ticket-secret", f.now)
	if err := f.component.StoreVerifiedEvent(f.ctx, database.E.DB().DB, newest, "127.0.0.1"); err != nil {
		t.Fatal("duplicate event failed", err)
	}
	f.store(t, "component_verify_ticket", "", "old-ticket-secret", f.now.Add(-time.Minute))

	var sealed string
	query := "SELECT sealed_credentials FROM platform_components WHERE platform='wechat' AND component_app_id=$1"
	if err := database.E.DB().DB.QueryRow(query, f.component.appID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, "ticket-secret") {
		t.Fatal("ticket persisted in plaintext")
	}
	value, err := openComponentSecrets(f.component.appID, sealed)
	if err != nil || value.Ticket != "latest-ticket-secret" {
		t.Fatal("old ticket overwrote new ticket")
	}
	if _, err := openComponentSecrets("another-component", sealed); err == nil {
		t.Fatal("ciphertext accepted under another component")
	}
	return newest
}

// verifyConcurrentRefresh 在票据轮换后检查共享刷新和重用情况
func (f *wechatStoreFixture) verifyConcurrentRefresh(t *testing.T) {
	t.Helper()
	var requests atomic.Int32
	f.component.http.Transport = platformTransport(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		raw, _ := ioReadRequest(r)
		if !strings.Contains(string(raw), "latest-ticket-secret") {
			t.Error("refreshed with obsolete ticket")
		}
		return platformReply(`{"component_access_token":"encrypted-component-token","expires_in":7200}`), nil
	})

	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			token, err := f.component.StoredComponentToken(f.ctx)
			if err != nil || token != "encrypted-component-token" {
				t.Error("serialised refresh failed", err)
			}
		})
	}
	group.Wait()
	if requests.Load() != 1 {
		t.Fatalf("concurrent refresh made %d calls", requests.Load())
	}

	f.store(t, "component_verify_ticket", "", "next-ticket-secret", f.now.Add(time.Second))
	if _, err := f.component.StoredComponentToken(f.ctx); err != nil || requests.Load() != 1 {
		t.Fatal("new ticket invalidated usable token", err)
	}
}

// verifyRevocationOrder 检查重复事件和明确的重新授权优先级
func (f *wechatStoreFixture) verifyRevocationOrder(t *testing.T) {
	t.Helper()
	if _, err := database.E.Exec("INSERT INTO oidc_clients(id,name,kind) VALUES('mini-client','Mini','public')"); err != nil {
		t.Fatal(err)
	}
	insert := data.StrConcat(
		"INSERT INTO platform_connections(id,platform,component_app_id,client_id,name,app_id,status,sealed_credentials,authorised_at)\n",
		"VALUES('mini-connection','wechat',?,'mini-client','Customer','wxcustomer','active','encrypted-customer-grant',?)",
	)
	if _, err := database.E.Exec(insert, f.component.appID, f.now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	revoked := f.store(t, "unauthorized", "wxcustomer", "", f.now)
	if err := f.component.StoreVerifiedEvent(f.ctx, database.E.DB().DB, revoked, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}

	// 检查被撤销的授权以及发生重复事件后的单次审计
	var status, credentials string
	var epoch int
	grantQuery := "SELECT status,sealed_credentials,authority_epoch FROM platform_connections WHERE id='mini-connection'"
	if err := database.E.DB().DB.QueryRow(grantQuery).Scan(&status, &credentials, &epoch); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" || credentials != "" || epoch != 1 {
		t.Fatal("revocation was not atomic or duplicate event took effect twice")
	}
	var audits int
	if err := database.E.DB().DB.QueryRow("SELECT count(*) FROM audits WHERE event='identity.platform_revoked'").Scan(&audits); err != nil || audits != 1 {
		t.Fatal("revocation audit missing or duplicated", err)
	}

	// 对已被撤销的连接应用一个延迟授权事件
	f.store(t, "authorized", "wxcustomer", "", f.now.Add(time.Second))
	if err := database.E.DB().DB.QueryRow("SELECT status FROM platform_connections WHERE id='mini-connection'").Scan(&status); err != nil || status != "revoked" {
		t.Fatal("authorisation event resurrected a grant")
	}

	// 在重放旧的撤销操作之前，必须明确重新授权
	update := data.StrConcat(
		"UPDATE platform_connections SET status='active',sealed_credentials='new-encrypted-grant',",
		"authorised_at=?,authority_epoch=authority_epoch+1 WHERE id='mini-connection'",
	)
	if _, err := database.E.Exec(update, f.now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	f.store(t, "unauthorized", "wxcustomer", "", f.now.Add(time.Second))
	if err := database.E.DB().DB.QueryRow("SELECT status FROM platform_connections WHERE id='mini-connection'").Scan(&status); err != nil || status != "active" {
		t.Fatal("old revocation undid fresh authorisation")
	}
	var receipts int
	if err := database.E.DB().DB.QueryRow("SELECT count(*) FROM platform_event_receipts").Scan(&receipts); err != nil || receipts != 6 {
		t.Fatalf("event receipts are not deduplicated: %d %v", receipts, err)
	}
}

// verifyEventProvenance 拒绝没有匹配验证组件的事件
func (f *wechatStoreFixture) verifyEventProvenance(t *testing.T, newest *WechatEvent) {
	t.Helper()
	other := wechatFixture(t)
	other.appID = "another-component"
	if err := other.StoreVerifiedEvent(f.ctx, database.E.DB().DB, newest, "127.0.0.1"); !errors.Is(err, apperrors.ErrPlatformSignature) {
		t.Fatal("event from a different component accepted")
	}
	if err := f.component.StoreVerifiedEvent(f.ctx, database.E.DB().DB, nil, "127.0.0.1"); !errors.Is(err, apperrors.ErrPlatformSignature) {
		t.Fatal("unverified event accepted")
	}
}

// verifyAuditRollback 验证审计失败是否会回滚授权和事件接收
func (f *wechatStoreFixture) verifyAuditRollback(t *testing.T) {
	t.Helper()
	rejectAudit := data.StrConcat(
		"CREATE FUNCTION reject_platform_audit() RETURNS trigger LANGUAGE plpgsql AS $$ ",
		"BEGIN RAISE EXCEPTION 'test audit failure'; END $$;\n",
		"CREATE TRIGGER reject_platform_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION reject_platform_audit()",
	)
	if _, err := database.E.Exec(rejectAudit); err != nil {
		t.Fatal(err)
	}
	pattern := "<xml><AppId>%s</AppId><CreateTime>%d</CreateTime><InfoType>unauthorized</InfoType><AuthorizerAppid>wxcustomer</AuthorizerAppid></xml>"
	plain := fmt.Sprintf(pattern, f.component.appID, f.now.Add(2*time.Second).Unix())
	query, raw := encryptedWechat(t, f.component, plain, f.component.appID, f.now)
	failedEvent, err := f.component.VerifyEvent(query, raw, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.component.StoreVerifiedEvent(f.ctx, database.E.DB().DB, failedEvent, "127.0.0.1"); err == nil {
		t.Fatal("audit failure did not abort event transaction")
	}

	var status, credentials string
	grantQuery := "SELECT status,sealed_credentials FROM platform_connections WHERE id='mini-connection'"
	err = database.E.DB().DB.QueryRow(grantQuery).Scan(&status, &credentials)
	if err != nil || status != "active" || credentials != "new-encrypted-grant" {
		t.Fatal("failed transaction changed grant", err)
	}
	var receipts int
	receiptQuery := "SELECT count(*) FROM platform_event_receipts WHERE id=$1"
	if err := database.E.DB().DB.QueryRow(receiptQuery, failedEvent.ID).Scan(&receipts); err != nil || receipts != 0 {
		t.Fatal("failed transaction consumed event receipt", err)
	}
}

// ticketedComponentFixture 使用一张已验证的票据和一次短暂的刷新查询来准备存储
func ticketedComponentFixture(t *testing.T) *wechatStoreFixture {
	t.Helper()
	identityTestDatabase(t)
	previous := componentRefreshPoll
	componentRefreshPoll = 10 * time.Millisecond
	t.Cleanup(func() { componentRefreshPoll = previous })
	f := &wechatStoreFixture{component: wechatFixture(t), ctx: context.Background(), now: time.Now().UTC().Truncate(time.Second)}
	f.store(t, "component_verify_ticket", "", "first-ticket-secret", f.now)
	return f
}

// stored 读取并使用当前租约所有者解密组件凭据
func (f *wechatStoreFixture) stored(t *testing.T) (*componentSecrets, string) {
	t.Helper()
	var sealed, owner string
	query := "SELECT sealed_credentials,refresh_owner FROM platform_components WHERE platform='wechat' AND component_app_id=$1"
	if err := database.E.DB().DB.QueryRow(query, f.component.appID).Scan(&sealed, &owner); err != nil {
		t.Fatal(err)
	}
	value, err := openComponentSecrets(f.component.appID, sealed)
	if err != nil {
		t.Fatal(err)
	}
	return value, owner
}

// rewrite 替换存储的令牌和刷新租约，就像另一个实例会做的那样
func (f *wechatStoreFixture) rewrite(t *testing.T, token string, lifetime time.Duration, owner string, lease time.Duration) {
	t.Helper()
	value, _ := f.stored(t)
	value.Token, value.Expires = token, time.Now().Add(lifetime)
	sealed, err := sealPlatformSecrets(value)
	if err != nil {
		t.Fatal(err)
	}
	statement := data.StrConcat(
		"UPDATE platform_components SET sealed_credentials=$1,refresh_owner=$2,",
		"refresh_expires_at=clock_timestamp()+$3*interval '1 millisecond' WHERE platform='wechat' AND component_app_id=$4",
	)
	if _, err := database.E.DB().DB.Exec(statement, sealed, owner, lease.Milliseconds(), f.component.appID); err != nil {
		t.Fatal(err)
	}
}

// serveTokens 统计组件令牌请求，并在每个请求进行中执行探测
func (f *wechatStoreFixture) serveTokens(requests *atomic.Int32, probe func() error) {
	f.component.http.Transport = platformTransport(func(*http.Request) (*http.Response, error) {
		number := requests.Add(1)
		if probe != nil {
			if err := probe(); err != nil {
				return nil, err
			}
		}
		return platformReply(fmt.Sprintf(`{"component_access_token":"component-token-%d","expires_in":7200}`, number)), nil
	})
}

// TestComponentTokenRefreshCallsPlatformOutsideTransactions 验证在平台请求过程中没有连接或行锁被持有
func TestComponentTokenRefreshCallsPlatformOutsideTransactions(t *testing.T) {
	f := ticketedComponentFixture(t)
	var requests atomic.Int32
	f.serveTokens(&requests, func() error {
		if inUse := database.E.DB().DB.Stats().InUse; inUse != 0 {
			t.Errorf("%d database connections were held during the platform request", inUse)
		}

		// 将行锁组件视为并发写入者
		tx, err := database.E.DB().DB.BeginTx(f.ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		lock := "SELECT component_app_id FROM platform_components WHERE platform='wechat' AND component_app_id=$1 FOR UPDATE NOWAIT"
		if _, err := tx.Exec(lock, f.component.appID); err != nil {
			t.Error("component row was locked during the platform request", err)
			return err
		}
		if err := tx.Rollback(); err != nil {
			return err
		}
		f.store(t, "component_verify_ticket", "", "ticket-during-refresh", f.now.Add(time.Second))
		return nil
	})

	token, err := f.component.StoredComponentToken(f.ctx)
	if err != nil || token != "component-token-1" || requests.Load() != 1 {
		t.Fatal("refresh outside a transaction failed", err, requests.Load())
	}
	value, owner := f.stored(t)
	if value.Ticket != "ticket-during-refresh" || value.Token != "component-token-1" {
		t.Fatal("token storage replaced a ticket received during the platform request")
	}
	if owner != "" {
		t.Fatal("refresh lease was not released")
	}
}

// TestComponentTokenReadIgnoresRowLocks 验证并发读取有效令牌时不会因独占锁而互相阻塞
func TestComponentTokenReadIgnoresRowLocks(t *testing.T) {
	f := ticketedComponentFixture(t)
	var requests atomic.Int32
	f.serveTokens(&requests, nil)
	if _, err := f.component.StoredComponentToken(f.ctx); err != nil {
		t.Fatal(err)
	}

	// 在整个读取阶段，仅保留该组件的行
	tx, err := database.E.DB().DB.BeginTx(f.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	lock := "SELECT component_app_id FROM platform_components WHERE platform='wechat' AND component_app_id=$1 FOR UPDATE"
	if _, err := tx.Exec(lock, f.component.appID); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
	defer cancel()
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			token, err := f.component.StoredComponentToken(ctx)
			if err != nil || token != "component-token-1" {
				t.Error("read waited for an exclusive row lock", err)
			}
		})
	}
	group.Wait()
	if requests.Load() != 1 {
		t.Fatalf("valid token was refreshed %d times", requests.Load())
	}
}

// TestComponentTokenRefreshFailureBacksOff 检查失败的刷新操作不会在间隔时间内或新的工单出现之前重复发生
func TestComponentTokenRefreshFailureBacksOff(t *testing.T) {
	f := ticketedComponentFixture(t)
	var requests atomic.Int32
	offline := true
	f.serveTokens(&requests, func() error {
		if offline {
			return http.ErrServerClosed
		}
		return nil
	})

	for range 4 {
		if _, err := f.component.StoredComponentToken(f.ctx); !errors.Is(err, apperrors.ErrPlatformUnavailable) {
			t.Fatal("failed refresh was not reported as platform unavailability", err)
		}
	}
	if requests.Load() != 1 {
		t.Fatalf("failed refresh was repeated %d times during the back-off interval", requests.Load())
	}
	if _, owner := f.stored(t); owner != "" {
		t.Fatal("failed refresh kept its lease")
	}

	// 接受一个新的工单并重新刷新，无需等待
	offline = false
	f.store(t, "component_verify_ticket", "", "next-ticket-secret", f.now.Add(time.Second))
	token, err := f.component.StoredComponentToken(f.ctx)
	if err != nil || token != "component-token-2" || requests.Load() != 2 {
		t.Fatal("new ticket did not end the back-off interval", err, requests.Load())
	}
}

// TestComponentTokenPreservesQueryDeadline 检查一个被取消的数据库读取操作是否保留了两种错误原因
func TestComponentTokenPreservesQueryDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rejected := &pq.Error{Code: "57014"}
		engine := testutil.SQLEngine(t, testutil.SQLFixture{
			Query: func(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
				<-ctx.Done()
				return nil, rejected
			},
		})
		ctx := database.WithEngine(t.Context(), engine)
		_, err := wechatFixture(t).StoredComponentToken(ctx)
		if !errors.Is(err, apperrors.ErrPlatformUnavailable) || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, rejected) {
			t.Fatal("component token error lost the platform fault, query deadline or database cause", err)
		}
	})
}

// TestComponentTokenDefersToAnotherRefreshOwner 验证在其它实例等待或重新使用期间，租约所有者是否进行了刷新
func TestComponentTokenDefersToAnotherRefreshOwner(t *testing.T) {
	f := ticketedComponentFixture(t)
	var requests atomic.Int32
	f.serveTokens(&requests, nil)
	other := security.Token()

	// 在另一个实例拥有租约的情况下，等待而不调用平台
	f.rewrite(t, "", -time.Minute, other, 20*time.Second)
	ctx, cancel := context.WithTimeout(f.ctx, 200*time.Millisecond)
	_, err := f.component.StoredComponentToken(ctx)
	cancel()
	if !errors.Is(err, apperrors.ErrPlatformUnavailable) || !errors.Is(err, context.DeadlineExceeded) || requests.Load() != 0 {
		t.Fatal("waiting instance did not defer to the lease owner", err, requests.Load())
	}

	// 在另一个所有者完成操作后，返回其存储的令牌
	go func() {
		time.Sleep(50 * time.Millisecond)
		f.rewrite(t, "other-owner-token", time.Hour, "", 0)
	}()
	if token, err := f.component.StoredComponentToken(f.ctx); err != nil || token != "other-owner-token" || requests.Load() != 0 {
		t.Fatal("waiting instance did not receive the stored token", err, requests.Load())
	}

	// 在另一个所有者续订令牌时，在刷新范围内重用该令牌
	f.rewrite(t, "expiring-token", time.Minute, other, 20*time.Second)
	if token, err := f.component.StoredComponentToken(f.ctx); err != nil || token != "expiring-token" || requests.Load() != 0 {
		t.Fatal("usable token was withheld during another refresh", err, requests.Load())
	}

	// 接管已过期的租约
	f.rewrite(t, "", -time.Minute, other, -time.Second)
	token, err := f.component.StoredComponentToken(f.ctx)
	if err != nil || token != "component-token-1" || requests.Load() != 1 {
		t.Fatal("expired lease was not taken over", err, requests.Load())
	}
	if _, owner := f.stored(t); owner != "" {
		t.Fatal("lease owner was not cleared after the takeover")
	}
}

// ioReadRequest 读取有界测试数据请求体
func ioReadRequest(r *http.Request) ([]byte, error) {
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}
