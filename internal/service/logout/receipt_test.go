package logout

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"git.ghink.net/ghink/cerunite-core/internal/testutil/testenv"

	"github.com/gofiber/fiber/v3"
	"golang.org/x/net/html"
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// TestFrontURIsAndReturnTargets 验证前端通道端点和已注册的回调
func TestFrontURIsAndReturnTargets(t *testing.T) {
	for _, raw := range []string{"https://rp.example.com/front?x=1", "https://RP.example.com:0443/front"} {
		if !ValidFrontURI(raw, []string{"https://rp.example.com/callback"}) {
			t.Fatal("same origin rejected", raw)
		}
	}

	for _, raw := range []string{
		"https://other.example.com/front", "https://rp.example.com:8443/front", "http://rp.example.com/front",
		"https://rp.example.com/front#", "https://rp.example.com/front?sid=x", "https://rp.example.com/front?iss=x",
		"https://user@rp.example.com/front", "https://rp.example.com/front?x=%xx",
	} {
		if ValidFrontURI(raw, []string{"https://rp.example.com/callback"}) {
			t.Fatal("invalid front target accepted", raw)
		}
	}
	if Origin("https://rp.example.com;script-src/a") != "" || Origin("https://rp.example.com:99999/a") != "" {
		t.Fatal("invalid origin could enter CSP")
	}

	registered := []string{"https://app.example.com/out?x=1"}
	if !CallbackMatches("https://app.example.com/out?state=opaque&x=1", registered) {
		t.Fatal("valid state rejected")
	}
	for _, raw := range []string{
		"https://evil.example.com/out?x=1", "https://app.example.com/other?x=1", "https://app.example.com/out?x=2",
		"https://app.example.com/out?x=1&extra=1", "https://app.example.com/out?x=1&state=a&state=b",
	} {
		if CallbackMatches(raw, registered) {
			t.Fatal("unregistered return accepted", raw)
		}
	}
}

// TestStoredLogoutCallbackState 在检查存储的回调时，为每个注销请求保留状态
func TestStoredLogoutCallbackState(t *testing.T) {
	const callback = "https://app.example.test/out?tenant=one"
	request := data.StrConcat(callback, "&state=current")
	for _, stored := range []string{data.StrConcat(callback, "&state="), data.StrConcat(callback, "&%73tate=fixed")} {
		if CallbackMatches(request, []string{stored}) || CallbackMatches(stored, []string{stored}) {
			t.Fatal("stored callback with a fixed state was accepted")
		}
		if !CallbackMatches(request, []string{stored, callback}) {
			t.Fatal("invalid stored callback hid a valid registration")
		}
	}
}

// TestBrowserReceipts 验证浏览器回执
func TestBrowserReceipts(t *testing.T) {
	f := newBrowserReceiptFixture(t)
	t.Run("bounded pages, scope, binding and current metadata", f.verifyBoundedPages)
	t.Run("previously ended participants remain eligible", f.verifyEndedParticipants)
	t.Run("rollback, expiry and simultaneous consumption", f.verifyReceiptTransactions)
	t.Run("HTML escaping, CSP and removed return callback", f.verifyReceiptHTML)
}

// browserReceiptFixture 持有由回执案例共享的数据库和浏览器凭证
type browserReceiptFixture struct {
	engine  *xorm.Engine
	ctx     context.Context
	binding string
	proof   string
}

// browserReceiptDatabase 为浏览器接收准备一个独立的迁移数据库
func browserReceiptDatabase(t *testing.T) *xorm.Engine {
	t.Helper()
	dsn := os.Getenv("CERUNITE_TEST_POSTGRES")
	if dsn == "" {
		testenv.Unavailable(t, "set CERUNITE_TEST_POSTGRES")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	// 隔离回执行，并在删除数据库模式后清理连接
	schema := data.StrConcat("cerunite_front_", security.UID())
	if _, err = db.Exec(data.StrConcat("CREATE SCHEMA ", schema)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Exec(data.StrConcat("DROP SCHEMA ", schema, " CASCADE")) })

	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	engine, err := database.Open(data.StrConcat(dsn, separator, "search_path=", schema, "&timezone=UTC"))
	if err != nil {
		t.Fatal(err)
	}
	engine.SetTZDatabase(time.UTC)
	engine.SetTZLocation(time.UTC)
	t.Cleanup(func() { engine.Close() })
	database.E = engine
	t.Cleanup(func() { database.E = nil })
	if err = database.Migrate(engine); err != nil {
		t.Fatal(err)
	}
	return engine
}

// newBrowserReceiptFixture 配置签发方并创建浏览器绑定
func newBrowserReceiptFixture(t *testing.T) *browserReceiptFixture {
	t.Helper()
	engine := browserReceiptDatabase(t)
	cfg := data.StrConcat(`urls:
  api: https://api.example.com
  account: https://account.example.com
security:
  signing_key_file: data/test.pem
  rp_id: example.com
  encryption_key: `, base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32))), "\n")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.Load(path, nil); err != nil {
		t.Fatal(err)
	}

	binding := security.Token()
	return &browserReceiptFixture{engine: engine, ctx: context.Background(), binding: binding, proof: security.Digest(binding)}
}

// seed 为请求的主体和来源创建依赖方会话
func (f *browserReceiptFixture) seed(t *testing.T, subject, source string, n int) []model.Client {
	t.Helper()
	clients := make([]model.Client, n)
	for i := range clients {
		host := fmt.Sprintf("https://rp%d.example.com", i)
		c := model.Client{
			ID: security.Token(), Name: "RP", Kind: "public", Redirects: []string{data.StrConcat(host, "/callback")},
			LogoutRedirects: []string{data.StrConcat(host, "/out?static=1")}, FrontchannelLogoutURI: data.StrConcat(host, "/front?static=1&input=%3Cscript%3E"),
		}
		if _, e := f.engine.Insert(&c); e != nil {
			t.Fatal(e)
		}

		insert := data.StrConcat(
			"INSERT INTO oidc_rp_sessions(sid,subject,session_id,client_id,logout_version,backchannel_uri,frontchannel_uri,expires_at) ",
			"VALUES(?,?,?,?,1,'',?,now()+interval '1 day')",
		)
		if _, e := f.engine.Exec(insert, security.Token(), subject, source, c.ID, c.FrontchannelLogoutURI); e != nil {
			t.Fatal(e)
		}
		clients[i] = c
	}
	return clients
}

// mint 提交注销通知，并返回浏览器回执票据
func (f *browserReceiptFixture) mint(t *testing.T, subject, source, next, client string) string {
	t.Helper()
	tx, e := f.engine.DB().DB.BeginTx(f.ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if e = repository.EndRPSessions(f.ctx, tx, repository.RPSessionScope{Subject: subject, SessionID: source}); e != nil {
		t.Fatal(e)
	}
	link, e := Queue(f.ctx, tx, subject, source, f.proof, "en", next, client)
	if e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}

	parsed, e := url.Parse(link)
	if e != nil || link == "" {
		t.Fatal("no receipt", e)
	}
	return parsed.Query().Get("ticket")
}

// verifyBoundedPages 验证分页、浏览器绑定以及当前端点的元数据
func (f *browserReceiptFixture) verifyBoundedPages(t *testing.T) {
	subject, source := security.UID(), security.Token()
	clients := f.seed(t, subject, source, 25)
	f.seed(t, subject, security.Token(), 1)
	f.seed(t, security.UID(), source, 1)
	ticket := f.mint(t, subject, source, data.StrConcat(config.Get().URLs.Account, "/login"), "")
	f.seed(t, subject, source, 1)
	if err := database.TransactSQL(f.ctx, f.engine.DB().DB, nil, func(tx database.Transaction) error {
		return repository.EndRPSessions(f.ctx, tx, repository.RPSessionScope{Subject: subject, SessionID: source})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := consume(f.ctx, f.engine, ticket, security.Digest("wrong browser")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("cross-browser receipt accepted", err)
	}

	// 分别独立更改前端通道和后端通道的元数据
	update := "UPDATE oidc_clients SET frontchannel_logout_version=2,frontchannel_logout_uri='https://changed.example.com/front' WHERE id=?"
	if _, err := f.engine.Exec(update, clients[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.Exec("UPDATE oidc_clients SET logout_version=2 WHERE id=?", clients[1].ID); err != nil {
		t.Fatal(err)
	}

	p, e := consume(f.ctx, f.engine, ticket, f.proof)
	if e != nil || len(p.Targets) != 20 {
		t.Fatal("first page", len(p.Targets), e)
	}
	if _, e = consume(f.ctx, f.engine, ticket, f.proof); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("receipt replay accepted", e)
	}
	next, _ := url.Parse(p.Next)
	second, e := consume(f.ctx, f.engine, next.Query().Get("ticket"), f.proof)
	if e != nil || len(second.Targets) != 4 || second.Next != data.StrConcat(config.Get().URLs.Account, "/login") {
		t.Fatal("remaining applications truncated", len(second.Targets), e)
	}

	seen := map[string]bool{}
	for _, target := range append(p.Targets, second.Targets...) {
		u, _ := url.Parse(target.URL)
		sid := u.Query().Get("sid")
		if seen[sid] || len(sid) != 43 || u.Query().Get("iss") != config.Get().URLs.API || u.Query().Get("static") != "1" ||
			u.Host == "rp0.example.com" || u.Host == "changed.example.com" {
			t.Fatal("invalid or duplicate notification")
		}
		seen[sid] = true
	}
}

// verifyEndedParticipants 验证之前的撤销操作是否保留了通知资格
func (f *browserReceiptFixture) verifyEndedParticipants(t *testing.T) {
	subject, source := security.UID(), security.Token()
	f.seed(t, subject, source, 2)
	if _, err := f.engine.Exec("UPDATE oidc_rp_sessions SET ended_at=now()-interval '1 day' WHERE subject=? AND session_id=?", subject, source); err != nil {
		t.Fatal(err)
	}
	ticket := f.mint(t, subject, source, data.StrConcat(config.Get().URLs.Account, "/login"), "")
	p, err := consume(f.ctx, f.engine, ticket, f.proof)
	if err != nil || len(p.Targets) != 2 {
		t.Fatal("prior local revocation hid external participants", len(p.Targets), err)
	}
}

// verifyReceiptTransactions 验证回滚、到期以及并发的单一消耗情况
func (f *browserReceiptFixture) verifyReceiptTransactions(t *testing.T) {
	subject, source := security.UID(), security.Token()
	f.seed(t, subject, source, 1)
	tx := f.engine.NewSession()
	defer tx.Close()
	if err := tx.Begin(); err != nil {
		t.Fatal(err)
	}
	if err := repository.EndRPSessions(f.ctx, database.TransactionOf(tx), repository.RPSessionScope{Subject: subject, SessionID: source}); err != nil {
		t.Fatal(err)
	}
	link, e := Queue(f.ctx, database.TransactionOf(tx), subject, source, f.proof, "en", data.StrConcat(config.Get().URLs.Account, "/login"), "")
	if e != nil || link == "" {
		t.Fatal("missing transactional receipt", e)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	u, _ := url.Parse(link)
	if _, e = consume(f.ctx, f.engine, u.Query().Get("ticket"), f.proof); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("rollback leaked a receipt", e)
	}

	// 第二次消费者与一名承诺的收货人竞争
	ticket := f.mint(t, subject, source, data.StrConcat(config.Get().URLs.Account, "/login"), "")
	var wg sync.WaitGroup
	results := make(chan error, 2)
	wg.Add(2)
	for range 2 {
		go func() {
			defer wg.Done()
			_, e := consume(f.ctx, f.engine, ticket, f.proof)
			results <- e
		}()
	}
	wg.Wait()
	close(results)

	successes := 0
	for e := range results {
		if e == nil {
			successes++
		} else if !errors.Is(e, sql.ErrNoRows) {
			t.Fatal(e)
		}
	}
	if successes != 1 {
		t.Fatal("receipt consumed more than once")
	}

	// 在单独的已承诺的回执到期之后进行拒绝处理
	subject, source = security.UID(), security.Token()
	f.seed(t, subject, source, 1)
	ticket = f.mint(t, subject, source, data.StrConcat(config.Get().URLs.Account, "/login"), "")
	if _, err := f.engine.Exec("UPDATE oidc_logout_receipts SET expires_at=now()-interval '1 second' WHERE hash=?", security.Digest(ticket)); err != nil {
		t.Fatal(err)
	}
	if _, e = consume(f.ctx, f.engine, ticket, f.proof); !errors.Is(e, sql.ErrNoRows) {
		t.Fatal("expired receipt accepted", e)
	}
}

// verifyReceiptHTML 检查页面转义、nonce 策略以及已移除的回调
func (f *browserReceiptFixture) verifyReceiptHTML(t *testing.T) {
	subject, source := security.UID(), security.Token()
	clients := f.seed(t, subject, source, 1)
	next := "https://rp0.example.com/out?static=1&state=</script><script>alert(1)</script>"
	ticket := f.mint(t, subject, source, next, clients[0].ID)
	app := testutil.App()
	app.Get("/logout/complete", func(c fiber.Ctx) error { return renderReceiptForTest(c, f.engine) })
	req := httptest.NewRequest("GET", data.StrConcat("https://api.example.com/logout/complete?ticket=", ticket), nil)
	req.AddCookie(&http.Cookie{Name: "browser", Value: f.binding})
	res, e := app.Test(req)
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" ||
		res.Header.Get("Content-Language") != "en" || !strings.Contains(res.Header.Get("Content-Security-Policy"), "frame-src https://rp0.example.com") {
		t.Fatal("unsafe logout page headers", res.StatusCode)
	}

	// 解析渲染后的文档，并验证受 nonce 保护的脚本和框架的数量
	document, e := html.Parse(strings.NewReader(string(body)))
	if e != nil {
		t.Fatal(e)
	}

	scripts, frames := 0, 0
	var visit func(*html.Node)
	visit = func(n *html.Node) {
		if n.Type == html.ElementNode {
			if n.Data == "script" {
				scripts++
				nonce := ""
				for _, a := range n.Attr {
					if a.Key == "nonce" {
						nonce = a.Val
					}
				}
				if len(nonce) != 43 || !strings.Contains(res.Header.Get("Content-Security-Policy"), data.StrConcat("'nonce-", nonce, "'")) {
					t.Fatal("script without nonce")
				}
			}
			if n.Data == "iframe" {
				frames++
			}
		}

		for child := n.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	if scripts != 1 || frames != 1 {
		t.Fatal("HTML injection or missing notifications", scripts, frames)
	}

	// 在消费新生成的回执之前，先移除已注册的回调
	subject, source = security.UID(), security.Token()
	clients = f.seed(t, subject, source, 1)
	ticket = f.mint(t, subject, source, "https://rp0.example.com/out?static=1&state=opaque", clients[0].ID)
	if _, err := f.engine.Exec("UPDATE oidc_clients SET logout_redirects='[]' WHERE id=?", clients[0].ID); err != nil {
		t.Fatal(err)
	}
	p, e := consume(f.ctx, f.engine, ticket, f.proof)
	if e != nil || p.Next != data.StrConcat(config.Get().URLs.Account, "/login") {
		t.Fatal("removed callback still received state", e)
	}
}
