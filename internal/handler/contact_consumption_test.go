package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm/core"
)

// contactRequestResult 在 goroutine 中报告竞争请求，但不失败
type contactRequestResult struct {
	status int
	err    error
}

// startContactRequest 启动一个已认证的联系人操作，同时不改变共享的浏览器 cookie 映射
func startContactRequest(t *testing.T, browser *credentialBrowser, proof map[string]any) <-chan contactRequestResult {
	t.Helper()
	raw, err := json.Marshal(proof)

	if err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "http://localhost:8080/api/v1/account/contact", bytes.NewReader(raw))
	request.Header.Set("Origin", "http://localhost:3000")
	request.Header.Set("X-Cerunite-Client", "web")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", browser.csrf)

	for _, cookie := range browser.cookies {
		request.AddCookie(cookie)
	}

	result := make(chan contactRequestResult, 1)
	done := make(chan struct{})
	// 在不改变竞争请求共享的浏览器的情况下收集响应
	go func() {
		defer close(done)
		response, err := browser.app.Test(request, fiber.TestConfig{Timeout: 10 * time.Second})

		if err != nil {
			result <- contactRequestResult{err: err}
			return
		}

		defer response.Body.Close()
		result <- contactRequestResult{status: response.StatusCode}
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(11 * time.Second):
			t.Error("contact request did not finish before fixture cleanup")
		}
	})
	return result
}

// lockContactAccount 在 HTTP 请求验证待处理代码时，保留该写操作账号
func lockContactAccount(t *testing.T, user *model.User) (*core.Tx, int) {
	t.Helper()
	tx, err := database.E.DB().Begin()

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { tx.Rollback() })
	var id string

	if err := tx.QueryRow("SELECT id FROM users WHERE id=$1 FOR UPDATE", user.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}

	var pid int

	if err := tx.QueryRow("SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}

	return tx, pid
}

// waitContactRequests 观察直接或间接等待测试数据账号锁定的请求
func waitContactRequests(t *testing.T, blocker, expected int) {
	t.Helper()
	const query = `WITH RECURSIVE blocked(pid) AS (
 SELECT pid FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))
 UNION SELECT a.pid FROM pg_stat_activity a JOIN blocked b ON b.pid=ANY(pg_blocking_pids(a.pid))
) SELECT count(*) FROM blocked`
	deadline := time.Now().Add(3 * time.Second)

	for time.Now().Before(deadline) {
		var waiting int

		if err := database.E.DB().QueryRow(query, blocker).Scan(&waiting); err != nil {
			t.Fatal(err)
		}

		if waiting >= expected {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("contact requests did not reach the account lock")
}

// finishContactRequest 在释放观察到的数据库锁后，返回实际的边界结果
func finishContactRequest(t *testing.T, result <-chan contactRequestResult) int {
	t.Helper()

	select {
	case response := <-result:
		if response.err != nil {
			t.Fatal(response.err)
		}
		return response.status
	case <-time.After(5 * time.Second):
		t.Fatal("contact request did not finish after releasing its account lock")
		return 0
	}
}

// TestContactRechecksProofBeforeCommit 在验证证据不再具有时效性时，撤销已准备好的更改
func TestContactRechecksProofBeforeCommit(t *testing.T) {
	for _, change := range []string{"expired", "exhausted", "replaced"} {
		t.Run(change, func(t *testing.T) {
			base := newBoundaryFixture(t)
			user, browser := auditSignedInUser(t, base.app)
			proof := auditCode(t, browser, user, data.StrConcat(security.UID(), "@example.test"), "contact")
			id := proof["challenge_id"].(string)
			before := auditSnapshot(t, user, "account.contact_change")
			tx, pid := lockContactAccount(t, user)
			defer tx.Rollback()
			response := startContactRequest(t, browser, proof)
			waitContactRequests(t, pid, 1)
			changeContactProof(t, id, change)

			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}

			if status := finishContactRequest(t, response); status != 400 {
				t.Fatal("stale contact evidence was accepted", status)
			}

			assertAuditRollback(t, user, "account.contact_change", before)
		})
	}
}

// changeContactProof 在初始检查成功后，仅更改验证机构
func changeContactProof(t *testing.T, id, change string) {
	t.Helper()
	ctx := context.Background()

	switch change {
	case "expired":
		if err := cache.R.Expire(ctx, testutil.Must(cache.Key("code", id)), -time.Second).Err(); err != nil {
			t.Fatal(err)
		}
	case "exhausted":
		if err := cache.R.Set(ctx, testutil.Must(cache.Key("code-failure", id)), 5, time.Minute).Err(); err != nil {
			t.Fatal(err)
		}
	case "replaced":
		var replacement auth.CodeChallenge
		if err := cache.Get(ctx, "code", id, &replacement); err != nil {
			t.Fatal(err)
		}
		replacement.Identifier = "replacement@example.test"
		if err := cache.Put(ctx, "code", id, replacement, time.Minute); err != nil {
			t.Fatal(err)
		}
	}
}

// TestContactConcurrentProofCommitsOnce 按账号当前权限依次处理已通过验证的请求
func TestContactConcurrentProofCommitsOnce(t *testing.T) {
	base := newBoundaryFixture(t)
	user, browser := auditSignedInUser(t, base.app)
	identifier := data.StrConcat(security.UID(), "@example.test")
	proof := auditCode(t, browser, user, identifier, "contact")
	before := auditSnapshot(t, user, "account.contact_change")
	tx, pid := lockContactAccount(t, user)
	defer tx.Rollback()
	first, second := startContactRequest(t, browser, proof), startContactRequest(t, browser, proof)
	waitContactRequests(t, pid, 2)

	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	a, b := finishContactRequest(t, first), finishContactRequest(t, second)

	if !(a == 200 && b == 400 || a == 400 && b == 200) {
		t.Fatal("concurrent contact requests did not commit once", a, b)
	}

	assertContactCommitted(t, user, proof["challenge_id"].(string), "email", identifier, before)
}
