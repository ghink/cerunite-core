package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// TestLinkRequestDispatchSerialises 验证并发工作协程确保每个请求只被提交一次
func TestLinkRequestDispatchSerialises(t *testing.T) {
	user := newLinkDispatchFixture(t)
	queueLinkFixture(t, *user.Email, "login")
	var workers sync.WaitGroup
	results := make(chan error, 12)

	for range 12 {
		workers.Go(func() { results <- DrainLinkRequests(context.Background()) })
	}

	workers.Wait()
	close(results)

	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}

	assertLinkState(t, 0, 1, 1, 1)
	var link OneTimeLink

	if found, err := database.E.Get(&link); err != nil || !found || link.Browser != security.Digest(linkFixtureBrowser) || link.Stamp != AuthStamp(user) {
		t.Fatal("queued login lost its browser or current account binding", err)
	}
}

// TestLinkRequestDispatchRollsBack 检查失败，审计写入操作保留了请求信息，但权限不完整
func TestLinkRequestDispatchRollsBack(t *testing.T) {
	user := newLinkDispatchFixture(t)
	id := queueLinkFixture(t, *user.Email, "reset")

	// 在允许重试之前，先拒绝最终发行操作并验证回滚操作
	for _, query := range []string{
		`CREATE FUNCTION reject_link_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture audit rejection' USING ERRCODE='23514'; END $$`,
		`CREATE TRIGGER reject_link_audit BEFORE INSERT ON audits FOR EACH ROW EXECUTE FUNCTION reject_link_audit()`,
	} {
		if _, err := database.E.Exec(query); err != nil {
			t.Fatal(err)
		}
	}

	err := DrainLinkRequests(context.Background())
	var cause *pq.Error

	if !errors.As(err, &cause) || cause.Code != "23514" {
		t.Fatal("dispatch discarded the audit cause", err)
	}

	assertLinkState(t, 1, 0, 0, 0)
	var attempts int

	if err := database.E.DB().QueryRow("SELECT attempts FROM auth_link_requests WHERE id=$1", id).Scan(&attempts); err != nil || attempts != 1 {
		t.Fatal("failed dispatch lost retry progress", attempts, err)
	}

	if _, err := database.E.Exec("DROP TRIGGER reject_link_audit ON audits"); err != nil {
		t.Fatal(err)
	}

	if _, err := database.E.Exec("UPDATE auth_link_requests SET next_attempt_at=now() WHERE id=?", id); err != nil {
		t.Fatal(err)
	}

	if err := DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertLinkState(t, 0, 1, 1, 1)
}

// TestOlderLinkRequestCannotReplaceNewerDelivery 验证重新排序的发布及其审计情况
func TestOlderLinkRequestCannotReplaceNewerDelivery(t *testing.T) {
	user := newLinkDispatchFixture(t)
	older := queueLinkFixture(t, *user.Email, "login")
	if _, err := database.E.Exec("UPDATE auth_link_requests SET next_attempt_at=now()+interval '1 hour' WHERE id=?", older); err != nil {
		t.Fatal(err)
	}

	queueLinkFixture(t, *user.Email, "login")
	if err := DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLinkState(t, 1, 1, 1, 1)

	// 在新的链接被消耗后，重试旧的请求
	if _, err := database.E.Exec("UPDATE one_time_links SET used_at=now()"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.E.Exec("UPDATE auth_link_requests SET next_attempt_at=now() WHERE id=?", older); err != nil {
		t.Fatal(err)
	}
	if err := DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertLinkState(t, 0, 1, 1, 1)
}

// TestDirectResetSupersedesQueuedRequest 验证两条授权路径使用相同的顺序
func TestDirectResetSupersedesQueuedRequest(t *testing.T) {
	user := newLinkDispatchFixture(t)
	ctx := context.Background()
	queueLinkFixture(t, *user.Email, "reset")

	err := database.Transact(ctx, database.E, func(tx *xorm.Session) error {
		return IssueLink(ctx, tx, user, *user.Email, "reset", "", "", "", "en", SourceApplication{})
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := DrainLinkRequests(ctx); err != nil {
		t.Fatal(err)
	}
	assertLinkState(t, 0, 1, 1, 0)
}

// TestLinkRequestDispatchChecksCurrentAccount 防止排队中的请求恢复被禁用或删除的账号
func TestLinkRequestDispatchChecksCurrentAccount(t *testing.T) {
	user := newLinkDispatchFixture(t)
	queueLinkFixture(t, *user.Email, "login")

	if _, err := database.E.Exec("UPDATE users SET disabled=true WHERE id=?", user.ID); err != nil {
		t.Fatal(err)
	}

	if err := DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertLinkState(t, 0, 0, 0, 0)
	queueLinkFixture(t, *user.Email, "reset")

	if _, err := database.E.Exec("DELETE FROM users WHERE id=?", user.ID); err != nil {
		t.Fatal(err)
	}

	if err := DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertLinkState(t, 0, 0, 0, 0)
}

// TestLinkRequestDispatchBoundsLifetime 丢弃过期的、用尽的以及无法读取的请求
func TestLinkRequestDispatchBoundsLifetime(t *testing.T) {
	user := newLinkDispatchFixture(t)

	for _, change := range []string{"expires_at=now()-interval '1 second'", "attempts=8", "payload='invalid'"} {
		id := queueLinkFixture(t, *user.Email, "login")

		var lifetime int64
		const elapsed = `SELECT extract(epoch FROM (expires_at-created_at))::bigint FROM auth_link_requests WHERE id=$1`
		if err := database.E.DB().QueryRow(elapsed, id).Scan(&lifetime); err != nil || lifetime != int64(linkRequestLifetime/time.Second) {
			t.Fatal("unexpected queue lifetime in seconds", lifetime, err)
		}

		if _, err := database.E.Exec(data.StrConcat("UPDATE auth_link_requests SET ", change, " WHERE id=?"), id); err != nil {
			t.Fatal(err)
		}

		err := DrainLinkRequests(context.Background())

		if change == "payload='invalid'" {
			if !errors.Is(err, apperrors.ErrLinkRequestInvalid) {
				t.Fatal("invalid queue payload lost its category", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}

		assertLinkState(t, 0, 0, 0, 0)
	}
}

// TestLinkRequestDispatchCancellation 在账号锁定时间超过工作协程的截止时间时，保留已排队的工作
func TestLinkRequestDispatchCancellation(t *testing.T) {
	user := newLinkDispatchFixture(t)
	queueLinkFixture(t, *user.Email, "reset")
	lock := database.E.NewSession()
	defer lock.Close()

	if err := lock.Begin(); err != nil {
		t.Fatal(err)
	}

	defer lock.Rollback()

	if _, err := lock.Exec("SELECT id FROM users WHERE id=? FOR UPDATE", user.ID); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	if err := DrainLinkRequests(ctx); err == nil {
		t.Fatal("blocked worker ignored its deadline")
	}

	assertLinkState(t, 1, 0, 0, 0)

	if err := lock.Rollback(); err != nil {
		t.Fatal(err)
	}

	if err := DrainLinkRequests(context.Background()); err != nil {
		t.Fatal(err)
	}

	assertLinkState(t, 0, 1, 1, 1)
}
