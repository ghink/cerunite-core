package oidc

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestLogoutSlowRecipientDoesNotDelayOthers 隔离失败的端点，同时保留对单连接池的访问权限
func TestLogoutSlowRecipientDoesNotDelayOthers(t *testing.T) {
	for _, pool := range []int{1, 10} {
		t.Run(map[int]string{1: "single connection", 10: "normal pool"}[pool], func(t *testing.T) {
			fixture := newLogoutDeliveryFixture(t)
			fixture.engine.SetMaxOpenConns(pool)
			slow := enqueueLogoutRecipient(t, fixture, "https://slow.example/logout", 20)
			fast := enqueueLogoutRecipient(t, fixture, "https://fast.example/logout", 1)
			started, delivered, release := make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{})
			var slowCalls atomic.Int32
			client := &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Hostname() == "slow.example" {
					slowCalls.Add(1)

					select {
					case started <- struct{}{}:
					default:
					}

					select {
					case <-release:
						return logoutTestResponse(503), nil
					case <-r.Context().Done():
						return nil, r.Context().Err()
					}
				}

				delivered <- struct{}{}
				return logoutTestResponse(204), nil
			})}
			// 在观察独立投递时，保持第一个接收方被阻止状态
			_, done := startLogoutDrain(t, fixture, client)
			awaitLogoutSignal(t, started, "slow recipient was not dispatched")
			awaitLogoutSignal(t, delivered, "slow recipient blocked another application")
			close(release)

			if err := awaitError(t, done); err != nil {
				t.Fatal(err)
			}

			if slowCalls.Load() != 1 {
				t.Fatal("failed recipient consumed another batch slot", slowCalls.Load())
			}

			assertLogoutJob(t, fixture, slow[0], "pending", "http_503", 1)
			assertLogoutJob(t, fixture, fast[0], "delivered", "http_204", 1)
		})
	}
}

// TestLogoutClaimsIsolateRecipientsAcrossWorkers 防止并行队列所有者租用相同的应用或端点
func TestLogoutClaimsIsolateRecipientsAcrossWorkers(t *testing.T) {
	fixture := newLogoutDeliveryFixture(t)
	enqueueLogoutRecipient(t, fixture, "https://shared.example/logout", 5)
	enqueueLogoutRecipient(t, fixture, "https://shared.example/logout", 5)
	enqueueLogoutRecipient(t, fixture, "https://independent.example/logout", 1)
	// 通过独立的数据库事务来争夺声明权
	var workers sync.WaitGroup
	results := make(chan *logoutJob, 10)
	failures := make(chan error, 10)

	for range 10 {
		workers.Go(func() {
			job, err := claimLogout(context.Background())

			if err != nil {
				failures <- err
				return
			}

			results <- job
		})
	}

	workers.Wait()
	close(results)
	close(failures)

	for err := range failures {
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
	}

	endpoints := map[string]int{}

	for job := range results {
		endpoints[job.Endpoint]++
	}

	if len(endpoints) != 2 || endpoints["https://shared.example/logout"] != 1 || endpoints["https://independent.example/logout"] != 1 {
		t.Fatal("recipient lease isolation failed", endpoints)
	}
}

// TestLogoutClaimsPreferEarlierDueWork 在标识符前按截止时间排序符合条件的任务
func TestLogoutClaimsPreferEarlierDueWork(t *testing.T) {
	fixture := newLogoutDeliveryFixture(t)
	enqueueLogoutRecipient(t, fixture, "https://later.example/logout", 1)
	earlier := enqueueLogoutRecipient(t, fixture, "https://earlier.example/logout", 1)

	if _, err := fixture.engine.Exec("UPDATE oidc_logout_jobs SET next_attempt_at=now()-interval '1 hour' WHERE id=?", earlier[0]); err != nil {
		t.Fatal(err)
	}

	job, err := claimLogout(context.Background())

	if err != nil || job.ID != earlier[0] {
		t.Fatal("logout queue ignored the earliest due notification", err)
	}
}

// TestLogoutCancellationPreservesAttemptBudget 释放一个被调度器中断的尝试，无需消耗接收方的重试次数
func TestLogoutCancellationPreservesAttemptBudget(t *testing.T) {
	for _, attempts := range []int{0, 7} {
		t.Run(map[int]string{0: "first attempt", 7: "last attempt"}[attempts], func(t *testing.T) {
			fixture := newLogoutDeliveryFixture(t)
			ids := enqueueLogoutRecipient(t, fixture, "https://waiting.example/logout", 1)

			if _, err := fixture.engine.Exec("UPDATE oidc_logout_jobs SET attempts=? WHERE id=?", attempts, ids[0]); err != nil {
				t.Fatal(err)
			}

			started := make(chan struct{}, 1)
			client := &http.Client{Transport: logoutTransport(func(r *http.Request) (*http.Response, error) {
				started <- struct{}{}
				<-r.Context().Done()
				return nil, r.Context().Err()
			})}
			cancel, done := startLogoutDrain(t, fixture, client)
			awaitLogoutSignal(t, started, "notification was not attempted")
			cancel()

			if err := awaitError(t, done); !errors.Is(err, context.Canceled) {
				t.Fatal("drain lost scheduler cancellation", err)
			}

			assertLogoutJob(t, fixture, ids[0], "pending", "interrupted", attempts)
			var soon bool

			if err := fixture.engine.DB().QueryRow("SELECT next_attempt_at<clock_timestamp()+interval '6 seconds' FROM oidc_logout_jobs WHERE id=$1", ids[0]).Scan(
				&soon,
			); err != nil || !soon {
				t.Fatal("scheduler interruption imposed receiver backoff", err)
			}
		})
	}
}

// schedulerContext 将调度操作与取消错误关联起来
type schedulerContext struct {
	context.Context
	cancelled error
}

// Err 标识取消待处理投递的调度器
func (ctx schedulerContext) Err() error {
	if err := ctx.Context.Err(); !errors.Is(err, context.Canceled) {
		return err
	}
	return ctx.cancelled
}

// TestLogoutCancellationDuringLookup 如果在接收方查找过程中调度器停止，则退还最后一次尝试的费用
func TestLogoutCancellationDuringLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var saved []driver.NamedValue
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: func(lookup context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
			cancel()
			return nil, lookup.Err()
		},
		Exec: func(_ context.Context, _ string, args []driver.NamedValue) (driver.Result, error) {
			saved = args
			return driver.RowsAffected(1), nil
		},
	})

	job := &logoutJob{ID: 41, Lease: "current-lease", Attempts: 8}
	scheduler := schedulerContext{ctx, apperrors.WithContext(context.Canceled, "logout.scheduler")}
	if err := new(Storage).processLogout(database.WithEngine(scheduler, engine), job, nil); err != nil {
		t.Fatal(err)
	}
	if len(saved) != 7 || saved[0].Value != int64(7) || saved[1].Value != "interrupted" || saved[2].Value != "" ||
		saved[3].Value != int64(5) || saved[4].Value != "pending" || saved[5].Value != job.ID || saved[6].Value != job.Lease {
		t.Fatalf("unexpected logout retry after cancelled lookup: %v", saved)
	}
}
