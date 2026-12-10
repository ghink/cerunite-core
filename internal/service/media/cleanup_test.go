package media

import (
	"context"
	"database/sql/driver"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/lib/pq"
)

// cleanupProbe 统计一次清理操作对脚本化数据库发出的语句数量
type cleanupProbe struct {
	cause      error
	candidates int
	connectors int
	postponed  int
}

// query 如果成功返回了一个有效资源，则返回该资源；否则，每个连接器读取操作都会因预设原因失败
func (p *cleanupProbe) query(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	if !strings.Contains(query, "media_assets") {
		p.connectors++
		return nil, p.cause
	}
	p.candidates++
	columns := []string{"id", "connector_id", "object_key"}

	if p.candidates > 1 {
		return testutil.SQLRows(columns), nil
	}
	return testutil.SQLRows(columns, []driver.Value{"abc123456789", "xyz123456789", "xyz123456789/abc123456789.png"}), nil
}

// TestCleanupUsesCurrentConnection 在等待其他连接的同时，保留连接器失败的情况
func TestCleanupUsesCurrentConnection(t *testing.T) {
	cause := &pq.Error{Code: "08006", Message: "fixture connection failure"}
	probe := &cleanupProbe{cause: cause}
	engine := testutil.SQLEngine(t, testutil.SQLFixture{
		Query: probe.query,
		Exec: func(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
			if !strings.Contains(query, nextCleanupAt) || !slices.ContainsFunc(args, func(arg driver.NamedValue) bool {
				return arg.Value == "abc123456789"
			}) {
				t.Error("unexpected clean-up statement")
			}
			probe.postponed++
			return driver.RowsAffected(1), nil
		},
	})
	previous := database.E
	database.E = engine
	t.Cleanup(func() { database.E = previous })
	engine.SetMaxOpenConns(1)

	// 对单个连接进行一次检查，并查看报告的失败情况
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := Cleanup(ctx)
	var typed *pq.Error
	if !errors.Is(err, cause) || !errors.As(err, &typed) || !errors.Is(err, apperrors.ErrAvatarStorageUnavailable) {
		t.Fatal("cleanup lost the connector failure", err)
	}
	identifiers := apperrors.Describe(err).ResourceIDs
	if !slices.Contains(identifiers, "abc123456789") || !slices.Contains(identifiers, "xyz123456789") {
		t.Fatal("cleanup failure does not identify its asset and connector", identifiers)
	}
	if probe.connectors != 1 || probe.postponed != 1 || probe.candidates != 2 || engine.DB().Stats().WaitCount != 0 {
		t.Fatal("cleanup requested a connection outside its transaction or repeated the failed asset", *probe)
	}
}

// TestCleanupContinuesPastUndeletableObjects 验证一个失败的对象会被推迟，而后续的对象则会被重新获取
func TestCleanupContinuesPastUndeletableObjects(t *testing.T) {
	fixture := newLifecycleFixture(t)
	broken, healthy := fixture.unreadableConnector(), fixture.localConnector()
	poisoned := fixture.retiredAsset(broken, 300, false)
	reclaimed := []Asset{fixture.retiredAsset(healthy, 200, true), fixture.retiredAsset(healthy, 100, true), fixture.retiredAsset(healthy, 11, false)}
	recent := fixture.retiredAsset(healthy, 5, true)

	// 回收最旧的对象后面的所有到期对象，该对象无法被移除
	err := Cleanup(context.Background())
	for _, asset := range reclaimed {
		if _, _, found := fixture.attempts(asset.ID); found || fixture.stored(asset) {
			t.Fatal("a due object behind the failing one was not reclaimed", err)
		}
	}
	if _, _, found := fixture.attempts(recent.ID); !found || !fixture.stored(recent) {
		t.Fatal("an object inside its grace period was removed")
	}

	// 报告失败情况，并附上其原因和标识符
	if !errors.Is(err, apperrors.ErrAvatarStorageUnavailable) || !errors.Is(err, apperrors.ErrConnectorCredentialsUnavailable) {
		t.Fatal("clean-up did not report the undeletable object with its cause", err)
	}
	detail := apperrors.Describe(err)
	if !slices.Contains(detail.ResourceIDs, poisoned.ID) || !slices.Contains(detail.ResourceIDs, broken.ID) ||
		!slices.Contains(detail.Operations, "media.cleanup") {
		t.Fatal("clean-up failure does not identify the asset and connector", detail.ResourceIDs, detail.Operations)
	}

	// 推迟这个失败的对象，直到它再次到期时再处理
	if attempts, delay, found := fixture.attempts(poisoned.ID); !found || attempts != 1 || delay < 14 || delay > 16 {
		t.Fatal("failed object was not postponed by the first delay", attempts, delay, found)
	}
	if err = Cleanup(context.Background()); err != nil {
		t.Fatal("a postponed object was attempted before its next attempt time", err)
	}
	if attempts, _, _ := fixture.attempts(poisoned.ID); attempts != 1 {
		t.Fatal("a postponed object was attempted again", attempts)
	}
}

// TestCleanupBackoffGrowsToItsCapAndEndsAfterRepair 检查延迟是否翻倍，保持在一定范围内，并在移除操作完成后停止
func TestCleanupBackoffGrowsToItsCapAndEndsAfterRepair(t *testing.T) {
	fixture := newLifecycleFixture(t)
	record := fixture.localConnector()
	asset := fixture.retiredAsset(record, 60, true)
	directory := filepath.Join(fixture.directory, record.ID)
	if err := os.Chmod(directory, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(directory, 0700) })
	due := func() {
		t.Helper()
		if _, err := fixture.engine.Exec("UPDATE media_assets SET next_cleanup_at=now()-interval '1 second' WHERE id=?", asset.ID); err != nil {
			t.Fatal(err)
		}
	}

	// 反复失败，并将每次延迟与加倍时间表进行比较
	for attempt, minutes := range []float64{15, 30, 60, 120, 240, 480, 960, 1440, 1440} {
		due()
		var failure *os.PathError
		if err := Cleanup(context.Background()); !errors.As(err, &failure) || !errors.Is(err, apperrors.ErrAvatarStorageUnavailable) {
			t.Fatal("filesystem failure was not reported with its cause", err)
		}
		attempts, delay, found := fixture.attempts(asset.ID)
		if !found || attempts != attempt+1 || delay < minutes-1 || delay > minutes+1 {
			t.Fatalf("attempt %d postponed by %.1f minutes instead of %.0f", attempts, delay, minutes)
		}
	}

	// 当存储支持删除时，移除该对象及其记录
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	due()
	if err := Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, found := fixture.attempts(asset.ID); found || fixture.stored(asset) {
		t.Fatal("repaired object was not reclaimed")
	}
}

// TestCleanupBoundsAttemptsOnFailingConnector 验证连接器是否失败，如果失败则停止在两个对象之后继续处理
func TestCleanupBoundsAttemptsOnFailingConnector(t *testing.T) {
	fixture := newLifecycleFixture(t)
	broken, healthy := fixture.unreadableConnector(), fixture.localConnector()
	var failing []Asset
	for index := range 5 {
		failing = append(failing, fixture.retiredAsset(broken, 500-index, false))
	}
	reclaimed := fixture.retiredAsset(healthy, 20, true)

	if err := Cleanup(context.Background()); !errors.Is(err, apperrors.ErrConnectorCredentialsUnavailable) {
		t.Fatal("failing connector was not reported", err)
	}
	if fixture.count("connector_id=? AND cleanup_attempts=1", broken.ID) != cleanupConnectorFailures ||
		fixture.count("connector_id=? AND cleanup_attempts=0", broken.ID) != int64(len(failing)-cleanupConnectorFailures) {
		t.Fatal("failing connector was attempted beyond its bound for one pass")
	}
	if _, _, found := fixture.attempts(reclaimed.ID); found || fixture.stored(reclaimed) {
		t.Fatal("healthy connector was not reclaimed behind the failing connector")
	}

	// 当时间耗尽时，保持每个对象不变
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Cleanup(ctx); err != nil || fixture.count("connector_id=? AND cleanup_attempts=0", broken.ID) != 3 {
		t.Fatal("an expired pass reported a failure or attempted an object", err)
	}
}

// TestCleanupReclaimsAbandonedReservations 在上传任务完成一小时后，才会移除正在等待处理的文件
func TestCleanupReclaimsAbandonedReservations(t *testing.T) {
	fixture := newLifecycleFixture(t)
	record := fixture.localConnector()
	abandoned, fresh := fixture.retiredAsset(record, 30, true), fixture.retiredAsset(record, 30, true)
	const statement = "UPDATE media_assets SET state='pending',retired_at=NULL,user_id=?,created_at=now()-make_interval(mins => ?) WHERE id=?"
	for id, minutes := range map[string]int{abandoned.ID: 61, fresh.ID: 59} {
		if _, err := fixture.engine.Exec(statement, fixture.user.ID, minutes, id); err != nil {
			t.Fatal(err)
		}
	}

	if err := Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, found := fixture.attempts(abandoned.ID); found || fixture.stored(abandoned) {
		t.Fatal("abandoned reservation was not reclaimed")
	}
	if _, _, found := fixture.attempts(fresh.ID); !found || !fixture.stored(fresh) {
		t.Fatal("a recent reservation was reclaimed")
	}
}
