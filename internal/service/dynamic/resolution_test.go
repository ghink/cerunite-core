package dynamic

import (
	"context"
	"database/sql"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
)

// awaitInvalidMetadata 即使在每次调用者断开连接后，也能观察到持久的不匹配撤销情况
func awaitInvalidMetadata(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)

	for time.Now().Before(deadline) {
		snapshot, err := read(context.Background(), db, id, false)

		if err != nil {
			t.Fatal(err)
		}

		if snapshot != nil && snapshot.Invalid {
			return
		}

		time.Sleep(5 * time.Millisecond)
	}

	t.Fatal("disconnected mismatch did not durably invalidate metadata")
}

// TestResolutionMinimumLifetime 允许立即过期的验证文档被策略重复使用
func TestResolutionMinimumLifetime(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	const id = "https://minimum.example/metadata"
	var calls atomic.Int32
	r := resolver(func(context.Context, string) (cimd.Document, error) {
		calls.Add(1)
		value := document(id, "Minimum")
		value.ExpiresAt = value.FetchedAt
		return value, nil
	})
	r.allow = func(context.Context, string) (bool, error) { return calls.Load() == 0, nil }

	for range 2 {
		snapshot, err := r.Resolve(context.Background(), id)

		if err != nil || snapshot.ExpiresAt.Sub(snapshot.FetchedAt) < time.Minute {
			t.Fatal("valid zero-lifetime metadata hit the next-fetch limit", err)
		}
	}

	if calls.Load() != 1 {
		t.Fatal("verified metadata was fetched again within its minimum lifetime")
	}
}

// TestConcurrentResolutionsShareFetch 让所有并发调用者使用一种被允许的元数据获取方式
func TestConcurrentResolutionsShareFetch(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	const id = "https://shared.example/metadata"
	started, release := make(chan struct{}), make(chan struct{})
	var permits, fetches atomic.Int32
	r := resolver(func(context.Context, string) (cimd.Document, error) {
		if fetches.Add(1) == 1 {
			close(started)
		}

		<-release
		return document(id, "Shared"), nil
	})
	r.allow = func(context.Context, string) (bool, error) { return permits.Add(1) == 1, nil }
	results := make(chan *Snapshot, 12)
	failures := make(chan error, 12)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for range 12 {
		go func() { snapshot, err := r.Resolve(ctx, id); results <- snapshot; failures <- err }()
	}

	<-started
	time.Sleep(50 * time.Millisecond)
	close(release)
	var snapshots []*Snapshot
	var failure error

	for range 12 {
		if err := <-failures; err != nil {
			failure = err
		}

		snapshots = append(snapshots, <-results)
	}

	if failure != nil {
		t.Fatal("concurrent resolution failed despite a successful shared fetch", failure)
	}

	if permits.Load() != 1 || fetches.Load() != 1 {
		t.Fatal("concurrent waiters consumed multiple fetch permits")
	}

	// 返回的元数据是独立属于每个调用者的
	snapshots[0].Metadata.Redirects[0] = "https://changed.example/callback"

	if snapshots[1].Metadata.Redirects[0] == snapshots[0].Metadata.Redirects[0] {
		t.Fatal("shared resolution exposed mutable metadata to another caller")
	}
}

// TestResolutionCancellationIsIsolated 确保一名幸存的服务员不受发起请求的影响
func TestResolutionCancellationIsIsolated(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	const id = "https://cancellation.example/metadata"
	started, release := make(chan struct{}), make(chan struct{})
	var fetches atomic.Int32
	r := resolver(func(ctx context.Context, _ string) (cimd.Document, error) {
		if fetches.Add(1) == 1 {
			close(started)
		}

		select {
		case <-ctx.Done():
			return cimd.Document{}, ctx.Err()
		case <-release:
			return document(id, "Shared"), nil
		}
	})
	first, cancel := context.WithCancel(context.Background())
	firstResult, secondResult := make(chan error, 1), make(chan error, 1)
	go func() { _, err := r.Resolve(first, id); firstResult <- err }()
	<-started
	go func() { _, err := r.Resolve(context.Background(), id); secondResult <- err }()
	time.Sleep(50 * time.Millisecond)
	cancel()

	if err := <-firstResult; !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled waiter did not retain its cancellation cause", err)
	}

	close(release)

	if err := <-secondResult; err != nil || fetches.Load() != 1 {
		t.Fatal("initiating cancellation interrupted another waiter", err)
	}
}

// TestResolutionFailureCanRetry 不会将短暂的查找失败作为应用权限进行缓存
func TestResolutionFailureCanRetry(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	const id = "https://retry.example/metadata"
	r := resolver(func(context.Context, string) (cimd.Document, error) {
		return cimd.Document{}, apperrors.ErrClientMetadataUnavailable
	})

	if _, err := r.Resolve(context.Background(), id); !errors.Is(err, apperrors.ErrClientMetadataUnavailable) {
		t.Fatal("transient metadata failure lost its category", err)
	}

	r.fetch = func(context.Context, string) (cimd.Document, error) { return document(id, "Recovered"), nil }

	if snapshot, err := r.Resolve(context.Background(), id); err != nil || snapshot.Metadata.Name != "Recovered" {
		t.Fatal("metadata lookup did not recover after a transient failure", err)
	}
}

// TestResolutionAbandonmentCancelsFetch 当最终服务员断开连接时，发布外出工作
func TestResolutionAbandonmentCancelsFetch(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	const id = "https://abandoned.example/metadata"
	started, stopped := make(chan struct{}), make(chan struct{})
	r := resolver(func(ctx context.Context, _ string) (cimd.Document, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return cimd.Document{}, ctx.Err()
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := r.Resolve(ctx, id); result <- err }()

	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("metadata fetch did not start")
	}

	cancel()

	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal("abandoned resolution lost its cancellation cause", err)
	}

	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("abandoned resolution retained its outbound fetch")
	}
}

// TestMissingMetadataPolicyIsUnavailable 将缺失的全局策略记录视为基础设施故障
func TestMissingMetadataPolicyIsUnavailable(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	mustExec(t, db, "DELETE FROM oidc_metadata_policy")
	r := resolver(func(context.Context, string) (cimd.Document, error) {
		t.Error("missing global policy unexpectedly permitted a metadata fetch")
		return cimd.Document{}, apperrors.ErrClientMetadataUnavailable
	})
	_, err := r.Resolve(context.Background(), "https://policy.example/metadata")
	if !errors.Is(err, apperrors.ErrServiceUnavailable) || !errors.Is(err, sql.ErrNoRows) ||
		errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
		t.Fatal("missing global policy became permanently invalid client authority", err)
	}
}
