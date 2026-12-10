package dynamic

import (
	"context"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
)

// resolution 拥有一项有界元数据查找功能，以及等待其结果的调用者
type resolution struct {
	done     chan struct{}
	cancel   context.CancelFunc
	waiters  int
	snapshot *Snapshot
	err      error
}

// Resolve 每个应用共享一个元数据解析，同时保留每个调用者的取消功能
func (r *Registry) Resolve(ctx context.Context, id string) (*Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, metadataStorageFailure(err, "dynamic.resolve.wait")
	}
	if _, err := cimd.Identifier(id); err != nil {
		return nil, apperrors.ErrDynamicClientUnavailable
	}
	if r == nil {
		return nil, apperrors.ErrClientMetadataUnavailable
	}
	call, err := r.joinResolution(ctx, id)
	if err != nil {
		return nil, err
	}
	defer r.leaveResolution(id, call)

	// 同一客户端可以共享正在进行的解析，每个等待者仍可单独取消
	select {
	case <-ctx.Done():
		return nil, metadataStorageFailure(ctx.Err(), "dynamic.resolve.wait")
	case <-call.done:
		return copySnapshot(call.snapshot), call.err
	}
}

// joinResolution 在没有调用者截止时间的情况下，附加一个 waiter 或启动一个有界查找
func (r *Registry) joinResolution(ctx context.Context, id string) (*resolution, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if call := r.resolutions[id]; call != nil {
		call.waiters++
		return call, nil
	}
	if len(r.resolutions) >= 64 {
		return nil, apperrors.ErrClientMetadataUnavailable
	}
	if r.resolutions == nil {
		r.resolutions = make(map[string]*resolution)
	}
	shared, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	call := &resolution{done: make(chan struct{}), cancel: cancel, waiters: 1}
	r.resolutions[id] = call
	go r.runResolution(shared, id, call)
	return call, nil
}

// runResolution 在释放其位置之前，发布一个已完成的查找结果
func (r *Registry) runResolution(ctx context.Context, id string, call *resolution) {
	call.snapshot, call.err = r.resolve(ctx, id)
	call.cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	close(call.done)
	if r.resolutions[id] == call {
		delete(r.resolutions, id)
	}
}

// leaveResolution 取消已无人等待的工作，仍有调用方等待时继续执行
func (r *Registry) leaveResolution(id string, call *resolution) {
	r.mu.Lock()
	defer r.mu.Unlock()
	call.waiters--
	if call.waiters == 0 && r.resolutions[id] == call {
		call.cancel()
		delete(r.resolutions, id)
	}
}

// copySnapshot 防止调用者共享的解决方案修改彼此的元数据
func copySnapshot(snapshot *Snapshot) *Snapshot {
	if snapshot == nil {
		return nil
	}
	copy := *snapshot
	copy.Metadata.Redirects = slices.Clone(snapshot.Metadata.Redirects)
	copy.Metadata.Scopes = slices.Clone(snapshot.Metadata.Scopes)
	return &copy
}

// maxSnapshotExpiry 独立于 HTTP 缓存指令，强制应用快照重用的最低要求
func maxSnapshotExpiry(fetched, expires time.Time) time.Time {
	minimum := fetched.Add(cimd.MinimumSnapshotLifetime)
	if expires.Before(minimum) {
		return minimum
	}
	return expires
}
