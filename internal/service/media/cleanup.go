package media

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"

	"xorm.io/xorm"
)

// cleanupPassLimit 限制一次清理过程中处理的对象数量
const cleanupPassLimit = 5000

// cleanupObjectTimeout 限制某个对象从存储中的移除
const cleanupObjectTimeout = 10 * time.Second

// cleanupFailureLimit 限制一次清理过程中报告的失败情况
const cleanupFailureLimit = 5

// cleanupConnectorFailures 限制在一次处理过程中对一个连接器尝试的失败移除操作
const cleanupConnectorFailures = 2

// cleanupCandidate 在通过过程中失败的连接器之外，选择最旧的到期资产
const cleanupCandidate = `SELECT id,connector_id,object_key FROM media_assets
	WHERE state IN ('pending','retired') AND ((state='retired'
	AND retired_at<now()-interval '10 minutes') OR (state='pending'
	AND created_at<now()-interval '1 hour')) AND next_cleanup_at<=now()
	AND connector_id<>ALL(string_to_array(?,','))
	ORDER BY next_cleanup_at,created_at LIMIT 1
	FOR UPDATE SKIP LOCKED`

// nextCleanupAt 按旧的失败次数计算退避时间，重试最多推迟一天
const nextCleanupAt = "now()+LEAST(interval '24 hours',interval '15 minutes'*power(2,LEAST(cleanup_attempts,16)))"

// cleanupMu 防止同一过程中出现重复的清理操作
var cleanupMu sync.Mutex

// cleanupPass 记录在一次清理过程中遇到的失败情况，以及需要推迟到后续阶段处理的连接器
type cleanupPass struct {
	failed   map[string]int
	skipped  []string
	failures []error
}

// Cleanup 回收已退役或被遗弃的头像对象，直到没有对象可用或上下文结束
func Cleanup(ctx context.Context) error {
	if !cleanupMu.TryLock() {
		return nil
	}

	defer cleanupMu.Unlock()
	pass := &cleanupPass{failed: map[string]int{}}

	// 在预算执行期间，继续处理失败的记录
	for examined := 0; examined < cleanupPassLimit && ctx.Err() == nil; examined++ {
		if !pass.next(ctx) {
			break
		}
	}

	return pass.outcome()
}

// next 移除一项资产，并报告是否可以继续通过
func (p *cleanupPass) next(ctx context.Context) bool {
	a, found, e := cleanupAvatar(ctx, strings.Join(p.skipped, ","))

	if e == nil {
		return found
	}

	if ctx.Err() != nil {
		return false
	}

	// 报告失败，当无法选择任何资产时停止操作
	if len(p.failures) < cleanupFailureLimit {
		p.failures = append(p.failures, e)
	}

	if !found {
		return false
	}

	// 将反复出现问题的连接器推迟到后续处理，并暂时搁置该失败的资源
	p.failed[a.ConnectorID]++

	if p.failed[a.ConnectorID] == cleanupConnectorFailures {
		p.skipped = append(p.skipped, a.ConnectorID)
	}

	return postponeCleanup(ctx, a, p)
}

// outcome 结合存储分类后的失败情况
func (p *cleanupPass) outcome() error {
	if len(p.failures) == 0 {
		return nil
	}

	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrAvatarStorageUnavailable, errors.Join(p.failures...)), "media.cleanup")
}

// postponeCleanup 记录资产的失败尝试，并报告记录是否成功存储
func postponeCleanup(ctx context.Context, a Asset, p *cleanupPass) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()

	if _, e := database.ForContext(ctx).Context(ctx).Table("media_assets").
		Where("id=?", a.ID).In("state", "pending", "retired").Incr("cleanup_attempts").
		SetExpr("next_cleanup_at", nextCleanupAt).Update(map[string]any{}); e != nil {
		p.failures = append(p.failures, apperrors.WithResourceID(apperrors.WithContext(storageFailure(e), "media.cleanup.postpone"), a.ID))
		return false
	}

	return true
}

// cleanupAvatar 锁定并移除一个目标对象及其持久记录
func cleanupAvatar(ctx context.Context, skipped string) (Asset, bool, error) {
	a := Asset{}
	var claimed, empty bool

	// 在事务中领取一项待清理的头像，其他维护任务可以继续处理不同记录
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		found, err := tx.SQL(cleanupCandidate, skipped).Get(&a)
		if err != nil {
			return err
		}
		if !found {
			empty = true
			return apperrors.ErrRecordNotFound
		}
		claimed = true
		return deleteRetiredAvatar(ctx, tx, a)
	})

	if empty {
		return a, false, nil
	}
	if !claimed {
		return a, false, apperrors.WithContext(storageFailure(err), "media.cleanup.select")
	}
	if err != nil {
		return a, true, apperrors.WithResourceID(apperrors.WithResourceID(storageFailure(err), a.ConnectorID), a.ID)
	}

	return a, true, nil
}

// deleteRetiredAvatar 通过现有的清理事务移除对象字节和元数据
func deleteRetiredAvatar(ctx context.Context, tx *xorm.Session, a Asset) error {
	r, e := connector.GetIn(ctx, tx, a.ConnectorID)

	if e != nil {
		return e
	}

	store, e := Open(r)

	if e != nil {
		return e
	}

	defer store.Close()
	objectCtx, cancel := context.WithTimeout(ctx, cleanupObjectTimeout)
	defer cancel()

	if e = store.Delete(objectCtx, a.ObjectKey); e != nil {
		return e
	}

	_, e = tx.ID(a.ID).Delete(new(Asset))
	return e
}
