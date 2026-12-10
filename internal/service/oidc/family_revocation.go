package oidc

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// grantReadFailure 区分缺失的授权和基础设施故障
func grantReadFailure(err error, invalid error, operation string) error {
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, apperrors.ErrRecordNotFound) {
		return invalid
	}
	return storageFailure(err, operation)
}

// impersonationGrantFailure 如果权限检查失败，则拒绝授权，并将存储故障视为中断
func impersonationGrantFailure(err error, operation string) error {
	if apperrors.ServerFailure(err) {
		return apperrors.WithContext(err, operation)
	}

	return protocol.ErrInvalidGrant()
}

// metadataGrantFailure 区分过时的客户端元数据与存储故障
func metadataGrantFailure(err error, invalid error, operation string) error {
	if errors.Is(err, apperrors.ErrDynamicClientUnavailable) {
		return invalid
	}
	return grantReadFailure(err, invalid, operation)
}

// storageFailure 在稳定的服务分类之后保留一个协议存储中断
func storageFailure(err error, operation string) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), operation)
}

// familyFailure 在稳定的服务分类背后保留数据库故障
func familyFailure(err error, operation string) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrOIDCFamilyRevocationUnavailable, err), operation)
}

// lockFamily 串行执行轮换和因检测到重放而记录撤销意图的操作
func lockFamily(ctx context.Context, tx database.Transaction, family string) error {
	return familyFailure(repository.LockTokenFamily(ctx, tx, family), "oidc.family.lock")
}

// checkFamily 拒绝属于被标记为撤销的家族的凭据
func checkFamily(ctx context.Context, db database.Transaction, family string) error {
	blocked, err := repository.TokenFamilyBlocked(ctx, db, family)
	if err != nil {
		return familyFailure(err, "oidc.family.check")
	}
	if blocked {
		return op.ErrInvalidRefreshToken
	}
	return nil
}

// queueFamilyRevocation 在请求生命周期之外保存幂等重放撤销操作
func queueFamilyRevocation(ctx context.Context, family string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	operation := "oidc.family.queue.begin"

	// 回调中的数据库步骤共用同一事务，返回错误时整笔操作回滚
	err := database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		operation = "oidc.family.queue.lock"
		if err := repository.LockTokenFamily(ctx, tx, family); err != nil {
			return err
		}
		operation = "oidc.family.queue.persist"
		if err := repository.QueueTokenFamilyRevocation(ctx, tx, family); err != nil {
			return err
		}
		operation = "oidc.family.queue.commit"
		return nil
	})
	return familyFailure(err, operation)
}

// revokeReplayedFamily 持续重放意图并尝试立即完成
func (s *Storage) revokeReplayedFamily(ctx context.Context, family string) error {
	if err := queueFamilyRevocation(ctx, family); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.revokeFamily(ctx, family); err != nil {
		return familyFailure(err, "oidc.family.replay.revoke")
	}
	return op.ErrInvalidRefreshToken
}

// rejectCodeReplay 在原始交换参数被验证后，撤销该令牌族
func (s *Storage) rejectCodeReplay(ctx context.Context, tokenRequest op.TokenRequest) error {
	r, ok := tokenRequest.(*Request)
	if !ok || r == nil || !r.codeReplay {
		return nil
	}
	err := s.revokeReplayedFamily(ctx, r.codeFamily)
	if errors.Is(err, op.ErrInvalidRefreshToken) {
		return protocol.ErrInvalidGrant()
	}
	return err
}

// DrainFamilyRevocations 完成一批有限制的持久化重放撤销操作
func DrainFamilyRevocations(ctx context.Context) error {
	if S == nil {
		return nil
	}
	families, err := claimFamilyRevocations(ctx)
	if err != nil {
		return err
	}
	return drainFamilyBatch(ctx, families, S.revokeFamily)
}

// claimFamilyRevocations 在下一个重试窗口之前保留一个有限制的批次
func claimFamilyRevocations(ctx context.Context) ([]string, error) {
	families, err := repository.ClaimTokenFamilyRevocations(ctx, database.ForContext(ctx).DB().DB)
	return families, familyFailure(err, "oidc.family.drain.claim")
}

// drainFamilyBatch 为每个待处理的任务分配一个截止日期，并保留第一次失败的结果
func drainFamilyBatch(ctx context.Context, families []string, revoke func(context.Context, string) error) error {
	var failure error
	for _, family := range families {
		item, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		err := revoke(item, family)
		cancel()
		if err != nil && failure == nil {
			failure = familyFailure(err, "oidc.family.drain.revoke")
		}
		if ctx.Err() != nil {
			break
		}
	}
	return failure
}
