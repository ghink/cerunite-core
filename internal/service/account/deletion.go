package account

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
)

// LatestDeletionRequest 返回账号拥有的最新删除请求
func LatestDeletionRequest(ctx context.Context, engine *xorm.Engine, userID string) (*model.AccountDeletionRequest, error) {
	var requests []model.AccountDeletionRequest
	err := engine.Context(ctx).Where("user_id = ?", userID).Desc("created_at", "id").Limit(1).Find(&requests)
	if err != nil {
		return nil, apperrors.WithContext(err, "account.deletion.read")
	}
	if len(requests) == 0 {
		return nil, nil
	}
	return &requests[0], nil
}

// RequestDeletion 记录一个待处理的审核，该账号的管理员会锁定该审核
func RequestDeletion(ctx context.Context, engine *xorm.Engine, a Authority, confirmUID string) (*model.AccountDeletionRequest, error) {
	// 敏感操作要求近期认证，先核对当前会话的验证时间
	if err := a.RequireRecent(); err != nil {
		return nil, err
	}
	if confirmUID != a.User.UID {
		return nil, apperrors.ErrAccountDeletionConfirmation
	}

	var request model.AccountDeletionRequest
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		if err := lockDeletionRequest(tx, a.Session, a.User); err != nil {
			return err
		}
		found, err := tx.Where("user_id = ? AND status = 'pending'", a.User.ID).Get(&request)
		if err != nil || found {
			return err
		}
		request, err = insertDeletionRequest(ctx, tx, a)
		return err
	})
	return &request, apperrors.WithContext(err, "account.deletion.request")
}

// WithdrawDeletion 在记录其审计的事务中，撤销账号的待审核状态
func WithdrawDeletion(ctx context.Context, engine *xorm.Engine, a Authority, id string) error {
	if a.Session.SupportStamp != "" {
		return apperrors.ErrOriginalAuthenticationRequired
	}
	return withAccountTx(ctx, engine, a, auth.LockCurrent, "account.deletion.withdraw", func(tx *xorm.Session) error {
		var requests []model.AccountDeletionRequest
		if err := tx.Where("id = ? AND user_id = ?", id, a.User.ID).ForUpdate().Find(&requests); err != nil {
			return apperrors.WithContext(err, "account.deletion.lock")
		}
		if len(requests) != 1 {
			return apperrors.ErrResourceNotFound
		}

		// 只有尚待处理的注销申请可以撤回，终态申请保留原结果
		if requests[0].Status != "pending" {
			return apperrors.ErrDeletionRequestProcessed
		}

		changes := map[string]any{"status": "withdrawn", "withdrawn_at": time.Now().UTC()}
		if _, err := tx.ID(id).Table(new(model.AccountDeletionRequest)).Update(changes); err != nil {
			return apperrors.WithContext(err, "account.deletion.persist")
		}
		record := repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountDeletionWithdrawn, a.Address)
		record.Details = map[string]any{"request_id": id}
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
}

// lockDeletionRequest 在保留至少一名活跃管理员的情况下重新验证账号
func lockDeletionRequest(tx *xorm.Session, s *model.Session, u *model.User) error {
	// 在重新验证捕获的账号版本时，保留管理员数量
	if u.Admin {
		if err := auth.LockAdministratorSet(tx); err != nil {
			return err
		}
	}

	if err := auth.LockRecentAccount(tx, s, u); err != nil {
		return auth.SessionFailure(err, apperrors.ErrVerificationExpired, "account.lock_deletion_request")
	}

	if u.Admin {
		// 核对还有其他启用的管理员，防止变更后无人能管理实例
		n, err := repository.CountOtherAdministrators(tx, u.ID)

		if err != nil {
			return err
		}

		if n == 0 {
			return apperrors.ErrLastAdministratorDeletion
		}
	}

	return nil
}

// insertDeletionRequest 同时记录一个新的待处理审核及其账号审计
func insertDeletionRequest(ctx context.Context, tx *xorm.Session, a Authority) (model.AccountDeletionRequest, error) {
	request := model.AccountDeletionRequest{ID: security.Token(), UserID: &a.User.ID, UserUID: a.User.UID, Status: "pending", CreatedAt: time.Now().UTC()}

	if _, err := tx.Insert(&request); err != nil {
		return model.AccountDeletionRequest{}, err
	}

	record := repository.AuditRecord(ctx, a.User.UID, a.User.UID, auditevent.AccountDeletionRequested, a.Address)
	record.Details = map[string]any{"request_id": request.ID}

	// 在审计中保留申请标识，后续审核可以追溯到这一笔注销请求
	if err := repository.WriteAudit(ctx, database.TransactionOf(tx), record); err != nil {
		return model.AccountDeletionRequest{}, err
	}

	return request, nil
}
