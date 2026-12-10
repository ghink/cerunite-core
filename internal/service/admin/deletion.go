package admin

import (
	"context"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// deletionRequestRow 读取包含当前账号元数据的删除记录
type deletionRequestRow struct {
	model.AccountDeletionRequest `xorm:"extends"`
	DisplayName                  string `xorm:"display_name"`
	UserExists                   bool   `xorm:"user_exists"`
	Total                        int64
}

// deletionRequestView 进行删除审核，但不使用存储的账号密钥
type deletionRequestView struct {
	ID              string     `json:"id"`
	UserUID         string     `json:"user_uid"`
	Status          string     `json:"status"`
	RejectionReason string     `json:"rejection_reason"`
	ReviewerUID     string     `json:"reviewer_uid"`
	CreatedAt       time.Time  `json:"created_at"`
	ReviewedAt      *time.Time `json:"reviewed_at"`
	WithdrawnAt     *time.Time `json:"withdrawn_at"`
	DisplayName     string     `json:"display_name"`
	UserExists      bool       `json:"user_exists"`
}

// publicDeletionRequests 存储请求的项目和当前账号的元数据
func publicDeletionRequests(rows []deletionRequestRow) ([]deletionRequestView, int64) {
	items := make([]deletionRequestView, 0, len(rows))
	var total int64
	for _, row := range rows {
		total = row.Total
		if row.ID == "" {
			continue
		}
		items = append(items, deletionRequestView{
			ID: row.ID, UserUID: row.UserUID, Status: row.Status, RejectionReason: row.RejectionReason,
			ReviewerUID: row.ReviewerUID, CreatedAt: row.CreatedAt, ReviewedAt: row.ReviewedAt,
			WithdrawnAt: row.WithdrawnAt, DisplayName: row.DisplayName, UserExists: row.UserExists,
		})
	}
	return items, total
}

// ListDeletionRequests 列出选定状态的账号删除请求
func ListDeletionRequests(ctx context.Context, engine *xorm.Engine, p model.Page, status string) ([]deletionRequestView, int64, error) {
	if status != "" && status != "pending" && status != "approved" && status != "rejected" && status != "withdrawn" {
		return nil, 0, apperrors.ErrDeletionStatusInvalid
	}

	// 使用单条声明快照，并在请求页面为空时保留计数
	const source = " FROM account_deletion_requests r"
	filter := ""
	args := make([]any, 0, 4)
	if status != "" {
		filter = " WHERE r.status = ?"
		args = append(args, status, status)
	}

	query := data.StrConcat(
		"WITH tally AS (SELECT count(*) AS total", source, filter, ") ",
		"SELECT page.*, tally.total FROM tally LEFT JOIN LATERAL (",
		"SELECT r.*, COALESCE(u.display_name, '') AS display_name, u.id IS NOT NULL AS user_exists", source,
		" LEFT JOIN users u ON u.id = r.user_id", filter,
		" ORDER BY r.created_at DESC, r.id DESC LIMIT ? OFFSET ?",
		") page ON TRUE ORDER BY page.created_at DESC, page.id DESC",
	)
	args = append(args, p.Size, p.Offset())
	session := engine.Context(ctx)
	defer session.Close()
	var rows []deletionRequestRow
	if err := session.SQL(query, args...).Find(&rows); err != nil {
		return nil, 0, apperrors.WithContext(err, "admin.deletion.list.page")
	}
	items, total := publicDeletionRequests(rows)
	return items, total, nil
}

// DecideDeletionRequest 批准或驳回待处理的账号删除请求
func DecideDeletionRequest(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid, id string, input DeletionReview) error {
	// 需要浏览器权限才能审核账号删除操作
	if management.PrincipalFromContext(ctx) != nil {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.review_deletion_request")
	}
	if input.Decision != "approve" && input.Decision != "reject" {
		return apperrors.ErrDeletionDecisionInvalid
	}

	input.Reason = strings.TrimSpace(input.Reason)
	if input.Decision == "reject" {
		if input.Reason == "" || !utf8.ValidString(input.Reason) || utf8.RuneCountInString(input.Reason) > 1000 {
			return apperrors.ErrDeletionReasonLengthInvalid
		}
		for _, char := range input.Reason {
			if unicode.IsControl(char) && char != '\n' && char != '\t' || unicode.In(char, unicode.Cf) {
				return apperrors.ErrDeletionReasonInvalid
			}
		}
	} else if input.ConfirmUID != uid {
		return apperrors.ErrDeletionApprovalConfirmation
	}

	scope := ordinaryMutation
	event := auditevent.AdminAccountDeletionRejected
	if input.Decision == "approve" {
		event = auditevent.AdminAccountDeletionApproved
		scope = administratorMutation
	}

	// 在账号变更事务中取得当前目标，后面的修改都针对锁定的账号记录
	return mutateAccount(ctx, engine, source.account(ctx, uid), event, scope, func(tx *xorm.Session, u, actor *model.User) error {
		return resourceFailure(reviewAccountDeletion(ctx, tx, u, actor, id, source.Address, input), "admin.deletion.review", id)
	})
}

// DeletionReview 携带审核决定、驳回原因和账号确认信息
type DeletionReview struct {
	// Decision 决定是否批准或拒绝请求
	Decision string `json:"decision"`
	// Reason 在拒绝请求时记录必要的说明
	Reason string `json:"reason"`
	// ConfirmUID 在批准删除时确认目标账号
	ConfirmUID string `json:"confirm_uid"`
}

// reviewAccountDeletion 在管理员事务中应用待定的删除决定
func reviewAccountDeletion(
	ctx context.Context, tx *xorm.Session, u, actor *model.User, id, address string, input DeletionReview,
) error {
	// 目标账号与操作者相同时拒绝这项管理操作
	if err := noSelf(u, actor); err != nil {
		return err
	}
	var requests []model.AccountDeletionRequest
	if err := tx.Where("id = ? AND user_id = ?", id, u.ID).ForUpdate().Find(&requests); err != nil {
		return err
	}
	if len(requests) != 1 {
		return apperrors.ErrResourceNotFound
	}
	request := requests[0]
	if request.Status != "pending" {
		return apperrors.ErrDeletionRequestProcessed
	}

	status, reason := "rejected", input.Reason
	if input.Decision == "approve" {
		if err := keepAdministrator(tx, u); err != nil {
			return err
		}
		status, reason = "approved", ""
	}
	now, err := database.WallClock(tx)
	if err != nil {
		return err
	}
	if _, err := tx.Table(new(model.AccountDeletionRequest)).Where("id = ?", request.ID).Update(map[string]any{
		"status": status, "rejection_reason": reason, "reviewer_uid": actor.UID, "reviewed_at": now,
	}); err != nil {
		return err
	}

	// 在记录并删除已批准的账号之前，撤销其账号权限
	if input.Decision == "approve" {
		// 在这次账号变更的事务中一并撤销现有会话、应用授权和个人令牌
		if err := repository.RevokeUser(ctx, tx, u); err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, actor.UID, u.UID, auditevent.AccountDeleted, address)
		record.Details = map[string]any{"request_id": request.ID, "requested_by": u.UID}

		// 删除账号前先把申请标识和请求人写入审计，账号删除后仍可追溯审批来源
		if err := repository.WriteAudit(ctx, database.TransactionOf(tx), record); err != nil {
			return err
		}
		if err := repository.DeleteUser(tx, u); err != nil {
			return err
		}
	}
	return nil
}
