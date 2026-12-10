package auth

import (
	"context"
	"errors"
	"strconv"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"xorm.io/xorm"
)

// pendingLinkRequest 包含一行锁定队列及其重试状态
type pendingLinkRequest struct {
	// ID 在不暴露目标的情况下识别持久请求
	ID int64 `xorm:"'id'"`
	// Payload 包含加密的请求输入
	Payload string
	// Attempts 统计之前失败的処理尝试次数
	Attempts int
	// Expired 在声明成立之前检查数据库截止日期是否已过
	Expired bool
}

// DrainLinkRequests 独立于 HTTP 响应和工作投递协程，独立处理有界批次数据
func DrainLinkRequests(ctx context.Context) error {
	var failures error

	for range 100 {
		attempt, cancel := context.WithTimeout(ctx, 10*time.Second)
		found, err := dispatchLinkRequest(attempt)
		cancel()
		failures = errors.Join(failures, err)

		if !found || ctx.Err() != nil {
			break
		}
	}

	return failures
}

// dispatchLinkRequest 锁定一个任务，并提交其发布或重试结果
func dispatchLinkRequest(ctx context.Context) (bool, error) {
	var job pendingLinkRequest
	var outcome error
	operation := "authentication.link.begin"
	empty := false
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		operation = "authentication.link.claim"
		found, err := tx.SQL(`SELECT id,payload,attempts,expires_at<=clock_timestamp() AS expired FROM auth_link_requests
  WHERE next_attempt_at<=clock_timestamp() ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1`).Get(&job)
		if err != nil {
			return err
		}
		if !found {
			empty = true
			return apperrors.ErrRecordNotFound
		}

		// 即使在发行回滚到保存点的情况下，仍保留重试进度
		operation = "authentication.link.commit"
		outcome, err = processLinkRequest(ctx, tx, &job)
		return err
	})
	if empty {
		return false, nil
	}
	if operation != "authentication.link.commit" {
		return false, linkRequestFailure(err, operation)
	}
	if err != nil {
		outcome = errors.Join(outcome, linkRequestFailure(err, operation))
	}

	return err == nil, apperrors.WithResourceID(outcome, strconv.FormatInt(job.ID, 10))
}

// processLinkRequest 在保留有限的重试次数的情况下，回滚失败的发行操作
func processLinkRequest(ctx context.Context, tx *xorm.Session, job *pendingLinkRequest) (error, error) {
	if job.Expired || job.Attempts >= 8 {
		return nil, removeLinkRequest(tx, job.ID)
	}

	if _, err := tx.Exec("SAVEPOINT link_issue"); err != nil {
		return nil, err
	}

	request, err := decodeLinkRequest(job.Payload)

	if err == nil {
		err = issueRequestedLink(ctx, tx, request, job.ID)
	}

	if err == nil {
		return nil, removeLinkRequest(tx, job.ID)
	}

	// 签发失败时先回到保存点，再更新任务重试次数，保留任务供后续处理
	if _, rollback := tx.Exec("ROLLBACK TO SAVEPOINT link_issue"); rollback != nil {
		return err, rollback
	}

	if job.Attempts >= 7 || errors.Is(err, apperrors.ErrLinkRequestInvalid) {
		return err, removeLinkRequest(tx, job.ID)
	}

	_, retry := tx.Table("auth_link_requests").Where("id=?", job.ID).Incr("attempts").
		SetExpr("next_attempt_at", "clock_timestamp()+(attempts+1)*interval '5 seconds'").
		Update(map[string]any{})
	return apperrors.WithContext(err, "authentication.link.issue"), retry
}

// removeLinkRequest 在事务内删除已完成、无效或过期的请求
func removeLinkRequest(tx *xorm.Session, id int64) error {
	_, err := tx.Table("auth_link_requests").Where("id=?", id).Delete()
	return err
}

// issueRequestedLink 为当前启用的联系人所有者仅签署并排队链接
func issueRequestedLink(ctx context.Context, tx *xorm.Session, request *linkRequest, order int64) error {
	ctx = repository.WithAuditContext(ctx, request.Audit)
	tx.Context(ctx)
	var user model.User

	// 签发链接前锁定邮件地址对应的账号，并重新检查账号是否可用
	found, err := tx.Where("email=?", request.Email).ForUpdate().Get(&user)

	if err != nil {
		return linkRequestFailure(err, "authentication.link.account")
	}

	if !found || user.Disabled {
		return nil
	}

	source := SourceApplication{ID: request.SourceClientID}
	link := OneTimeLink{Email: request.Email, Purpose: request.Purpose, Browser: request.Browser, RequestID: request.RequestID}
	issued, err := issueAccountLink(ctx, tx, &user, link, request.Locale, source, order)
	if err != nil || !issued {
		return apperrors.WithContext(err, "authentication.link.issue")
	}

	err = repository.WriteAudit(ctx, database.TransactionOf(tx), repository.AuditRecord(ctx, user.UID, user.UID, auditevent.AuthLinkRequested, request.Address))

	if err != nil {
		return linkRequestFailure(err, "authentication.link.audit")
	}

	return nil
}
