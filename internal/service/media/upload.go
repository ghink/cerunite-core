// Package media 通过配置的连接器验证账号图片并存储它们
package media

import (
	"context"
	"errors"
	"io/fs"
	"time"

	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/infra/logger"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"go.gh.ink/toolbox/data"
)

// imageSlots 限制并发的图像解码工作
var imageSlots = make(chan struct{}, 2)

// imageSlotWait 限制对空闲图像解码时隙的等待时间
var imageSlotWait = 3 * time.Second

// pendingUploadLimit 限制一个账号保留的未完成上传内容
const pendingUploadLimit = 5

// AvatarUpload 包含新账号头像的操作者、主体和权限信息
type AvatarUpload struct {
	// User 标识目标账号
	User *model.User
	// Actor 标识请求该操作的查看者或管理员
	Actor string
	// Address 记录可信客户端地址以供审计使用
	Address string
	// Event 这是发起操作的审计事件
	Event string
	// Origin 这是提供上传资产的公共 API 来源
	Origin string
	// Body 包含原始图像字节
	Body []byte
	// Lock 在预订和激活之前重新验证权限
	Lock func(*xorm.Session) error
}

// AvatarResult 包含激活的图像和存储的个人资料版本
type AvatarResult struct {
	// URL 存储资产的公共 URL
	URL string `json:"avatar_url"`
	// UpdatedAt 承诺的个人资料时间戳
	UpdatedAt time.Time `json:"updated_at"`
}

// CreateAvatar 验证并为一个授权账号存储头像
func CreateAvatar(ctx context.Context, engine *xorm.Engine, input AvatarUpload) (AvatarResult, error) {
	if allowed, err := cache.Allow(ctx, "avatar-user", input.User.ID, 6, time.Minute); err != nil {
		return AvatarResult{}, err
	} else if !allowed {
		return AvatarResult{}, apperrors.ErrRequestRateLimited
	}
	if len(input.Body) > MaxUpload {
		return AvatarResult{}, apperrors.ErrRequestTooLarge
	}
	raw, err := normaliseBounded(ctx, input.Body)
	if err != nil {
		return AvatarResult{}, err
	}
	return uploadNormalisedAvatar(ctx, engine, input, raw)
}

// normaliseBounded 在保留共享解码槽之一的同时对上传内容进行净化处理
func normaliseBounded(ctx context.Context, raw []byte) ([]byte, error) {
	timer := time.NewTimer(imageSlotWait)
	defer timer.Stop()

	select {
	case imageSlots <- struct{}{}:
		defer func() { <-imageSlots }()
	case <-timer.C:
		return nil, apperrors.ErrImageProcessingBusy
	case <-ctx.Done():
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrImageProcessingBusy, ctx.Err()), "media.normalise")
	}

	return Normalise(raw)
}

// uploadNormalisedAvatar 保留、转移并激活经过消毒的图像
func uploadNormalisedAvatar(ctx context.Context, engine *xorm.Engine, input AvatarUpload, raw []byte) (AvatarResult, error) {
	r, err := connector.ActiveWithEngine(ctx, engine, "avatar")
	if errors.Is(err, apperrors.ErrConnectorNotConfigured) {
		return AvatarResult{}, apperrors.WithCause(apperrors.ErrAvatarUploadNotConfigured, err)
	}
	if err != nil {
		return AvatarResult{}, storageFailure(err)
	}

	a := Asset{ID: security.UID(), UserID: &input.User.ID, ConnectorID: r.ID, State: "pending", CreatedAt: time.Now().UTC()}
	a.ObjectKey = data.StrConcat(r.ID, "/", a.ID, ".png")
	a.URL = data.StrConcat(input.Origin, "/media/avatars/", a.ID)
	if err := reserveAvatar(ctx, engine, input, &r, &a); err != nil {
		return AvatarResult{}, err
	}

	// 在重新检查当前权限之前，将事务转移到数据库事务之外
	saved, err := completeAvatar(ctx, engine, input, &r, &a, raw)
	if err != nil {
		releaseReservation(ctx, engine, &a, err)
		return AvatarResult{}, err
	}
	return AvatarResult{URL: a.URL, UpdatedAt: saved}, nil
}

// completeAvatar 写入预留对象并为其账号激活该对象
func completeAvatar(
	ctx context.Context, engine *xorm.Engine, input AvatarUpload, r *connector.Record, a *Asset, raw []byte,
) (time.Time, error) {
	if err := transferAvatar(ctx, *r, a.ObjectKey, raw); err != nil {
		return time.Time{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrAvatarStorageTransfer, err), "media.upload")
	}
	return activateAvatar(ctx, engine, input, r, a)
}

// transferAvatar 在传输截止时间内，将处理过的图片写入选定的存储位置
func transferAvatar(ctx context.Context, r connector.Record, key string, raw []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	store, e := Open(r)

	if e != nil {
		return e
	}

	defer store.Close()
	return store.Create(ctx, key, raw)
}

// releaseReservation 撤销未完成的上传或丢弃被拒绝的对象预留
func releaseReservation(ctx context.Context, engine *xorm.Engine, a *Asset, failure error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	pending := engine.Context(ctx).Table("media_assets").Where("id=? AND state='pending'", a.ID)
	var err error
	if errors.Is(failure, fs.ErrExist) {
		// 目标对象已存在，删除本次预留即可，后台清理不能触碰原对象
		_, err = pending.Delete()
	} else {
		_, err = pending.SetExpr("retired_at", "now()").Update(map[string]any{"state": "retired"})
	}
	if err != nil {
		failure := apperrors.WithResourceID(apperrors.WithContext(storageFailure(err), "media.upload.release"), a.ID)
		logger.L.Warn("avatar reservation could not be released", logger.FailureFields(failure)...)
	}
}

// reserveAvatar 在锁定操作者、用户和存储配置后，预留一个上传空间
func reserveAvatar(ctx context.Context, engine *xorm.Engine, input AvatarUpload, r *connector.Record, a *Asset) error {
	return database.Transact(ctx, engine, func(tx *xorm.Session) error {
		if err := input.Lock(tx); err != nil {
			return err
		}
		if err := lockAvatarConnector(tx, r); err != nil {
			return err
		}
		count, err := tx.Where("user_id=? AND state='pending'", input.User.ID).Count(new(Asset))
		if err != nil {
			return err
		}
		if count >= pendingUploadLimit {
			return apperrors.ErrAvatarUploadLimit
		}
		_, err = tx.Insert(a)
		return err
	})
}

// activateAvatar 在重新验证操作者、用户和存储后，提交存储的图像
func activateAvatar(
	ctx context.Context, engine *xorm.Engine, input AvatarUpload, r *connector.Record, a *Asset,
) (time.Time, error) {
	var saved time.Time
	err := database.Transact(ctx, engine, func(tx *xorm.Session) error {
		if err := input.Lock(tx); err != nil {
			return err
		}

		// 锁定当前头像存储连接器，使上传预留和连接器变更按顺序处理
		if err := lockAvatarConnector(tx, r); err != nil {
			return err
		}
		var err error
		saved, err = saveActiveAvatar(ctx, tx, input, a)
		return err
	})
	return saved, err
}

// lockAvatarConnector 在事务锁下重新验证选定的存储版本
func lockAvatarConnector(tx *xorm.Session, r *connector.Record) error {
	var locked connector.Record
	ok, e := tx.Where("id=? AND enabled AND revision=?", r.ID, r.Revision).ForUpdate().Get(&locked)

	if e != nil {
		return e
	}

	if !ok {
		return apperrors.ErrAvatarStorageChanged
	}

	return nil
}

// saveActiveAvatar 更新个人资料，激活保留资源，并添加其审计记录
func saveActiveAvatar(
	ctx context.Context, tx *xorm.Session, input AvatarUpload, a *Asset,
) (time.Time, error) {
	updatedAt, err := database.WallClock(tx)
	if err != nil {
		return time.Time{}, apperrors.WithContext(err, "media.avatar.clock")
	}
	// 先标记旧头像，再将新头像和上传记录一起生效
	if err := repository.RetireReplacedAvatar(tx, input.User.ID, a.URL); err != nil {
		return time.Time{}, err
	}
	if _, e := tx.Table("users").Where("id=?", input.User.ID).
		Update(map[string]any{"avatar_url": a.URL, "updated_at": updatedAt}); e != nil {
		return time.Time{}, e
	}

	n, e := tx.Table("media_assets").Where("id=? AND state='pending'", a.ID).
		Update(map[string]any{"state": "active"})

	if e != nil {
		return time.Time{}, e
	}

	// 只有本次成功把待处理资源改为有效状态才能完成替换，状态已变时报告冲突
	if n != 1 {
		return time.Time{}, apperrors.ErrResourceConflict
	}

	record := repository.AuditRecord(ctx, input.Actor, input.User.UID, input.Event, input.Address)
	if e := repository.WriteAudit(ctx, database.TransactionOf(tx), record); e != nil {
		return time.Time{}, e
	}
	// 读取数据库中存储的精度时间戳
	var saved struct{ UpdatedAt time.Time }

	if _, e := tx.Table("users").Cols("updated_at").Where("id=?", input.User.ID).Get(&saved); e != nil {
		return time.Time{}, e
	}

	return saved.UpdatedAt, nil
}
