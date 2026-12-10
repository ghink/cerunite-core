package oidc

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// CheckDeviceClaimAdmission 在浏览器主体解码之前限制请求数量
func CheckDeviceClaimAdmission(ctx context.Context, address string) error {
	// 按请求来源单独计数，超过本时间窗口的额度就提前返回
	allowed, err := cache.Allow(ctx, "device-claim-ip", address, 10, time.Minute)
	if err != nil {
		return err
	}
	if !allowed {
		return apperrors.ErrRequestRateLimited
	}
	return nil
}

// ClaimDevice 将验证过的设备码与调用者提供的浏览器绑定
func ClaimDevice(ctx context.Context, code string, ensureBrowser func() string) (string, error) {
	if normaliseDeviceCode(code) == "" {
		return "", apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.device_claim")
	}
	hash, err := deviceCodeHash(code)
	if err != nil {
		return "", err
	}
	if allowed, err := cache.Allow(ctx, "device-claim-code", hash, 10, time.Minute); err != nil {
		return "", err
	} else if !allowed {
		return "", apperrors.ErrRequestRateLimited
	}

	// 在锁定设备的当前授权之前，先解析设备码
	var hint deviceAuthorisation
	found, err := database.ForContext(ctx).Context(ctx).Where("user_code_hash=?", hash).Get(&hint)
	if err != nil {
		return "", err
	}
	if !found {
		return "", apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.device_claim")
	}
	return persistDeviceClaim(ctx, &hint, ensureBrowser)
}

// persistDeviceClaim 锁定待授权的内容，并存储与浏览器相关的交互信息
func persistDeviceClaim(ctx context.Context, hint *deviceAuthorisation, ensureBrowser func() string) (string, error) {
	var id string
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		client, p, e := lockDeviceClient(tx, hint.ClientID)
		if e != nil {
			return deviceAccountFailure(e, "device.client.lock")
		}
		var d deviceAuthorisation
		ok, e := tx.Where("id=?", hint.ID).ForUpdate().Get(&d)
		if e != nil {
			return e
		}
		now, e := database.WallClock(tx)
		if e != nil {
			return deviceAccountFailure(e, "device.clock")
		}
		if !ok || !d.currentAt(client, p, now) || d.Status != "pending" {
			return apperrors.WithContext(apperrors.ErrRequestInvalid, "oidc.persist_device_claim")
		}

		// 在发出浏览器绑定之前限制浏览器交互
		count, err := tx.Table("oidc_device_interactions").Where("authorisation_id=?", d.ID).Count()
		if err != nil {
			return err
		}
		if count >= 10 {
			return apperrors.ErrRequestRateLimited
		}

		id = data.StrConcat("device.", security.Token())
		binding := security.Digest(ensureBrowser())
		if _, e = tx.Table("oidc_device_interactions").
			Insert(map[string]any{
				"id":               id,
				"authorisation_id": d.ID,
				"binding":          binding,
				"expires_at":       d.ExpiresAt.Format(time.RFC3339Nano),
			}); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// DecideDeviceInteraction 记录经过认证的设备的授权同意，并返回其审计应用
func DecideDeviceInteraction(
	ctx context.Context, bound *BoundDeviceInteraction, session *model.Session, user *model.User,
	accept bool, address string,
) (status, applicationID string, failure error) {
	failure = database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		// 锁定账号、应用、源会话和未处理的设备授权
		decision, err := lockDeviceDecision(tx, bound.grant, session, user)
		if err != nil {
			return err
		}
		event := auditevent.OIDCDeviceDenied
		status = "denied"
		if accept {
			if err := approveDeviceDecision(ctx, tx, decision, user); err != nil {
				return err
			}
			event, status = auditevent.OIDCDeviceApproved, "approved"
		} else if _, err := tx.Table("oidc_device_authorisations").Where("id=?", decision.grant.ID).
			Update(map[string]any{"status": "denied"}); err != nil {
			return err
		}

		// 将同一事务中的授权同意结果与其应用关联起来
		applicationID = decision.client.ID
		auditCtx := repository.WithAuditClient(ctx, applicationID)
		record := repository.AuditRecord(auditCtx, user.UID, applicationID, event, address)
		return repository.WriteAudit(auditCtx, database.TransactionOf(tx), record)
	})
	return status, applicationID, failure
}

// deviceDecision 包含为授权同意而锁定的账号-会话和应用程序快照
type deviceDecision struct {
	client *model.Client
	source *model.Session
	grant  *deviceAuthorisation
	now    time.Time
}

// lockDeviceDecision 重新检查实时账号权限和待处理的设备授权
func lockDeviceDecision(tx *xorm.Session, hint *deviceAuthorisation, s *model.Session, u *model.User) (*deviceDecision, error) {
	// 在写入事务里重新核对账号和会话，防止使用请求开始时已过期的权限
	if e := auth.LockCurrent(tx, s, u); e != nil {
		return nil, apperrors.WithContext(auth.SessionFailure(e, apperrors.ErrAuthenticationRequired, "oidc.lock_device_decision"), "device.session.lock")
	}

	client, p, e := boundDeviceClient(tx, hint.ClientID)
	if e != nil {
		return nil, e
	}
	var source model.Session
	ok, e := tx.SQL(
		"SELECT * FROM sessions WHERE id=? AND user_id=? AND audience='account' AND expires_at>clock_timestamp() FOR SHARE",
		s.ID, u.ID,
	).Get(&source)
	if e != nil {
		return nil, e
	}
	if !ok {
		return nil, apperrors.ErrAuthenticationRequired
	}

	var d deviceAuthorisation

	// 锁定设备授权记录后用数据库时间核对有效期，避免确认已过期的请求
	ok, e = tx.Where("id=?", hint.ID).ForUpdate().Get(&d)
	if e != nil {
		return nil, e
	}
	now, e := database.WallClock(tx)
	if e != nil {
		return nil, deviceAccountFailure(e, "device.clock")
	}
	if !ok || !d.currentAt(client, p, now) || d.Status != "pending" {
		return nil, apperrors.WithContext(apperrors.ErrDeviceAuthorisationExpired, "oidc.lock_device_decision")
	}
	if !source.ExpiresAt.After(now) {
		return nil, apperrors.ErrAuthenticationRequired
	}
	return &deviceDecision{client: client, source: &source, grant: &d, now: now}, nil
}

// approveDeviceDecision 记录所需的授权同意和已批准的账号身份验证信息
func approveDeviceDecision(ctx context.Context, tx *xorm.Session, decision *deviceDecision, u *model.User) error {
	client, source, d := decision.client, decision.source, decision.grant
	reauth, mfa := deviceNeeds(source, u, client, decision.now)

	if reauth || mfa || u.Email == nil && u.Phone == nil {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "oidc.approve_device_decision")
	}

	amrJSON, _ := json.Marshal(source.Proof.AMR())
	proofJSON, _ := json.Marshal(source.Proof)

	// 将用户实际批准的作用域与设备授权一并保存
	if e := repository.MergeConsent(ctx, database.TransactionOf(tx), u.ID, client.ID, d.Scopes); e != nil {
		return e
	}

	if _, e := tx.Table("oidc_device_authorisations").Where("id=?", d.ID).
		Update(map[string]any{
			"status":            "approved",
			"subject":           u.UID,
			"subject_stamp":     auth.AuthStamp(u),
			"source_session_id": source.ID,
			"auth_time":         source.AuthTime.Format(time.RFC3339Nano),
			"amr":               string(amrJSON),
			"authentication":    string(proofJSON),
			"approved_at":       decision.now.Format(time.RFC3339Nano),
		}); e != nil {
		return e
	}

	return nil
}
