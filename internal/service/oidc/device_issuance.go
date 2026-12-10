package oidc

import (
	"context"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"xorm.io/xorm"
)

// pollDevice 记录被接受的设备轮询，并应用轮询退避策略
func pollDevice(ctx context.Context, id, raw string, client *model.Client, policy *devicePolicy) (*deviceAuthorisation, error) {
	var d deviceAuthorisation
	var early bool
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		// 按设备码摘要和客户端标识锁定同一笔授权，再判断这次轮询是否可以兑换
		ok, e := tx.Where("code_hash=? AND client_id=?", security.Digest(raw), id).ForUpdate().Get(&d)
		if e != nil {
			return e
		}
		if !ok {
			return apperrors.ErrOAuthInvalidGrant
		}
		if d.ClientVersion != client.DeviceVersion || d.PolicyVersion != policy.Version {
			return apperrors.ErrOAuthInvalidGrant
		}

		now, e := database.WallClock(tx)
		if e != nil {
			return e
		}
		if !d.ExpiresAt.After(now) {
			return apperrors.ErrOAuthExpiredToken
		}
		if d.Status == "denied" {
			return apperrors.ErrOAuthAccessDenied
		}
		if d.Status == "consumed" {
			return apperrors.ErrOAuthInvalidGrant
		}

		// 在报告待定或退避之前，需持续到下一个轮询截止日期
		early = now.Add(devicePollTolerance).Before(d.NextPollAt)
		interval := d.IntervalSeconds
		next := now
		if early {
			interval += 5
		} else if d.NextPollAt.After(now) {
			next = d.NextPollAt
		}

		schedule := deviceAuthorisation{IntervalSeconds: interval, NextPollAt: next.Add(time.Duration(interval) * time.Second)}
		_, e = tx.ID(d.ID).Cols("interval_seconds", "next_poll_at").Update(&schedule)
		return e
	})
	if err != nil {
		return nil, err
	}

	// 在存储下一个截止日期之后，才报告退避或待定情况
	if early {
		return nil, apperrors.ErrOAuthSlowDown
	}
	if d.Status == "pending" {
		return nil, apperrors.ErrOAuthAuthorisationPending
	}
	return &d, nil
}

// redeemDevice 在颁发凭据之前，锁定并验证已批准的设备授权
func redeemDevice(ctx context.Context, hint *deviceAuthorisation, ip, ua string) (map[string]any, error) {
	var response map[string]any
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		var err error
		response, err = issueApprovedDevice(ctx, tx, hint, ip, ua)
		return err
	})
	if err != nil {
		return nil, err
	}
	return response, nil
}

// issueApprovedDevice 在颁发设备授权之前，加载锁定账号和应用的权限
func issueApprovedDevice(ctx context.Context, tx *xorm.Session, hint *deviceAuthorisation, ip, ua string) (map[string]any, error) {
	// 在应用程序和源会话之前锁定账号权限
	var u model.User
	ok, e := tx.SQL("SELECT * FROM users WHERE uid=? FOR SHARE", hint.Subject).Get(&u)

	if e != nil {
		return nil, e
	}

	if !ok || u.Disabled || u.MustChangePassword {
		return nil, apperrors.ErrOAuthInvalidGrant
	}

	client, p, e := lockDeviceClient(tx, hint.ClientID)

	if e != nil {
		return nil, e
	}

	var source model.Session
	ok, e = tx.SQL(
		"SELECT * FROM sessions WHERE id=? AND user_id=? AND audience='account' AND expires_at>clock_timestamp() FOR SHARE",
		hint.SourceSessionID, u.ID,
	).Get(&source)

	if e != nil {
		return nil, e
	}

	if !ok {
		return nil, apperrors.ErrOAuthInvalidGrant
	}

	d, e := lockDeviceApproval(ctx, tx, hint.ID, &source, &u, client, p)
	if e != nil {
		return nil, e
	}

	data := &TokenData{
		DeviceAuthorisationID: d.ID, Subject: d.Subject, ClientID: d.ClientID, Scopes: d.Scopes,
		Proof: d.Proof, AMR: d.Proof.AMR(), AuthTime: *d.AuthTime, Family: security.Token(),
	}
	return persistDeviceGrant(ctx, tx, data, &u, client, &source, d, ip, ua)
}

// validateDeviceConsent 在调用者持有账号锁定时，检查已批准的作用域
func validateDeviceConsent(ctx context.Context, tx *xorm.Session, u *model.User, client *model.Client, d *deviceAuthorisation) error {
	covered, err := repository.ConsentCovers(ctx, database.TransactionOf(tx), u.ID, client.ID, d.Scopes)
	if err != nil {
		return grantReadFailure(err, apperrors.ErrOAuthInvalidGrant, "oidc.device.consent")
	}
	if !covered {
		return apperrors.ErrOAuthInvalidScope
	}
	for _, scope := range d.Scopes {
		if !slices.Contains(client.AllowedScopes, scope) {
			return apperrors.ErrOAuthInvalidScope
		}
	}
	return nil
}

// lockDeviceGrant 锁定并验证与当前令牌绑定的设备授权
func lockDeviceGrant(ctx context.Context, tx database.Transaction, t *TokenData, userID string) error {
	if t.DeviceAuthorisationID == "" || t.NativeConnectionID != "" || t.ImpersonationID != "" || t.ActorUID != "" {
		return protocol.ErrInvalidGrant()
	}

	// 在调用者已锁定账号和应用后锁定设备策略
	var enabled bool

	if err := tx.QueryRowContext(ctx, "SELECT enabled FROM oidc_device_policy WHERE id=1 FOR SHARE").Scan(&enabled); err != nil {
		return grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.device.policy")
	}

	if !enabled {
		return protocol.ErrInvalidGrant()
	}

	var stamp, sessionProof, approvedProof string
	var authenticatedAt time.Time
	var live bool
	e := tx.QueryRowContext(ctx, `SELECT d.subject_stamp, p.enabled AND c.allow_device_authorisation AND c.kind='public' AND NOT c.disabled
 AND d.client_version=c.device_version AND d.policy_version=p.version AND d.status='consumed'
 AND d.session_expires_at>clock_timestamp() AND s.expires_at>clock_timestamp() AND d.auth_time=s.auth_time,
 s.authentication::text,d.authentication::text,s.auth_time
 FROM oidc_device_authorisations d JOIN oidc_clients c ON c.id=d.client_id JOIN oidc_device_policy p ON p.id=1
 JOIN sessions s ON s.id=d.session_id AND s.user_id=$5 AND s.audience='device'
 WHERE d.id=$1 AND d.subject=$2 AND d.client_id=$3 AND d.session_id=$4`,
		t.DeviceAuthorisationID, t.Subject, t.ClientID, t.SessionID, userID,
	).Scan(&stamp, &live, &sessionProof, &approvedProof, &authenticatedAt)

	if e != nil {
		return grantReadFailure(e, protocol.ErrInvalidGrant(), "oidc.device.grant")
	}

	if !live || !matchesGrantProof(sessionProof, authenticatedAt, t) || !matchesGrantProof(approvedProof, authenticatedAt, t) {
		return protocol.ErrInvalidGrant()
	}

	// 阅读现有事务连接上的账号印章
	currentStamp, e := auth.ReadAuthStamp(ctx, tx, t.Subject)

	if e != nil {
		return grantReadFailure(e, protocol.ErrInvalidGrant(), "oidc.device.stamp")
	}

	if !security.Equal(stamp, currentStamp) {
		return protocol.ErrInvalidGrant()
	}

	return nil
}

// checkDeviceAccess 验证颁发的设备授权是否仍然有效
func checkDeviceAccess(ctx context.Context, t *TokenData) error {
	return database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		_, err := lockGrant(ctx, tx, t, false)
		return err
	})
}

// lockDeviceApproval 在保持授权锁的情况下，重新验证已批准的验证因素和授权同意
func lockDeviceApproval(
	ctx context.Context, tx *xorm.Session, id string, source *model.Session, user *model.User,
	client *model.Client, p *devicePolicy,
) (*deviceAuthorisation, error) {
	var d deviceAuthorisation
	ok, e := tx.Where("id=?", id).ForUpdate().Get(&d)

	if e != nil {
		return nil, e
	}

	now, e := database.WallClock(tx)
	if e != nil {
		return nil, grantReadFailure(e, protocol.ErrInvalidGrant(), "device.clock")
	}
	if !ok || !d.currentAt(client, p, now) || d.Status != "approved" || d.Subject != user.UID ||
		!security.Equal(d.SubjectStamp, auth.AuthStamp(user)) || d.SourceSessionID != source.ID || !source.ExpiresAt.After(now) {
		return nil, apperrors.ErrOAuthInvalidGrant
	}

	// 发令牌前再次核对批准所用的会话、账号、客户端和同意记录
	if !deviceApprovedSource(&d, source, user, client) {
		return nil, apperrors.ErrOAuthAccessDenied
	}

	// 签发前再次检查批准时的作用域是否仍有效
	if e = validateDeviceConsent(ctx, tx, user, client, &d); e != nil {
		return nil, e
	}

	return &d, nil
}
