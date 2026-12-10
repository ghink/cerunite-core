package admin

import (
	"context"
	"reflect"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"xorm.io/xorm"
)

// updateClient 应用提供的应用设置，并仅针对权限变更撤销授权
func updateClient(ctx context.Context, tx *xorm.Session, id string, req *ApplicationInput, record *model.Audit, development bool) (model.Client, error) {
	var current model.Client
	found, e := tx.Where("id=?", id).ForUpdate().Get(&current)
	if e != nil {
		return model.Client{}, e
	}
	if !found {
		return model.Client{}, apperrors.ErrResourceNotFound
	}
	if current.Dynamic {
		return model.Client{}, apperrors.ErrDynamicMetadataReadOnly
	}
	if req.ExpectedRevision != nil && *req.ExpectedRevision != current.Revision {
		return model.Client{}, apperrors.ErrApplicationChanged
	}

	// 验证提议的应用变更
	if req.Kind != nil && *req.Kind != current.Kind {
		return model.Client{}, apperrors.WithField(apperrors.ErrApplicationTypeImmutable, "kind")
	}

	updated, err := prepareClientUpdate(tx, req, current, development)
	if err != nil {
		return model.Client{}, err
	}

	// 在决定是否需要撤销授权之前，先记录有效的注册变更
	fields, err := applicationChanges(&current, &updated)
	if err != nil {
		return model.Client{}, err
	}
	setAuditChanges(record, fields)
	if reflect.DeepEqual(current, updated) {
		return current, nil
	}
	if len(fields) != 0 {
		updated.Revision++
	}
	if !current.SameGrantAuthority(updated) {
		updated.DeviceVersion++
		if e = revokeClient(ctx, tx, updated.ID); e != nil {
			return model.Client{}, e
		}
	}

	// 在需要撤销后，仍保持修订后的设置
	_, e = tx.ID(updated.ID).Nullable("previous_secret_expires_at").Cols(
		"revision", "device_version", "messaging", "application_type", "name_i18n", "description_i18n", "description", "branding",
		"allow_device_authorisation", "allow_impersonation", "frontchannel_logout_uri", "frontchannel_logout_session_required",
		"frontchannel_logout_version", "backchannel_logout_uri", "backchannel_logout_session_required", "logout_version",
		"name", "redirects", "logout_redirects", "disabled", "access_token_seconds", "id_token_seconds",
		"refresh_token_days", "max_session_age_seconds", "require_mfa", "allow_without_pkce", "allowed_scopes",
		"previous_secret_hash", "previous_secret_expires_at",
	).Update(&updated)
	return updated, e
}

// prepareClientUpdate 获取经过验证的应用设置和注销配置修订信息
func prepareClientUpdate(tx *xorm.Session, req *ApplicationInput, current model.Client, development bool) (model.Client, error) {
	updated := current
	if err := applyApplicationMessaging(tx, req, &updated); err != nil {
		return model.Client{}, err
	}
	if err := clientBasics(req, &updated, development); err != nil {
		return model.Client{}, err
	}
	if err := clientPolicy(req, &updated, development); err != nil {
		return model.Client{}, err
	}
	if updated.Disabled {
		updated.PreviousSecretHash, updated.PreviousSecretExpiresAt = "", nil
	}

	if updated.ApplicationType != current.ApplicationType {
		if err := validateMiniCategory(tx, &updated); err != nil {
			return model.Client{}, apperrors.WithField(err, "application_type")
		}
	}

	// 退出回调或相关要求发生变化时推进版本，旧会话可以识别配置已更改
	if updated.FrontchannelLogoutURI != current.FrontchannelLogoutURI ||
		updated.FrontchannelLogoutSessionRequired != current.FrontchannelLogoutSessionRequired {
		updated.FrontchannelLogoutVersion++
	}
	if updated.BackchannelLogoutURI != current.BackchannelLogoutURI ||
		updated.BackchannelLogoutSessionRequired != current.BackchannelLogoutSessionRequired {
		updated.LogoutVersion++
	}
	return updated, nil
}
