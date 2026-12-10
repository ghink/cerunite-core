package admin

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// ApplicationInput 携带静态应用的可编辑设置
type ApplicationInput struct {
	// ExpectedRevision 将部分更新绑定到调用者读取的配置
	ExpectedRevision *int64 `json:"expected_revision"`
	// MiniProgram 提供可选的直连小程序注册凭据
	MiniProgram *ownedMiniInput `json:"mini_program"`
	// Messaging 提供特定于应用的消息路由或模板
	Messaging *model.ApplicationMessaging `json:"messaging"`
	// ApplicationType 选择所需的应用交互模型
	ApplicationType *string `json:"application_type"`
	// NameI18n 包含翻译后的显示名称
	NameI18n *content.Text `json:"name_i18n"`
	// DescriptionI18n 包含翻译后的显示描述
	DescriptionI18n *content.Text `json:"description_i18n"`
	// Description 设置默认应用显示描述
	Description *string `json:"description"`
	// Branding 设置应用标志和登录页面文本
	Branding *model.ApplicationBranding `json:"branding"`

	// AllowDeviceAuthorisation 选择应用是否可以启动设备授权
	AllowDeviceAuthorisation *bool `json:"allow_device_authorization"`
	// AllowImpersonation 选择是否允许管理员为该应用发放支持授权
	AllowImpersonation *bool `json:"allow_impersonation"`
	// FrontchannelLogoutURI 设置浏览器注销通知的端点
	FrontchannelLogoutURI *string `json:"frontchannel_logout_uri"`
	// FrontchannelLogoutSessionRequired 在浏览器注销通知中需要会话标识符
	FrontchannelLogoutSessionRequired *bool `json:"frontchannel_logout_session_required"`
	// BackchannelLogoutURI 设置服务器注销通知端点
	BackchannelLogoutURI *string `json:"backchannel_logout_uri"`
	// BackchannelLogoutSessionRequired 在服务器注销通知中需要会话标识符
	BackchannelLogoutSessionRequired *bool `json:"backchannel_logout_session_required"`
	// AccessTokenSeconds 设置访问凭据的寿命（以秒为单位）
	AccessTokenSeconds *int `json:"access_token_seconds"`
	// IDTokenSeconds 设置身份令牌的寿命（以秒为单位）
	IDTokenSeconds *int `json:"id_token_seconds"`
	// RefreshTokenDays 设置刷新凭据的寿命（以天为单位）
	RefreshTokenDays *int `json:"refresh_token_days"`
	// MaxSessionAgeSeconds 限制接受的浏览器身份验证证据的年龄
	MaxSessionAgeSeconds *int `json:"max_session_age_seconds"`
	// AllowWithoutPKCE 允许配置的机密客户端 PKCE 例外
	AllowWithoutPKCE *bool `json:"allow_without_pkce"`
	// RequireMFA 指定是否必须核验额外的身份验证因素
	RequireMFA *bool `json:"require_mfa"`
	// AllowedScopes 列出该应用可以请求的权限范围
	AllowedScopes []string `json:"allowed_scopes"`
	// Name 设置默认应用显示名称
	Name *string `json:"name"`
	// Kind 选择公共或机密客户端身份验证
	Kind *string `json:"kind"`
	// Redirects 列出被接受的授权回调地址
	Redirects []string `json:"redirect_uris"`
	// LogoutRedirects 列出登出后接受的浏览器返回地址
	LogoutRedirects []string `json:"post_logout_redirect_uris"`
	// Disabled 设置应用程序是否可以获取新的权限
	Disabled *bool `json:"disabled"`
}

// DecodeApplicationInput 验证浏览器应用设置对象
func DecodeApplicationInput(raw []byte) (ApplicationInput, error) {
	var input ApplicationInput
	err := decodeConfiguration(raw, &input)
	return input, err
}

// CreatedApplication 在需要时携带注册信息及其新颁发的密钥
type CreatedApplication struct {
	// ApplicationView 展示了新注册的应用配置信息
	ApplicationView
	// Secret 对于机密注册，新的密钥会一次性返回
	Secret string `json:"client_secret,omitempty"`
}

// CreateApplication 验证并保存一个新的注册信息，该信息属于所提供的权限范围
func CreateApplication(
	ctx context.Context, engine *xorm.Engine, source OperationAuthority, req ApplicationInput, development bool,
) (CreatedApplication, error) {
	authority := source.mutation(ctx)
	if req.ExpectedRevision != nil {
		return CreatedApplication{}, apperrors.WithField(apperrors.ErrFieldUnknown, "expected_revision")
	}
	if authority.lockMachine != nil && (req.AllowImpersonation != nil || req.Messaging != nil || req.MiniProgram != nil) {
		return CreatedApplication{}, apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.client.create")
	}

	client := model.Client{ID: data.StrConcat("cu_", security.UID()), CreatedAt: time.Now()}
	if err := clientBasics(&req, &client, development); err != nil {
		return CreatedApplication{}, err
	}
	client.BeforeInsert()
	client.AllowWithoutPKCE = client.Kind == "confidential"
	if err := clientPolicy(&req, &client, development); err != nil {
		return CreatedApplication{}, err
	}
	secret := ""
	if client.Kind == "confidential" {
		secret = security.Token()

		// 记录凭据摘要供后续校验，明文仅用于本次交付
		client.SecretHash = security.Digest(secret)
	}

	// 持久化应用设置以及所有拥有的平台凭据
	err := writeAudited(ctx, engine, authority, auditevent.AdminClientCreated, client.ID, func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
		return createClientRecord(tx, &client, &req, record)
	})
	if err != nil {
		err = resourceFailure(connectionError(err), "admin.application.create", client.ID)
		if req.MiniProgram != nil && errors.Is(err, apperrors.ErrPlatformAppIDRegistered) {
			return CreatedApplication{}, apperrors.WithField(err, "mini_program.app_id")
		}
		return CreatedApplication{}, err
	}
	return CreatedApplication{ApplicationView: applicationView(client), Secret: secret}, nil
}

// revokeClient 撤销某个应用的授权和会话
func revokeClient(ctx context.Context, tx *xorm.Session, id string) error {
	if err := repository.EndRPSessions(ctx, database.TransactionOf(tx), repository.RPSessionScope{ClientID: id}); err != nil {
		return err
	}
	if _, err := tx.Table("impersonation_tickets").Where("client_id=? AND revoked_at IS NULL", id).
		SetExpr("revoked_at", "clock_timestamp()").Update(map[string]any{}); err != nil {
		return err
	}
	_, err := repository.RevokeTokenGrants(ctx, database.TransactionOf(tx), repository.TokenGrantScope{ClientID: &id, IncludeRevoked: true})
	return err
}

// UpdateApplication 原子性地应用已注册应用的允许变更
func UpdateApplication(
	ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string, req ApplicationInput, development bool,
) (ApplicationView, error) {
	authority := source.mutation(ctx)
	if req.MiniProgram != nil {
		return ApplicationView{}, apperrors.WithField(apperrors.ErrPlatformIdentityImmutable, "mini_program")
	}
	if req.ExpectedRevision != nil && *req.ExpectedRevision < 0 {
		return ApplicationView{}, apperrors.WithField(apperrors.ErrFieldNumberRange, "expected_revision")
	}
	if authority.lockMachine != nil && (req.AllowImpersonation != nil || req.Messaging != nil) {
		return ApplicationView{}, apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.client.update")
	}
	var updated model.Client
	err := writeAudited(ctx, engine, authority, auditevent.AdminClientUpdated, id, func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
		var err error
		updated, err = updateClient(ctx, tx, id, &req, record, development)
		return err
	})
	return applicationView(updated), resourceFailure(err, "admin.application.update", id)
}

// RotateApplicationSecret 替换机密注册中的客户端密钥，并保留授权重叠部分
func RotateApplicationSecret(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string) (string, error) {
	secret := security.Token()
	err := writeAudited(
		ctx, engine, source.mutation(ctx), auditevent.AdminClientSecretRotated, id,
		func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
			var client model.Client
			found, e := tx.Where("id=?", id).ForUpdate().Get(&client)
			if e != nil {
				return apperrors.WithContext(e, "admin.client.secret.lock")
			}
			if !found {
				return apperrors.ErrResourceNotFound
			}
			if client.Kind != "confidential" {
				return apperrors.ErrConfidentialApplicationRequired
			}

			// 在轮换期间保持之前的摘要
			setAuditChanges(record, []string{"client_secret"})
			var previous string
			var expires *time.Time
			if !client.Disabled && client.SecretHash != "" {
				now, err := database.WallClock(tx)
				if err != nil {
					return apperrors.WithContext(err, "admin.client.secret.clock")
				}
				until := now.Add(5 * time.Minute)
				previous, expires = client.SecretHash, &until
			}

			_, e = tx.Table("oidc_clients").Where("id=?", client.ID).
				Update(map[string]any{
					"previous_secret_hash":       previous,
					"previous_secret_expires_at": expires,
					"secret_hash":                security.Digest(secret),
				})
			return apperrors.WithContext(e, "admin.client.secret.rotate")
		},
	)
	if err != nil {
		return "", resourceFailure(err, "admin.application.secret.rotate", id)
	}
	return secret, nil
}

// DeleteApplication 在检查保留的平台注册并记录其审计信息后，移除该应用
func DeleteApplication(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string) error {
	// 在写入事务内复核操作者的权限，并让审计记录与资源变更一同提交
	err := writeAudited(ctx, engine, source.mutation(ctx), auditevent.AdminClientDeleted, id, func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
		var clients []model.Client
		if err := tx.Where("id=?", id).ForUpdate().Find(&clients); err != nil {
			return apperrors.WithContext(err, "admin.client.delete.lock")
		}
		if len(clients) != 1 {
			return apperrors.ErrResourceNotFound
		}
		if clients[0].Dynamic {
			return apperrors.ErrDynamicMetadataReadOnly
		}
		if err := ensureConnectionsDeletable(tx, id); err != nil {
			return err
		}

		fields, err := applicationChanges(&clients[0], nil)
		if err != nil {
			return err
		}
		setAuditChanges(record, fields)
		_, err = tx.ID(id).Delete(new(model.Client))
		return apperrors.WithContext(err, "admin.client.delete.write")
	})
	return resourceFailure(err, "admin.application.delete", id)
}
