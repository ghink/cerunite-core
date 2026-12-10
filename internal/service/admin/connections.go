package admin

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// PlatformAvailability 报告是否配置了上游平台
type PlatformAvailability struct {
	// Platform 标识委托的登录提供方
	Platform string `json:"platform"`
	// Configured 报告是否为新委派提供了可用的提供方
	Configured bool `json:"configured"`
	// ComponentAppID 标识已注册的提供方组件
	ComponentAppID string `json:"component_app_id"`
}

// platformProviders 报告哪些第三方平台已配置，以及这些平台运行在哪些应用程序的哪个组件上
func platformProviders(ctx context.Context, engine *xorm.Engine) ([]PlatformAvailability, error) {
	providers := []PlatformAvailability{}
	for _, platform := range []string{"wechat", "alipay"} {
		p, err := loadPlatform(ctx, engine, platform)
		if err != nil {
			return nil, err
		}
		item := PlatformAvailability{Platform: platform, Configured: p != nil}
		if p != nil {
			item.ComponentAppID = p.AppID()
		}
		providers = append(providers, item)
	}
	return providers, nil
}

// ConnectionPage 持有一个受限的小程序列表以及可用的平台提供方
type ConnectionPage struct {
	// Items 按请求顺序包含连接行
	Items []identity.ConnectionSummary
	// Total 统计所有符合提供过滤条件的行
	Total int64
	// Providers 描述已配置的平台集成
	Providers []PlatformAvailability
}

// ListConnections 读取连接目录，并可选地将其作用域限制在一个应用上
func ListConnections(ctx context.Context, engine *xorm.Engine, options CatalogueOptions, clientID, platform string) (ConnectionPage, error) {
	query := engine.Context(ctx)
	defer query.Close()
	if clientID != "" {
		query.Where("client_id=?", clientID)
	}
	if platform != "" {
		if platform != "wechat" && platform != "alipay" {
			return ConnectionPage{}, apperrors.WithField(apperrors.ErrRequestInvalid, "platform")
		}
		query.And("platform=?", platform)
	}
	if options.pattern != "" {
		const search = "(id ILIKE ? OR name ILIKE ? OR app_id ILIKE ? OR client_id ILIKE ? OR component_app_id ILIKE ?)"
		query.And(search, options.pattern, options.pattern, options.pattern, options.pattern, options.pattern)
	}

	// 返回所选页面以及可用的平台提供方
	items := []identity.ConnectionSummary{}
	total, err := query.Table("platform_connections").Cols("id", "platform", "component_app_id", "client_id", "name", "app_id", "access_mode", "status",
		"authority_epoch", "authorised_at", "last_checked_at", "last_check_result", "created_at", "updated_at").
		OrderBy(options.order).Limit(options.page.Size, options.page.Offset()).FindAndCount(&items)
	if err != nil {
		return ConnectionPage{}, resourceFailure(err, "admin.platform.connections.list", clientID)
	}
	providers, err := platformProviders(ctx, engine)
	return ConnectionPage{Items: items, Total: total, Providers: providers}, resourceFailure(err, "admin.platform.providers.list", clientID)
}

// ConnectionInput 为委托的平台连接提供公共字段
type ConnectionInput struct {
	// Platform 选择委托的登录提供程序
	Platform string `json:"platform"`
	// ClientID 标识接受登录的已注册应用
	ClientID string `json:"client_id"`
	// AppID 标识客户的小程序
	AppID string `json:"app_id"`
	// Name 在管理控制台中标记连接
	Name string `json:"name"`
}

// RegisterConnection 注册待处理的委托小程序连接
func RegisterConnection(ctx context.Context, engine *xorm.Engine, source OperationAuthority, req ConnectionInput) (identity.ConnectionSummary, error) {
	if (req.Platform != "wechat" && req.Platform != "alipay") ||
		!identity.ValidPlatformAppID(req.AppID) || len(req.ClientID) > 128 ||
		len([]rune(strings.TrimSpace(req.Name))) < 1 || len([]rune(req.Name)) > 80 {
		return identity.ConnectionSummary{}, resourceFailure(apperrors.ErrPlatformConnectionInputInvalid, "admin.platform.connection.register", req.ClientID)
	}

	p, err := loadPlatform(ctx, engine, req.Platform)
	if err != nil {
		return identity.ConnectionSummary{}, resourceFailure(err, "admin.platform.provider.read", req.ClientID)
	}
	if p == nil {
		return identity.ConnectionSummary{}, resourceFailure(apperrors.ErrPlatformNotConfigured, "admin.platform.provider.read", req.ClientID)
	}
	now := time.Now().UTC()
	conn := identity.Connection{
		ID: security.Token(), Platform: req.Platform, ComponentAppID: p.AppID(), ClientID: req.ClientID,
		AppID: req.AppID, Name: strings.TrimSpace(req.Name), Status: "pending", UpdatedAt: now,
	}

	// 在管理员事务下将连接绑定到其应用
	err = writeOperation(ctx, engine, source, auditevent.AdminPlatformConnectionCreated, conn.ID, func(tx *xorm.Session, u *model.User) error {

		var clients []model.Client
		if err := tx.Where("id=?", req.ClientID).ForUpdate().Find(&clients); err != nil {
			return err
		}
		if len(clients) != 1 || clients[0].Disabled || !acceptsMiniConnection(&clients[0]) {
			return apperrors.ErrEnabledPublicApplicationRequired
		}
		if err := checkMiniConnection(tx, &clients[0], req.Platform, ""); err != nil {
			return err
		}
		if err := reserveDelegatedConnection(tx); err != nil {
			return err
		}

		if u != nil {
			conn.CreatedBy = &u.ID
		}
		if _, err := tx.Insert(&conn); err != nil {
			return err
		}
		if principal := management.PrincipalFromContext(ctx); principal != nil {
			_, err := tx.Table("platform_connections").Where("id=?", conn.ID).Update(map[string]any{"created_by_machine": principal.ID})
			return err
		}
		return nil
	})
	if err != nil {
		return identity.ConnectionSummary{}, resourceFailure(connectionError(err), "admin.platform.connection.create", conn.ID)
	}
	return conn.Public(), nil
}

// connectionError 识别平台连接标识符冲突
func connectionError(err error) error {
	if _, duplicate := database.UniqueViolation(err); duplicate {
		return apperrors.WithCause(apperrors.ErrPlatformAppIDRegistered, err)
	}
	return err
}

// lockedConnection 锁定并加载当前平台连接
func lockedConnection(tx *xorm.Session, id string) (*identity.Connection, error) {
	var initial identity.Connection
	ok, err := tx.ID(id).Get(&initial)
	if err != nil {
		return nil, resourceFailure(err, "admin.platform.connection.read", id)
	}
	if !ok {
		return nil, apperrors.ErrResourceNotFound
	}
	var clients []model.Client
	if err := tx.Where("id=?", initial.ClientID).ForUpdate().Find(&clients); err != nil {
		return nil, err
	}
	if len(clients) != 1 || clients[0].Disabled {
		return nil, apperrors.ErrPlatformApplicationUnavailable
	}

	if _, err := tx.Exec("INSERT INTO platform_components(platform,component_app_id) VALUES(?,?) ON CONFLICT DO NOTHING",
		initial.Platform, initial.ComponentAppID); err != nil {
		return nil, err
	}

	// 锁定组件与连接记录后再执行变更，和其他修改连接的事务使用相同顺序
	var componentID string
	if _, err := tx.Table("platform_components").Cols("component_app_id").
		Where("platform=? AND component_app_id=?", initial.Platform, initial.ComponentAppID).ForUpdate().Get(&componentID); err != nil {
		return nil, err
	}
	var values []identity.Connection
	if err := tx.Where("id=?", id).ForUpdate().Find(&values); err != nil {
		return nil, err
	}
	if len(values) != 1 {
		return nil, apperrors.ErrResourceNotFound
	}
	return &values[0], nil
}

// connectionOperator 加载并验证选定的平台连接
func connectionOperator(tx *xorm.Session, conn *identity.Connection) (platformOperator, error) {
	if conn.AccessMode == "direct" {
		return nil, apperrors.ErrDirectPlatformCredentialsRequired
	}
	p, err := platformFor(tx, conn.Platform)
	if err != nil {
		return nil, err
	}
	if p == nil || p.AppID() != conn.ComponentAppID {
		return nil, apperrors.ErrPlatformConnectionUnavailable
	}
	return p, nil
}

type platformAuthorisation struct {
	ManagementCredentialID string `xorm:"management_credential_id"`
	ManagementRevision     *int64 `xorm:"management_revision"`
	Hash                   string `xorm:"pk 'hash'"`
	ConnectionID           string `xorm:"'connection_id'"`
	ActorID                string `xorm:"uuid 'actor_id'"`
	SessionID              string `xorm:"'session_id'"`
	AccountSessionID       string `xorm:"'account_session_id'"`
	AuthStamp              string
	AuthorityEpoch         int64
	ExpiresAt              time.Time  `xorm:"timestampz"`
	UsedAt                 *time.Time `xorm:"timestampz"`
	CreatedAt              time.Time  `xorm:"timestampz"`
}

// TableName 返回数据库表名
func (platformAuthorisation) TableName() string { return "platform_authorisations" }

// ConnectionAuthorisation 描述一个新颁发的一次性授权链接
type ConnectionAuthorisation struct {
	// URL 这是已配置提供方的安全启动地址
	URL string `json:"authorization_url"`
	// ExpiresAt 限制委托意图的生命周期
	ExpiresAt time.Time `json:"expires_at"`
}

// BeginConnectionAuthorisation 创建委托平台授权意图
func BeginConnectionAuthorisation(
	ctx context.Context, engine *xorm.Engine, source OperationAuthority, id, apiOrigin string,
) (ConnectionAuthorisation, error) {
	state := security.Token()
	intent := platformAuthorisation{Hash: security.Digest(state), ConnectionID: id}
	var p platformOperator
	platform := ""

	// 在开始任何外部授权请求之前，先提交待处理的意图
	err := writeOperation(ctx, engine, source, auditevent.AdminPlatformAuthorisationStarted, intent.ConnectionID, func(tx *xorm.Session, u *model.User) error {
		conn, err := lockedConnection(tx, intent.ConnectionID)
		if err != nil {
			return err
		}
		if conn.Status != "pending" && conn.Status != "revoked" {
			return apperrors.ErrPlatformAuthorisationConnected
		}
		p, err = connectionOperator(tx, conn)
		if err != nil {
			return err
		}

		platform = conn.Platform
		now, err := database.WallClock(tx)
		if err != nil {
			return apperrors.WithResourceID(apperrors.WithContext(err, "admin.platform.intent.clock"), conn.ID)
		}
		intent.CreatedAt, intent.ExpiresAt = now, now.Add(15*time.Minute)

		// 将待处理的意图与发起流程的权限绑定起来
		if principal := management.PrincipalFromContext(ctx); principal != nil {
			currentRevision, err := management.DelegationRevisionContext(ctx)
			if err != nil {
				return err
			}
			return storeMachinePlatformIntent(tx, &intent, conn, principal.ID, currentRevision)
		}
		return storeBrowserPlatformIntent(source.Browser, tx, &intent, conn, u)
	})
	if err != nil {
		return ConnectionAuthorisation{}, resourceFailure(err, "admin.platform.intent.create", id)
	}

	if platform == "wechat" {
		link := data.StrConcat(apiOrigin, "/platforms/wechat/launch?", url.Values{"state": {state}}.Encode())
		return ConnectionAuthorisation{URL: link, ExpiresAt: intent.ExpiresAt}, nil
	}
	link, err := p.AuthorisationURL(ctx, data.StrConcat(apiOrigin, "/platforms/", platform, "/return"), state)
	// 根据存储记录确定 URL 对应的平台，忽略调用方提供的路径
	if err != nil {
		cleanupQuery := engine.Context(ctx)
		_, cleanup := cleanupQuery.Where("hash=?", intent.Hash).Delete(new(platformAuthorisation))
		cleanupQuery.Close()
		cause := errors.Join(err, apperrors.WithContext(cleanup, "admin.platform.intent.cleanup"))
		return ConnectionAuthorisation{}, resourceFailure(apperrors.WithCause(apperrors.ErrPlatformAuthorisationUnavailable, cause), "admin.connection.authorise", id)
	}
	return ConnectionAuthorisation{URL: link, ExpiresAt: intent.ExpiresAt}, nil
}

// storeMachinePlatformIntent 将新的委托绑定到当前机器的凭据版本
func storeMachinePlatformIntent(
	tx *xorm.Session, intent *platformAuthorisation, conn *identity.Connection, principalID string, revision int64,
) error {
	intent.ManagementCredentialID = principalID
	intent.ManagementRevision = &revision
	intent.AuthorityEpoch = conn.AuthorityEpoch + 1
	if _, err := tx.Table("platform_connections").Where("id=?", conn.ID).SetExpr("updated_at", "now()").
		Update(map[string]any{"authority_epoch": intent.AuthorityEpoch}); err != nil {
		return err
	}
	if _, err := tx.Where("connection_id=?", conn.ID).Delete(new(platformAuthorisation)); err != nil {
		return err
	}

	_, err := tx.Omit("actor_id", "session_id", "account_session_id").Insert(intent)
	return err
}

// storeBrowserPlatformIntent 为活跃的管理员和账号会话绑定一个新的授权委托
func storeBrowserPlatformIntent(
	authority auth.AdministratorAuthority, tx *xorm.Session, intent *platformAuthorisation, conn *identity.Connection, u *model.User,
) error {
	var account model.Session
	tokenHash := authority.AccountTokenHash
	ok, err := tx.Where("token_hash=? AND user_id=? AND audience='account' AND expires_at>clock_timestamp()", tokenHash, u.ID).Get(&account)
	if err != nil {
		return err
	}
	if !ok {
		return apperrors.ErrAuthenticationRequired
	}
	intent.ActorID, intent.SessionID, intent.AccountSessionID, intent.AuthStamp = u.ID, authority.Session.ID, account.ID, auth.AuthStamp(u)
	intent.AuthorityEpoch = conn.AuthorityEpoch + 1
	if _, err := tx.Table("platform_connections").Where("id=?", conn.ID).SetExpr("updated_at", "now()").
		Update(map[string]any{"authority_epoch": intent.AuthorityEpoch}); err != nil {
		return err
	}
	if _, err := tx.Where("connection_id=?", conn.ID).Delete(new(platformAuthorisation)); err != nil {
		return err
	}

	// 仅存储浏览器权限列
	_, err = tx.Omit("management_credential_id", "management_revision").Insert(intent)
	return err
}

// ConnectionActivation 标识由管理员确认的上游授权版本
type ConnectionActivation struct {
	// AppID 标识管理员审核的小程序
	AppID string `json:"app_id"`
	// Epoch 在管理员上次审查连接之后，拒绝颁发新的授权
	Epoch int64 `json:"authority_epoch"`
}

// ActivatePlatformConnection 验证并激活当前权限下的委托连接
func ActivatePlatformConnection(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string, req ConnectionActivation) error {
	if !identity.ValidPlatformAppID(req.AppID) {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.activate_connection")
	}
	var snapshot identity.Connection
	ok, err := engine.Context(ctx).ID(id).Get(&snapshot)
	if err != nil {
		return resourceFailure(err, "admin.platform.activation.read", id)
	}
	if !ok {
		return resourceFailure(apperrors.ErrResourceNotFound, "admin.platform.activation.read", id)
	}
	if snapshot.Status != "authorized" || snapshot.AppID != req.AppID || snapshot.AuthorityEpoch != req.Epoch {
		return resourceFailure(apperrors.ErrPlatformAuthorisationChanged, "admin.platform.activation.read", id)
	}

	sealed, err := validateConnectionGrant(ctx, engine, &snapshot)
	if err != nil {
		return err
	}

	// 在验证外部授权后，重新检查连接版本
	err = writeOperation(ctx, engine, source, auditevent.AdminPlatformConnectionActivated, snapshot.ID, func(tx *xorm.Session, _ *model.User) error {
		conn, err := lockedConnection(tx, snapshot.ID)
		if err != nil {
			return err
		}
		if conn.Status != "authorized" || conn.AuthorityEpoch != snapshot.AuthorityEpoch {
			return apperrors.ErrPlatformAuthorisationStateChanged
		}
		if _, err := connectionOperator(tx, conn); err != nil {
			return err
		}

		_, err = tx.Table("platform_connections").Where("id=?", conn.ID).Incr("authority_epoch").
			SetExpr("last_checked_at", "now()").SetExpr("updated_at", "now()").
			Update(map[string]any{
				"status":             "active",
				"sealed_credentials": sealed,
				"last_check_result":  "valid",
			})
		return err
	})

	return resourceFailure(err, "admin.platform.activation.write", id)
}

// validateConnectionGrant 验证委托的授权，并对其更新的凭据进行签名
func validateConnectionGrant(ctx context.Context, engine *xorm.Engine, snapshot *identity.Connection) (string, error) {
	if snapshot.AccessMode == "direct" {
		return "", resourceFailure(apperrors.ErrDirectPlatformCredentialsRequired, "admin.platform.activation.read", snapshot.ID)
	}
	p, err := loadPlatform(ctx, engine, snapshot.Platform)
	if err != nil {
		return "", resourceFailure(err, "admin.platform.activation.provider", snapshot.ID)
	}
	if p == nil || p.AppID() != snapshot.ComponentAppID {
		return "", resourceFailure(apperrors.ErrPlatformConnectionUnavailable, "admin.platform.activation.provider", snapshot.ID)
	}

	// 在替换凭据之前，先使用现有的提供方验证授权
	g, err := identity.OpenConnectionGrant(snapshot)
	if err != nil {
		return "", apperrors.WithContext(apperrors.Rejected(apperrors.ErrPlatformAuthorisationCredentialsUnavailable, err), "admin.connection.grant")
	}
	g, err = p.Validate(ctx, g)
	if err != nil {
		return "", apperrors.WithContext(apperrors.Rejected(apperrors.ErrPlatformAuthorisationUnverified, err), "admin.connection.validate")
	}
	sealed, err := identity.SealConnectionGrant(snapshot, g)
	if err != nil {
		return "", apperrors.WithContext(apperrors.Rejected(apperrors.ErrPlatformAppIDMismatch, err), "admin.connection.seal")
	}
	return sealed, nil
}

// DisconnectPlatformConnection 撤销当前平台连接
func DisconnectPlatformConnection(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string) error {
	err := writeOperation(ctx, engine, source, auditevent.AdminPlatformConnectionDisconnected, id, func(tx *xorm.Session, _ *model.User) error {
		// 撤销所选连接，与提供方的启用状态无关
		var values []identity.Connection
		if err := tx.Where("id=?", id).ForUpdate().Find(&values); err != nil {
			return err
		}
		if len(values) != 1 {
			return apperrors.ErrResourceNotFound
		}

		if err := repository.EndRPSessions(ctx, database.TransactionOf(tx), repository.RPSessionScope{ConnectionID: id}); err != nil {
			return err
		}
		if _, err := tx.Table("platform_connections").Where("id=?", id).Incr("authority_epoch").
			SetExpr("updated_at", "now()").
			Update(map[string]any{"status": "revoked", "sealed_credentials": ""}); err != nil {
			return err
		}
		_, err := tx.Where("connection_id=?", id).Delete(new(platformAuthorisation))
		return err
	})
	return resourceFailure(err, "admin.platform.connection.disconnect", id)
}

// DeleteUnverifiedConnection 删除从未被授权的连接
func DeleteUnverifiedConnection(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string) error {
	err := writeOperation(ctx, engine, source, auditevent.AdminPlatformConnectionDeleted, id, func(tx *xorm.Session, _ *model.User) error {
		var values []identity.Connection
		if err := tx.Where("id=?", id).ForUpdate().Find(&values); err != nil {
			return err
		}
		if len(values) != 1 {
			return apperrors.ErrResourceNotFound
		}
		if values[0].AuthorisedAt != nil || values[0].Status != "pending" && values[0].Status != "revoked" {
			return apperrors.ErrPlatformConnectionRetained
		}
		_, err := tx.ID(id).Delete(new(identity.Connection))
		return err
	})
	return resourceFailure(err, "admin.platform.connection.delete", id)
}
