package admin

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"xorm.io/xorm"
)

// StoreDirectMini 验证并保存直接的小程序应用凭据
func StoreDirectMini(
	ctx context.Context, engine *xorm.Engine, source OperationAuthority, clientID string, input DirectMiniInput,
) (identity.ConnectionSummary, error) {
	if management.PrincipalFromContext(ctx) != nil {
		return identity.ConnectionSummary{}, apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.save_direct_mini")
	}
	if input.Platform != "wechat" && input.Platform != "alipay" {
		return identity.ConnectionSummary{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.save_direct_mini")
	}
	id := input.ConnectionID
	if id == "" {
		id = security.Token()
	}

	var out identity.Connection

	// 在写入事务内复核操作者的权限，并让审计记录与资源变更一同提交
	err := writeAudited(ctx, engine, source.mutation(ctx), auditevent.AdminMiniDirectSaved, id,
		func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
			var err error
			out, err = saveDirectMini(tx, id, clientID, input, record)
			return err
		})
	return out.Public(), resourceFailure(connectionError(err), "admin.mini.direct.save", clientID)
}

// DirectMiniInput 携带平台身份、预期修订版及替换凭据
type DirectMiniInput struct {
	// Platform 标识已配置的小程序提供方
	Platform string `json:"platform"`
	// AppID 在提供方中识别应用
	AppID string `json:"app_id"`
	// ConnectionID 在更换凭据时选择一个连接
	ConnectionID string `json:"connection_id"`
	// Epoch 匹配最后观察到的连接权限修订
	Epoch int64 `json:"authority_epoch"`
	// AppSecret 携带替换共享密钥
	AppSecret string `json:"app_secret"`
	// PrivateKey 携带替换签名密钥
	PrivateKey string `json:"private_key"`
	// PublicKey 携带替换验证密钥
	PublicKey string `json:"public_key"`
}

// saveDirectMini 验证应用并持久化其直接平台连接
func saveDirectMini(tx *xorm.Session, id, clientID string, input DirectMiniInput, record *model.Audit) (identity.Connection, error) {
	var client model.Client
	ok, e := tx.Where("id=?", clientID).ForUpdate().Get(&client)
	if e != nil {
		return identity.Connection{}, e
	}
	if !ok || !acceptsMiniConnection(&client) {
		return identity.Connection{}, apperrors.ErrPublicApplicationRequired
	}
	if err := checkMiniConnection(tx, &client, input.Platform, input.ConnectionID); err != nil {
		return identity.Connection{}, err
	}

	// 在锁定并存储连接之前，应用直接凭据修订
	now := time.Now().UTC()
	conn := identity.Connection{
		ID: id, ClientID: clientID, Platform: input.Platform, AppID: strings.TrimSpace(input.AppID),
		AccessMode: "direct", ComponentAppID: strings.TrimSpace(input.AppID), Name: client.Name, Status: "active",
		AuthorityEpoch: 1, AuthorisedAt: &now, UpdatedAt: now,
	}
	v, e := directMiniCredentials(tx, &conn, input, record)
	if e != nil {
		return identity.Connection{}, e
	}
	sealed, e := identity.SealDirect(&conn, v)
	if e != nil {
		return identity.Connection{}, apperrors.ErrPlatformCredentialsInvalid
	}

	conn.SealedCredentials = sealed
	if input.ConnectionID == "" {
		_, e = tx.Insert(&conn)
	} else {
		_, e = tx.ID(id).AllCols().Omit("created_at", "created_by", "created_by_machine").Update(&conn)
	}
	return conn, e
}

// acceptsMiniConnection 验证客户端是否拥有已注册的小程序连接
func acceptsMiniConnection(client *model.Client) bool {
	return client.Kind == "public" && !client.Dynamic
}

// ensureConnectionsDeletable 保持之前验证过的平台所有权与应用程序相关联
func ensureConnectionsDeletable(tx *xorm.Session, clientID string) error {
	var connections []identity.Connection
	// 同时锁定待连接，以防止并发授权绕过保留检查
	if err := tx.Table("platform_connections").Cols("access_mode", "authorised_at").
		Where("client_id=?", clientID).Asc("id").ForUpdate().Find(&connections); err != nil {
		return apperrors.WithContext(err, "admin.client.connections")
	}
	for _, conn := range connections {
		if conn.AuthorisedAt != nil || conn.AccessMode == "direct" {
			return apperrors.ErrPlatformConnectionRetained
		}
	}
	return nil
}

// directMiniCredentials 验证不可更改的平台身份，并保留省略的活跃凭据
func directMiniCredentials(
	tx *xorm.Session, conn *identity.Connection, input DirectMiniInput, record *model.Audit,
) (identity.DirectCredentials, error) {
	v := identity.DirectCredentials{AppSecret: input.AppSecret, PrivateKey: input.PrivateKey, PublicKey: input.PublicKey}
	var before configurationSnapshot

	// 比较现有连接锁下的保留凭据内容
	if input.ConnectionID != "" {
		old, e := lockedConnection(tx, conn.ID)
		if e != nil {
			return identity.DirectCredentials{}, e
		}
		if old.ClientID != conn.ClientID || old.AccessMode != "direct" || old.Platform != input.Platform || old.AppID != conn.AppID {
			return identity.DirectCredentials{}, apperrors.ErrPlatformIdentityImmutable
		}
		if old.AuthorityEpoch != input.Epoch {
			return identity.DirectCredentials{}, apperrors.ErrPlatformConfigurationChanged
		}

		previous := identity.DirectCredentials{}
		if old.Status == "active" {
			previous, e = identity.OpenDirect(old)
		}
		if e != nil {
			return identity.DirectCredentials{}, e
		}
		before, e = directMiniAuditSnapshot(old, previous)
		if e != nil {
			return identity.DirectCredentials{}, e
		}

		if v.AppSecret == "" {
			v.AppSecret = previous.AppSecret
		}
		if v.PrivateKey == "" {
			v.PrivateKey = previous.PrivateKey
		}
		if v.PublicKey == "" {
			v.PublicKey = previous.PublicKey
		}
		conn.AuthorityEpoch = old.AuthorityEpoch + 1
		conn.CreatedAt = old.CreatedAt
	}

	after, err := directMiniAuditSnapshot(conn, v)
	if err != nil {
		return identity.DirectCredentials{}, err
	}
	setAuditChanges(record, changedConfigurationFields(before, after))
	return v, nil
}

// ownedMiniInput 携带创建小程序应用时提供的凭据
type ownedMiniInput struct {
	Platform   string `json:"platform"`
	AppID      string `json:"app_id"`
	AppSecret  string `json:"app_secret"`
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// miniCategoryPlatform 返回由应用类别确定的平台
func miniCategoryPlatform(client *model.Client) string {
	switch client.ApplicationType {
	case "wechat_mini":
		return "wechat"
	case "alipay_mini":
		return "alipay"
	default:
		return ""
	}
}

// checkMiniConnection 验证小程序的平台及单一连接性
func checkMiniConnection(tx *xorm.Session, client *model.Client, platform, exceptID string) error {
	expected := miniCategoryPlatform(client)
	if expected == "" {
		return nil
	}
	if platform != expected {
		return apperrors.ErrPlatformConnectionInputInvalid
	}
	count, err := tx.Where("client_id=? AND id<>?", client.ID, exceptID).Count(new(identity.Connection))
	if err != nil {
		return err
	}
	if count != 0 {
		return apperrors.ErrPlatformAppIDRegistered
	}
	return nil
}

// validateMiniCategory 在更改应用类别之前验证连接状态
func validateMiniCategory(tx *xorm.Session, client *model.Client) error {
	var connections []identity.Connection
	if err := tx.Where("client_id=?", client.ID).Find(&connections); err != nil {
		return err
	}
	if len(connections) == 0 {
		return nil
	}
	if len(connections) != 1 || connections[0].Platform != miniCategoryPlatform(client) {
		return apperrors.ErrApplicationTypeImmutable
	}
	return nil
}

// createOwnedMini 在应用创建过程中插入加密后的应用凭据
func createOwnedMini(tx *xorm.Session, client *model.Client, input *ownedMiniInput) error {
	if input == nil {
		return nil
	}

	// 按应用类型核对小程序平台，再为该应用保存专属连接
	if miniCategoryPlatform(client) == "" || input.Platform != miniCategoryPlatform(client) {
		return apperrors.WithField(apperrors.ErrFieldIncompatible, "mini_program.platform")
	}
	now := time.Now().UTC()
	appID := strings.TrimSpace(input.AppID)
	connection := identity.Connection{
		ID: security.Token(), ClientID: client.ID, Platform: input.Platform, AppID: appID, AccessMode: "direct",
		ComponentAppID: appID, Name: client.Name, Status: "active", AuthorityEpoch: 1, AuthorisedAt: &now, UpdatedAt: now,
	}
	credentials := identity.DirectCredentials{AppSecret: input.AppSecret, PrivateKey: input.PrivateKey, PublicKey: input.PublicKey}
	sealed, err := identity.SealDirect(&connection, credentials)
	if err != nil {
		return ownedMiniValidation(err)
	}
	connection.SealedCredentials = sealed
	_, err = tx.Insert(&connection)
	return err
}
