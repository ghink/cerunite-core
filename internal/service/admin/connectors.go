package admin

import (
	"context"
	"maps"
	"reflect"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/management"
	"xorm.io/xorm"
)

// ConnectorInput 包含可编辑的连接器设置以及明确提交的凭据
type ConnectorInput struct {
	// Kind 标识连接器的实现方式
	Kind string `json:"kind"`
	// Name 是显示给管理员的名称
	Name string `json:"name"`
	// Enabled 选择连接器是否能够提供其能力
	Enabled bool `json:"enabled"`
	// Revision 在编辑连接器时，匹配最后观察到的版本
	Revision int64 `json:"revision"`
	// Configuration 包含非秘密的驱动程序设置
	Configuration map[string]any `json:"configuration"`
	// Secrets 包含驱动程序的凭据的明确替换内容
	Secrets map[string]string `json:"secrets"`
}

// StoreConnector 在选定的连接器类别中保存凭据
func StoreConnector(
	ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string, platforms bool, req ConnectorInput,
) (connector.Public, error) {
	// 需要浏览器权限才能进行提供方的安全配置
	if management.PrincipalFromContext(ctx) != nil {
		return connector.Public{}, apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.save_connector")
	}
	if (req.Kind == "wechat" || req.Kind == "alipay") != platforms {
		return connector.Public{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.save_connector")
	}

	req.Name = strings.TrimSpace(req.Name)
	if len([]rune(req.Name)) < 1 || len([]rune(req.Name)) > 80 {
		return connector.Public{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.save_connector")
	}
	d, ok := connector.DriverFor(req.Kind)
	if !ok {
		return connector.Public{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.save_connector")
	}
	created := id == ""
	if created {
		id = security.UID()
	}

	var result connector.Public
	e := writeAudited(ctx, engine, source.mutation(ctx), auditevent.AdminConnectorSaved, id, func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
		var err error
		result, err = saveConnectorRecord(tx, id, &req, d, created, record)
		return err
	})
	if _, duplicate := database.UniqueViolation(e); duplicate {
		e = apperrors.WithCause(apperrors.ErrConnectorCapabilityInUse, e)
	}
	return result, resourceFailure(e, "admin.connector.save", id)
}

// mediaReference 定位防止存储连接器移除的资产
type mediaReference struct {
	ID string `xorm:"pk 'id'"`
}

// TableName 返回数据库表名
func (mediaReference) TableName() string { return "media_assets" }

// saveConnectorRecord 合并凭据并持久化验证后的服务配置
func saveConnectorRecord(tx *xorm.Session, id string, req *ConnectorInput, d connector.Driver, created bool, record *model.Audit) (connector.Public, error) {
	if err := lockConnectorPolicy(tx); err != nil {
		return connector.Public{}, err
	}
	r, secrets, e := loadConnector(tx, id, req, d, created)
	if e != nil {
		return connector.Public{}, e
	}
	if !created && !req.Enabled {
		if r.Enabled {
			if err := checkPriorityRemoval(tx, r, false); err != nil {
				return connector.Public{}, err
			}
		}
		if err := requireUnusedConnector(tx, r); err != nil {
			return connector.Public{}, err
		}
	}

	var before configurationSnapshot
	if !created {
		before, e = connectorAuditSnapshot(r, secrets, d)
		if e != nil {
			return connector.Public{}, e
		}
	}

	// 当编辑操作将凭据移动到新的位置时，需要再次传输这些凭据
	if !created {
		if err := connector.RequireResubmittedCredentials(r.Kind, r.Configuration, req.Configuration, secrets, req.Secrets); err != nil {
			return connector.Public{}, err
		}
	}

	// 在验证和密封记录之前，合并显式的凭据更新
	maps.Copy(secrets, req.Secrets)
	if e := connector.Validate(req.Kind, req.Configuration, secrets); e != nil {
		return connector.Public{}, e
	}
	if err := validatePlatformCredentials(req, secrets); err != nil {
		return connector.Public{}, err
	}

	r.Name = req.Name
	r.Configuration = req.Configuration
	r.Enabled = req.Enabled
	r.UpdatedAt = time.Now().UTC()
	if e := r.Seal(secrets); e != nil {
		return connector.Public{}, e
	}

	if err := persistConnectorRecord(tx, &r, created); err != nil {
		return connector.Public{}, err
	}
	if err := auditConnectorChange(record, before, r, secrets, d); err != nil {
		return connector.Public{}, err
	}

	return r.Public()
}

// validatePlatformCredentials 构建平台客户端以验证其签名和加密密钥
func validatePlatformCredentials(req *ConnectorInput, secrets map[string]string) error {
	if req.Kind == "wechat" {
		if _, e := identity.NewWechatComponent(
			connector.String(req.Configuration, "component_app_id"), secrets["component_secret"],
			secrets["callback_token"], secrets["encoding_aes_key"],
		); e != nil {
			return apperrors.ErrWeChatCredentialsInvalid
		}
	}
	if req.Kind == "alipay" {
		if _, e := identity.NewAlipayPlatform(
			connector.String(req.Configuration, "app_id"), []byte(secrets["private_key"]),
			[]byte(connector.String(req.Configuration, "public_key")),
		); e != nil {
			return apperrors.ErrAlipayKeysInvalid
		}
	}
	return nil
}

// RemoveConnector 移除选定类别中未使用的禁用连接器
func RemoveConnector(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string, revision int64, platforms bool) error {
	if management.PrincipalFromContext(ctx) != nil {
		return apperrors.WithContext(apperrors.ErrAccessForbidden, "admin.delete_connector")
	}

	// 在写入事务内复核操作者的权限，并让审计记录与资源变更一同提交
	err := writeAudited(ctx, engine, source.mutation(ctx), auditevent.AdminConnectorDeleted, id,
		func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
			return deleteConnectorRecord(tx, id, revision, platforms, record)
		})
	return resourceFailure(err, "admin.connector.delete", id)
}

// deleteConnectorRecord 在检查每个活动引用后，移除匹配的禁用连接器
func deleteConnectorRecord(tx *xorm.Session, id string, revision int64, platforms bool, record *model.Audit) error {
	if err := lockConnectorPolicy(tx); err != nil {
		return err
	}
	r := connector.Record{}
	ok, e := tx.Where("id=?", id).ForUpdate().Get(&r)
	if e != nil {
		return e
	}
	if !ok || (r.Kind == "wechat" || r.Kind == "alipay") != platforms {
		return apperrors.ErrResourceNotFound
	}
	if r.Revision != revision {
		return apperrors.ErrConnectorChanged
	}
	if r.Enabled {
		return apperrors.ErrConnectorEnabled
	}

	// 在消息传递、媒体或委托应用使用连接器时拒绝移除
	if err := requireUnusedConnector(tx, r); err != nil {
		return err
	}
	if err := checkPriorityRemoval(tx, r, true); err != nil {
		return err
	}
	used, e := tx.Where("connector_id=?", r.ID).Exist(&mediaReference{})
	if e != nil {
		return e
	}
	if used {
		return apperrors.ErrAvatarStorageInUse
	}

	if r.Kind == "wechat" || r.Kind == "alipay" {
		key := "app_id"
		if r.Kind == "wechat" {
			key = "component_app_id"
		}
		used, e := tx.Where("platform=? AND component_app_id=? AND status <> 'revoked'", r.Kind, connector.String(r.Configuration, key)).
			Exist(new(identity.Connection))
		if e != nil {
			return e
		}
		if used {
			return apperrors.ErrDelegatedApplicationsConnected
		}
	}
	if err := auditConnectorRemoval(record, r); err != nil {
		return err
	}
	_, e = tx.ID(r.ID).Delete(new(connector.Record))
	return e
}

// loadConnector 锁定当前连接器并检查不可更改的存储和平台设置
func loadConnector(tx *xorm.Session, id string, req *ConnectorInput, d connector.Driver, created bool) (connector.Record, map[string]string, error) {
	if created {
		return connector.Record{ID: id, Kind: d.Kind, Capability: d.Capability, CreatedAt: time.Now().UTC(), Revision: 1}, map[string]string{}, nil
	}
	var r connector.Record
	ok, e := tx.Where("id=?", id).ForUpdate().Get(&r)
	if e != nil {
		return r, nil, e
	}
	if !ok {
		return r, nil, apperrors.ErrResourceNotFound
	}
	if r.Kind != req.Kind || r.Revision != req.Revision {
		return r, nil, apperrors.ErrConnectorChanged
	}
	secrets, _ := r.RecoverableSecrets()

	// 保留引用的媒体位置和平台身份
	if r.Capability == "avatar" {
		used, e := tx.Where("connector_id=?", id).Exist(&mediaReference{})
		if e != nil {
			return r, nil, e
		}
		if used {
			for _, k := range []string{"region", "bucket", "endpoint", "path_style"} {
				if !reflect.DeepEqual(r.Configuration[k], req.Configuration[k]) {
					return r, nil, apperrors.ErrStorageLocationInUse
				}
			}
		}
	}

	if r.Kind == "wechat" || r.Kind == "alipay" {
		key := "app_id"
		if r.Kind == "wechat" {
			key = "component_app_id"
		}
		if connector.String(r.Configuration, key) != connector.String(req.Configuration, key) {
			count, e := tx.Where("platform=? AND component_app_id=?", r.Kind, connector.String(r.Configuration, key)).Count(new(identity.Connection))
			if e != nil {
				return r, nil, e
			}
			if count > 0 {
				return r, nil, apperrors.ErrPlatformApplicationInUse
			}
		}
	}
	r.Revision++
	return r, secrets, nil
}
