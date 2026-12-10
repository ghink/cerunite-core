package identity

import "time"

// ConnectionSummary 包含公共的小程序元数据及其当前的权限版本
type ConnectionSummary struct {
	// ID 标识平台连接
	ID string `xorm:"'id'" json:"id"`
	// Platform 选择平台适配器
	Platform string `json:"platform"`
	// ComponentAppID 标识平台组件
	ComponentAppID string `xorm:"'component_app_id'" json:"component_app_id"`
	// ClientID 标识绑定的 Cerunite 应用
	ClientID string `xorm:"'client_id'" json:"client_id"`
	// Name 包含管理显示名称
	Name string `json:"name"`
	// AppID 标识平台应用
	AppID string `xorm:"'app_id'" json:"app_id"`
	// AccessMode 选择直接凭据或委托授权
	AccessMode string `json:"access_mode"`
	// Status 记录当前连接状态
	Status string `json:"status"`
	// AuthorityEpoch 标识当前连接版本
	AuthorityEpoch int64 `json:"authority_epoch"`
	// AuthorisedAt 记录当前授权被接受的时间
	AuthorisedAt *time.Time `xorm:"'authorised_at'" json:"authorized_at"`
	// LastCheckedAt 记录最新的平台验证尝试
	LastCheckedAt *time.Time `json:"last_checked_at"`
	// LastCheckResult 记录最新的平台验证结果
	LastCheckResult string `json:"last_check_result"`
	// CreatedAt 记录连接创建的时间
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt 记录连接最后一次更改的时间
	UpdatedAt time.Time `json:"updated_at"`
}

// Public 在没有凭据或私有所有权的情况下，使用存储的连接
func (c Connection) Public() ConnectionSummary {
	return ConnectionSummary{
		ID: c.ID, Platform: c.Platform, ComponentAppID: c.ComponentAppID, ClientID: c.ClientID,
		Name: c.Name, AppID: c.AppID, AccessMode: c.AccessMode, Status: c.Status, AuthorityEpoch: c.AuthorityEpoch,
		AuthorisedAt: c.AuthorisedAt, LastCheckedAt: c.LastCheckedAt, LastCheckResult: c.LastCheckResult,
		CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
	}
}
