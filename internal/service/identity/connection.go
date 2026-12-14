package identity

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// Connection 存储平台绑定以及操作该平台所需的权限
type Connection struct {
	// ID 标识平台连接
	ID string `xorm:"pk 'id'" json:"id"`
	// Platform 选择平台适配器
	Platform string `json:"platform"`
	// ComponentAppID 标识委托的平台组件
	ComponentAppID string `xorm:"'component_app_id'" json:"component_app_id"`
	// ClientID 标识绑定的 Cerunite 应用
	ClientID string `xorm:"'client_id'" json:"client_id"`
	// Name 包含管理显示名称
	Name string `json:"name"`
	// AppID 标识连接的平台应用
	AppID string `xorm:"'app_id'" json:"app_id"`
	// AccessMode 选择直接凭据或委托授权
	AccessMode string `json:"access_mode"`
	// Status 记录当前连接权限状态
	Status string `json:"status"`
	// AuthorityEpoch 在权限变更之前，撤销已颁发的凭证
	AuthorityEpoch int64 `json:"authority_epoch"`
	// SealedCredentials 将加密的凭据存储在公共响应之外
	SealedCredentials string `json:"-"`
	// AuthorisedAt 记录当前授权被接受的时间
	AuthorisedAt *time.Time `xorm:"timestampz 'authorised_at'" json:"authorized_at"`
	// GrantStartedAt 记录用于撤销排序的授权开始时间
	GrantStartedAt *time.Time `xorm:"timestampz" json:"-"`
	// LastCheckedAt 记录最新的平台验证尝试
	LastCheckedAt *time.Time `xorm:"timestampz" json:"last_checked_at"`
	// LastCheckResult 记录最新的平台验证结果
	LastCheckResult string `json:"last_check_result"`
	// CreatedBy 在公共响应之外识别创建管理员
	CreatedBy *string `xorm:"uuid" json:"-"`
	// CreatedAt 记录连接创建的时间
	CreatedAt time.Time `xorm:"created timestampz" json:"created_at"`
	// UpdatedAt 记录连接最后一次更改的时间
	UpdatedAt time.Time `xorm:"timestampz" json:"updated_at"`
}

// TableName 返回数据库表名
func (Connection) TableName() string { return "platform_connections" }

// CustomerGrant 包含与客户小程序关联的平台凭据
type CustomerGrant struct {
	// AppID 标识客户平台应用
	AppID string `json:"app_id"`
	// Wechat 选中时包含委托的微信授权
	Wechat *WechatGrant `json:"wechat,omitempty"`
	// Alipay 选中时包含支付宝的委托授权
	Alipay *AlipayGrant `json:"alipay,omitempty"`
}

type sealedCustomerGrant struct {
	Purpose      string        `json:"purpose"`
	ConnectionID string        `json:"connection_id"`
	Platform     string        `json:"platform"`
	ComponentID  string        `json:"component_id"`
	ClientID     string        `json:"client_id"`
	Grant        CustomerGrant `json:"grant"`
}

// matches 验证连接的平台权限和应用绑定
func (g *CustomerGrant) matches(c *Connection) bool {
	if g == nil || !platformAppID(g.AppID) || g.AppID != c.AppID {
		return false
	}

	switch c.Platform {
	case "wechat":
		return g.Alipay == nil && g.Wechat != nil && g.Wechat.AppID == g.AppID &&
			platformValue(g.Wechat.AccessToken) && platformValue(g.Wechat.RefreshToken) && !g.Wechat.ExpiresAt.IsZero()
	case "alipay":
		return g.Wechat == nil && g.Alipay != nil && g.Alipay.AppID == g.AppID && platformValue(g.Alipay.Token) && platformValue(g.Alipay.RefreshToken)
	}

	return false
}

// SealConnectionGrant 加密委托的平台连接授权凭证
func SealConnectionGrant(c *Connection, g *CustomerGrant) (string, error) {
	if !g.matches(c) {
		return "", apperrors.ErrPlatformRejected
	}

	return sealPlatformSecrets(
		sealedCustomerGrant{Purpose: "customer-grant/v1", ConnectionID: c.ID, Platform: c.Platform, ComponentID: c.ComponentAppID, ClientID: c.ClientID, Grant: *g},
	)
}

// OpenConnectionGrant 解密委托的平台连接授权
func OpenConnectionGrant(c *Connection) (*CustomerGrant, error) {
	raw, err := security.Open(c.SealedCredentials)
	var value sealedCustomerGrant

	if err != nil || model.DecodeStoredJSON([]byte(raw), &value) != nil || value.Purpose != "customer-grant/v1" ||
		value.ConnectionID != c.ID || value.Platform != c.Platform || value.ComponentID != c.ComponentAppID ||
		value.ClientID != c.ClientID || !value.Grant.matches(c) {
		return nil, apperrors.ErrPlatformUnavailable
	}

	return &value.Grant, nil
}

// ValidPlatformAppID 验证所选平台的应用标识符是否有效
func ValidPlatformAppID(value string) bool { return platformAppID(value) }

// BeforeInsert 在插入之前初始化所需的记录值
func (c *Connection) BeforeInsert() {
	if c.AccessMode == "" {
		c.AccessMode = "delegated"
	}
}
