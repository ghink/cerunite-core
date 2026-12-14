package connector

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// Record 存储加密的连接器凭据和版本化的公共配置
type Record struct {
	// ID 标识已配置的连接器
	ID string `xorm:"pk 'id'" json:"id"`
	// Kind 选择连接器驱动程序
	Kind string `json:"kind"`
	// Capability 标识提供的集成能力
	Capability string `json:"capability"`
	// Name 存储由运算符指定的连接器标签
	Name string `json:"name"`
	// Configuration 包含已验证的公共驱动程序设置
	Configuration map[string]any `xorm:"jsonb 'configuration'" json:"configuration"`
	// SealedSecrets 存储与该连接器关联的加密凭据
	SealedSecrets string `xorm:"'sealed_secrets'" json:"-"`
	// Enabled 允许连接器提供其配置的能力
	Enabled bool `json:"enabled"`
	// Revision 标识用于乐观更新的配置版本
	Revision int64 `json:"revision"`
	// CreatedAt 记录连接器创建的时间
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt 记录最新的连接器更新
	UpdatedAt time.Time `json:"updated_at"`
}

// TableName 返回数据库表名
func (Record) TableName() string { return "connectors" }

// Public 包含连接器配置和凭据信息，但不包含秘密值
type Public struct {
	// 记录将连接器元数据与加密后的凭据合并，并移除原始凭据
	Record
	// ConfiguredSecrets 列出具有非空值的凭据字段
	ConfiguredSecrets []string `json:"configured_secrets"`
	// CredentialsUnavailable 报告存储了无法解密且必须重新输入的凭据
	CredentialsUnavailable bool `json:"credentials_unavailable,omitempty"`
}

// Public 将连接器信息与凭据存在标志结合，并标记不可读的凭据
func (r Record) Public() (Public, error) {
	p := Public{Record: r, ConfiguredSecrets: []string{}}
	p.SealedSecrets = ""
	secrets, readable := r.RecoverableSecrets()

	if !readable {
		p.CredentialsUnavailable = true
		return p, nil
	}

	d, _ := DriverFor(r.Kind)

	for _, f := range d.Fields {
		if secrets[f.Key] != "" {
			p.ConfiguredSecrets = append(p.ConfiguredSecrets, f.Key)
		}
	}

	return p, nil
}

// RecoverableSecrets 返回存储的凭据，如果无法解密凭据，则返回空值，适用于虚假标志情况
func (r Record) RecoverableSecrets() (map[string]string, bool) {
	secrets, err := r.Secrets()

	if err != nil {
		return map[string]string{}, false
	}

	return secrets, true
}

// sealedCredentials 将密文中的凭据绑定到连接器和类型
type sealedCredentials struct {
	ID      string            `json:"id"`
	Kind    string            `json:"kind"`
	Secrets map[string]string `json:"secrets"`
}

// Seal 使用拥有者连接器身份对凭据进行加密
func (r *Record) Seal(secrets map[string]string) error {
	raw, e := json.Marshal(sealedCredentials{ID: r.ID, Kind: r.Kind, Secrets: secrets})

	if e != nil {
		return e
	}

	r.SealedSecrets, e = security.Seal(string(raw))
	return e
}

// Secrets 解密配置的连接器凭据
func (r Record) Secrets() (map[string]string, error) {
	raw, e := security.Open(r.SealedSecrets)

	if e != nil {
		return nil, credentialFailure(e)
	}

	var v sealedCredentials

	if e := json.Unmarshal([]byte(raw), &v); e != nil {
		return nil, credentialFailure(e)
	}

	if v.ID != r.ID || v.Kind != r.Kind || v.Secrets == nil {
		return nil, credentialFailure(apperrors.ErrConnectorCredentialBindingInvalid)
	}

	// 已保存的短信令牌原本按 Bearer 发送，编辑和投递时统一还原成完整认证头
	if r.Kind == "sms" {
		if token := v.Secrets["token"]; token != "" && v.Secrets["authentication_header"] == "" {
			v.Secrets["authentication_header"] = data.StrConcat("Bearer ", token)
		}
		delete(v.Secrets, "token")
	}
	return v.Secrets, nil
}

// credentialFailure 在分类连接器凭据失败的同时，保留其原因
func credentialFailure(err error) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrConnectorCredentialsUnavailable, err), "connector.credentials.read")
}

// Get 根据标识符加载并解码配置的连接器
func Get(ctx context.Context, id string) (Record, error) {
	if database.ForContext(ctx) == nil {
		return Record{}, apperrors.ErrConnectorsUnavailable
	}

	tx := database.ForContext(ctx).NewSession().Context(ctx)
	defer tx.Close()
	return GetIn(ctx, tx, id)
}

// GetIn 通过调用者的数据库会话加载连接器
func GetIn(ctx context.Context, tx *xorm.Session, id string) (Record, error) {
	r := Record{}
	ok, e := tx.Context(ctx).ID(id).Get(&r)

	if e != nil {
		return r, apperrors.WithContext(apperrors.WithCause(apperrors.ErrConnectorsUnavailable, e), "connector.read")
	}

	if !ok {
		return r, apperrors.ErrConnectorNotFound
	}

	return r, nil
}

// Active 加载某个能力的已启用连接器
func Active(ctx context.Context, capability string) (Record, error) {
	return ActiveWithEngine(ctx, database.ForContext(ctx), capability)
}

// ActiveWithEngine 使用调用者的数据库加载启用的连接器
func ActiveWithEngine(ctx context.Context, engine *xorm.Engine, capability string) (Record, error) {
	r := Record{}

	if engine == nil {
		return r, apperrors.ErrConnectorsUnavailable
	}

	// 先筛选已启用且能力匹配的连接器，投递类能力还需按默认路由选定具体记录
	query := engine.Context(ctx).Where("capability=? AND enabled", capability)

	if capability == "email" || capability == "sms" {
		id, err := DeliveryIDWithEngine(ctx, engine, capability, "default", "")

		if err != nil {
			return r, err
		}

		query = query.And("id=?", id)
	}

	ok, e := query.Get(&r)

	if e != nil {
		return r, capabilityFailure(e, "connector.active.read")
	}

	if !ok {
		return r, apperrors.ErrConnectorNotConfigured
	}

	return r, nil
}

// Enabled 报告某个能力是否拥有启用的连接器
func Enabled(ctx context.Context, capability string) (bool, error) {
	_, e := Active(ctx, capability)

	if errors.Is(e, apperrors.ErrConnectorNotConfigured) {
		return false, nil
	}

	return e == nil, e
}

// SMTPConfig 包含已验证的 SMTP 投递设置
type SMTPConfig struct {
	// Host 标识 SMTP 服务器
	Host string
	// Username 提供 SMTP 身份验证身份
	Username string
	// Password 提供解密的 SMTP 凭据
	Password string
	// From 标识配置好的消息发送方
	From string
	// ClientName 覆盖向 SMTP 服务器宣布的主机名
	ClientName string
	// Port 选择 SMTP 服务端口
	Port int
	// TLS 选择隐式 TLS 连接
	TLS bool
}

// SMTPFor 加载一个启用的电子邮件连接器，不替换其他发送方
func SMTPFor(ctx context.Context, id string) (SMTPConfig, error) {
	c := SMTPConfig{}
	var r Record
	var e error

	if id == "" {
		r, e = Active(ctx, "email")
	} else {
		r, e = Get(ctx, id)
	}

	// 读出记录后复核启用状态和投递能力，再打开凭据构造邮件配置
	if e == nil && (!r.Enabled || r.Capability != "email") {
		e = apperrors.ErrConnectorNotConfigured
	}

	if e != nil {
		return c, e
	}

	s, e := r.Secrets()

	if e != nil {
		return c, e
	}

	c = SMTPConfig{
		Host:       String(r.Configuration, "host"),
		Username:   String(r.Configuration, "username"),
		Password:   s["password"],
		From:       String(r.Configuration, "from"),
		TLS:        String(r.Configuration, "tls") == "implicit",
		ClientName: String(r.Configuration, "client_name"),
	}
	n, _ := r.Configuration["port"].(float64)
	c.Port = int(n)
	return c, nil
}

// SMSConfig 包含已验证的短信网关投递设置
type SMSConfig struct {
	// ID 标识选定的短信连接器
	ID string
	// Kind 选择短信网关或云驱动程序
	Kind string
	// Endpoint 定位已配置的 HTTP 短信网关
	Endpoint string
	// WebhookFormat 决定验证码网关收到的请求格式
	WebhookFormat string
	// AuthenticationHeader 保存发送给短信网关的完整 HTTP 认证头值
	AuthenticationHeader string
	// SigningSecret 验证 HTTP 短信网关请求
	SigningSecret string
	// Credentials 提供云驱动程序的凭据和投递设置
	Credentials map[string]string
}

// SMSFor 通过记录的标识符加载一个启用的短信连接器
func SMSFor(ctx context.Context, id string) (SMSConfig, error) {
	var r Record
	var e error

	if id == "" {
		r, e = Active(ctx, "sms")
	} else {
		r, e = Get(ctx, id)
	}

	if e != nil {
		return SMSConfig{}, e
	}

	if !r.Enabled || r.Capability != "sms" {
		return SMSConfig{}, apperrors.ErrConnectorNotConfigured
	}

	secrets, e := r.Secrets()

	if e != nil {
		return SMSConfig{}, e
	}

	return smsConfiguration(r, secrets)
}

// CaptchaConfig 包含启用的人工验证提供程序设置
type CaptchaConfig struct {
	// ID 标识已启用的验证连接器
	ID string
	// Provider 选择验证驱动程序
	Provider string
	// PublicKey 提供浏览器可见的验证标识符
	PublicKey string
	// SecretKey 提供私有服务器验证凭据
	SecretKey string
}

// Captcha 加载活动的人类验证连接器设置
func Captcha(ctx context.Context) (CaptchaConfig, error) {
	c := CaptchaConfig{}
	r, e := Active(ctx, "captcha")

	if e != nil {
		return c, e
	}

	s, e := r.Secrets()

	if e != nil {
		return c, e
	}

	if r.Kind == "geetest" {
		return CaptchaConfig{r.ID, r.Kind, r.captchaPublicKey(), s["captcha_key"]}, nil
	}

	return CaptchaConfig{r.ID, r.Kind, r.captchaPublicKey(), s["secret_key"]}, nil
}

// captchaPublicKey 读取连接器的驱动程序对应的浏览器验证标识符
func (r Record) captchaPublicKey() string {
	if r.Kind == "geetest" {
		return String(r.Configuration, "captcha_id")
	}
	return String(r.Configuration, "site_key")
}

// DeliveryID 为可信的投递上下文明确指定一个发送方
func DeliveryID(ctx context.Context, channel, purpose, applicationID string) (string, error) {
	return DeliveryIDWithEngine(ctx, database.ForContext(ctx), channel, purpose, applicationID)
}

// DeliveryIDWithEngine 通过选定的数据库引擎解析发送方信息
func DeliveryIDWithEngine(ctx context.Context, engine *xorm.Engine, channel, purpose, applicationID string) (string, error) {
	if engine == nil {
		return "", apperrors.ErrConnectorsUnavailable
	}

	session := engine.NewSession().Context(ctx)
	defer session.Close()
	routes, err := repository.ReadMessageRoutes(session, applicationID)
	if err != nil {
		return "", capabilityFailure(err, "connector.delivery.read")
	}

	id := routes.Connector(channel, purpose)
	if id == "" {
		return "", apperrors.ErrConnectorNotConfigured
	}

	return id, nil
}

// DeliveryAvailable 报告映射后的发送方是否仍适用于其目的
func DeliveryAvailable(ctx context.Context, channel, purpose, applicationID string) (bool, error) {
	id, err := DeliveryID(ctx, channel, purpose, applicationID)

	if errors.Is(err, apperrors.ErrConnectorNotConfigured) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	value, err := Get(ctx, id)

	if errors.Is(err, apperrors.ErrConnectorNotFound) {
		return false, nil
	}

	return err == nil && value.Enabled && value.Capability == channel, err
}

// DeliveryAvailability 列出可用的身份验证通道，不包括连接器身份
func DeliveryAvailability(ctx context.Context, applicationID string) (map[string]map[string]bool, error) {
	result, err := PublicCapabilities(ctx, applicationID)
	return result.MessageDelivery, err
}

// smsConfiguration 将选定的驱动程序设置映射到投递输入中
func smsConfiguration(record Record, secrets map[string]string) (SMSConfig, error) {
	build := driverBehaviours[record.Kind].sms
	if build == nil {
		return SMSConfig{}, apperrors.ErrConnectorNotConfigured
	}
	return build(record, secrets), nil
}
