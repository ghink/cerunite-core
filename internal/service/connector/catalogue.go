// Package connector 管理产品中已配置的集成服务
// 部署使用的数据库、Redis、加密密钥和本地文件根目录由各自的配置管理
package connector

import (
	"net"
	"net/url"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/deliveryhttp"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"go.gh.ink/regexp"
)

// Field 描述一种连接器配置或凭据输入
type Field struct {
	// Key 标识配置或凭据条目
	Key string `json:"key"`
	// Label 提供显示的字段名称
	Label string `json:"label"`
	// Type 选择输入和验证格式
	Type string `json:"type"`
	// Required 标记必须包含值的字段
	Required bool `json:"required"`
	// Options 列出允许的选择值
	Options []string `json:"options,omitempty"`
	// Destination 标记一个设置，用于选择存储凭据的存储位置
	Destination bool `json:"destination,omitempty"`
	// Transmitted 标记要发送到目的地的凭据，在发生变化时需要再次输入
	Transmitted bool `json:"transmitted,omitempty"`
	// Default 为新的连接器提供值
	Default any `json:"default,omitempty"`
	// Minimum 提供最小可接受的数字
	Minimum *int `json:"minimum,omitempty"`
	// Maximum 提供最大公认数字
	Maximum *int `json:"maximum,omitempty"`
}

// Driver 描述了连接器提供方及其支持的能力
type Driver struct {
	// Kind 标识连接器实现
	Kind string `json:"kind"`
	// Capability 标识驱动程序提供的服务
	Capability string `json:"capability"`
	// Label 提供显示的驱动程序名称
	Label string `json:"label"`
	// Fields 描述公共输入和私有凭据
	Fields []Field `json:"fields"`
}

// f 构建连接器字段描述
func f(key, label, typ string, required bool) Field {
	return Field{Key: key, Label: label, Type: typ, Required: required}
}

// port 描述一个新连接器提供的所需网络端口值
func port(key, label string, initial int) Field {
	lowest, highest := 1, 65535
	return Field{Key: key, Label: label, Type: "number", Required: true, Default: initial, Minimum: &lowest, Maximum: &highest}
}

// Catalogue 返回支持的连接器驱动程序和配置字段
func Catalogue() []Driver {
	items := deliveryDrivers()
	items = append(items, verificationDrivers()...)
	items = append(items, platformDrivers()...)
	items = append(items, storageDrivers()...)
	items = append(items,
		Driver{"webhook", "webhook", "Event webhook", []Field{
			f("endpoint", "HTTPS endpoint", "text", true),
			{
				Key: "events", Label: "Subscribed events", Type: "events", Required: true, Options: eventOptions(),
				Default: []string{auditevent.AuthRegister, auditevent.AccountDeleted},
			},
			f("signing_secret", "HMAC signing secret", "secret", true),
		}},
		Driver{"hibp", "breach", "Have I Been Pwned (password range)", []Field{}},
	)
	return markDestinations(items)
}

// DriverFor 查询连接器驱动器的配置模式
func DriverFor(kind string) (Driver, bool) {
	for _, d := range Catalogue() {
		if d.Kind == kind {
			return d, true
		}
	}
	return Driver{}, false
}

// identifier 匹配连接器账号和模板标识符
var identifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// region 匹配云提供方区域标识符
var region = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// bucket 匹配对象存储桶名称
var bucket = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// ValidURL 验证连接器目标地址的有效性
func ValidURL(raw string) bool {
	u, e := url.Parse(raw)
	if e != nil || len(raw) > 2048 || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || strings.ContainsAny(raw, "\r\n\x00") {
		return false
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !deliveryhttp.Permitted(ip) {
		return false
	}
	return u.Scheme == "https" || config.Get().Development && u.Scheme == "http" &&
		validate.LoopbackHost(u.Hostname())
}

// Validate 验证连接器字段和提供方特定的凭据
func Validate(kind string, values map[string]any, secrets map[string]string) error {
	d, ok := DriverFor(kind)
	if !ok || values == nil || secrets == nil {
		return apperrors.ErrConnectorInvalid
	}
	if err := validateFields(d, values, secrets); err != nil {
		return err
	}
	if validate := driverBehaviours[kind].validate; validate != nil {
		return validate(values, secrets)
	}
	return nil
}

// String 从连接器配置中读取一个字符串
func String(v map[string]any, k string) string { s, _ := v[k].(string); return s }
