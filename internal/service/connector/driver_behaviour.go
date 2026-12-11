package connector

import "maps"

// providerValidation 检查配置提供者的设置和密钥
type providerValidation func(map[string]any, map[string]string) error

// driverBehaviour 选择特定提供方的验证和运行时交付输入
type driverBehaviour struct {
	validate providerValidation
	sms      func(Record, map[string]string) SMSConfig
}

// driverBehaviours 通过安装的驱动程序检查组配置和投递行为
var driverBehaviours = map[string]driverBehaviour{
	"geetest": {validate: validateGeeTest},
	"smtp":    {validate: valuesOnly(validateSMTP)},
	"sms":     {validate: validateWebhookEndpoint, sms: gatewaySMS},
	"webhook": {validate: validateWebhookEndpoint},
	"wechat":  {validate: validateWeChat},
	"alipay":  {validate: valuesOnly(validateAlipay)},
	"s3":      {validate: valuesOnly(func(values map[string]any) error { return validateStorage("s3", values) })},
	"cos":     {validate: valuesOnly(func(values map[string]any) error { return validateStorage("cos", values) })},

	// 在云服务的 SDK 边界内，保持每个凭据的拼写正确
	"sms_aliyun": {
		validate: valuesOnly(func(values map[string]any) error { return validateGlobalTemplates(String(values, "globe_templates")) }),
		sms: smsProjection{
			secrets:  map[string]string{"accessKeyID": "access_key", "accessKeySecret": "secret_key"},
			settings: map[string]string{"globeTemplate": "globe_templates"},
		}.build,
	},
	"sms_qcloud": {
		validate: valuesOnly(validateQCloudSMS),
		sms: smsProjection{
			secrets:  map[string]string{"secretID": "secret_id", "secretKey": "secret_key"},
			settings: map[string]string{"smsSdkAppID": "sms_app_id", "region": "region"},
		}.build,
	},
	"sms_bce": {
		sms: smsProjection{
			secrets: map[string]string{"accessKeyID": "access_key", "secretAccessKey": "secret_key"},
			fixed:   map[string]string{"endpoint": "https://sms.bj.baidubce.com"},
		}.build,
	},
	"sms_ucloud": {
		validate: valuesOnly(validateUCloudSMS),
		sms: smsProjection{
			secrets:  map[string]string{"publicKey": "public_access_key", "privateKey": "private_access_key"},
			settings: map[string]string{"projectId": "project_id"},
		}.build,
	},
	"sms_volc": {
		validate: valuesOnly(validateVolcSMS),
		sms: smsProjection{
			secrets:  map[string]string{"accessKey": "access_key", "secretKey": "secret_key"},
			settings: map[string]string{"smsAccount": "sms_account"},
		}.build,
	},
}

// valuesOnly 适配那些规则仅使用公共连接器设置的验证器
func valuesOnly(validate func(map[string]any) error) providerValidation {
	return func(values map[string]any, _ map[string]string) error { return validate(values) }
}

// gatewaySMS 提供 HTTP 短信网关所使用的目标和签名
func gatewaySMS(record Record, secrets map[string]string) SMSConfig {
	return SMSConfig{
		ID: record.ID, Kind: record.Kind, Endpoint: String(record.Configuration, "endpoint"),
		WebhookFormat:        String(record.Configuration, "webhook_format"),
		AuthenticationHeader: secrets["authentication_header"], SigningSecret: secrets["signing_secret"],
	}
}

// smsProjection 声明云驱动程序存储的值如何到达其提供方 SDK
type smsProjection struct {
	secrets  map[string]string
	settings map[string]string
	fixed    map[string]string
}

// build 将声明的 SDK 字段与保存的设置和凭据进行绑定
func (projection smsProjection) build(record Record, secrets map[string]string) SMSConfig {
	credentials := make(map[string]string, len(projection.secrets)+len(projection.settings)+len(projection.fixed))
	for field, key := range projection.secrets {
		credentials[field] = secrets[key]
	}
	for field, key := range projection.settings {
		credentials[field] = String(record.Configuration, key)
	}
	maps.Copy(credentials, projection.fixed)
	return SMSConfig{ID: record.ID, Kind: record.Kind, Credentials: credentials}
}
