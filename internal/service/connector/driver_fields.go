package connector

// deliveryDrivers 描述电子邮件和短信投递输入
func deliveryDrivers() []Driver {
	// 列出传输层和云提供方的配置模式
	return []Driver{
		{"smtp", "email", "SMTP", []Field{
			f("host", "Host", "text", true),
			port("port", "Port", 587),
			f("from", "From", "text", true),
			f("username", "Username", "text", false),
			f("password", "Password", "secret", false),
			{Key: "tls", Label: "TLS", Type: "select", Required: true, Options: []string{"starttls", "implicit"}},
			f("client_name", "EHLO host name (optional)", "text", false),
		}},

		{"sms", "sms", "SMS webhook", []Field{
			{Key: "webhook_format", Label: "Request format", Type: "select", Options: []string{"logto", "cerunite"}, Default: "logto"},
			f("endpoint", "HTTPS endpoint", "text", true),
			f("authentication_header", "Authentication Header", "secret", false),
			f("signing_secret", "HMAC signing secret", "secret", false),
		}},

		{"sms_aliyun", "sms", "Alibaba Cloud SMS", []Field{
			f("access_key", "AccessKey ID", "secret", true),
			f("secret_key", "AccessKey secret", "secret", true),
			f("globe_templates", "International templates (JSON object)", "multiline", false),
		}},

		{"sms_qcloud", "sms", "Tencent Cloud SMS", []Field{
			f("secret_id", "SecretId", "secret", true),
			f("secret_key", "SecretKey", "secret", true),
			f("sms_app_id", "SMS SDK AppID", "text", true),
			f("region", "Region (optional)", "text", false),
		}},

		{"sms_bce", "sms", "Baidu Cloud SMS", []Field{
			f("access_key", "AccessKey ID", "secret", true),
			f("secret_key", "SecretAccessKey", "secret", true),
		}},

		{"sms_ucloud", "sms", "UCloud SMS", []Field{
			f("public_access_key", "Public key", "secret", true),
			f("private_access_key", "Private key", "secret", true),
			f("project_id", "Project ID", "text", true),
		}},

		{"sms_volc", "sms", "Volcengine SMS", []Field{
			f("access_key", "AccessKey ID", "secret", true),
			f("secret_key", "SecretAccessKey", "secret", true),
			f("sms_account", "SMS account", "text", true),
		}},
	}
}

// verificationDrivers 描述 CAPTCHA 提供程序的输入参数
func verificationDrivers() []Driver {
	return []Driver{
		{"turnstile", "captcha", "Cloudflare Turnstile", []Field{
			f("site_key", "Site key", "text", true),
			f("secret_key", "Secret key", "secret", true),
		}},

		{"geetest", "captcha", "GeeTest v4", []Field{
			f("captcha_id", "Captcha ID", "text", true),
			f("captcha_key", "Captcha key", "secret", true),
		}},
	}
}

// platformDrivers 描述委托的小程序平台输入
func platformDrivers() []Driver {
	return []Driver{
		{"wechat", "wechat", "WeChat third-party platform", []Field{
			f("component_app_id", "Component AppID", "text", true),
			f("component_secret", "Component secret", "secret", true),
			f("callback_token", "Callback token", "secret", true),
			f("encoding_aes_key", "EncodingAESKey", "secret", true),
		}},

		{"alipay", "alipay", "Alipay third-party platform", []Field{
			f("app_id", "ISV AppID", "text", true),
			f("private_key", "ISV private key (PEM)", "secret_multiline", true),
			f("public_key", "Alipay public key (PEM)", "multiline", true),
		}},
	}
}

// storageDrivers 描述本地和云头像存储输入
func storageDrivers() []Driver {
	return []Driver{
		{"local", "avatar", "Server storage", []Field{}},

		{"s3", "avatar", "Amazon S3 / S3-compatible", []Field{
			f("region", "Region", "text", true),
			f("bucket", "Bucket", "text", true),
			f("endpoint", "Custom HTTPS endpoint (optional)", "text", false),
			f("access_key", "Access key ID", "secret", true),
			f("secret_key", "Secret access key", "secret", true),
			f("session_token", "Session token (optional)", "secret", false),
			f("path_style", "Path-style requests", "boolean", false),
			{Key: "access", Label: "Download access", Type: "select", Required: true, Options: []string{"private", "public"}},
			f("public_base_url", "Public bucket / CDN URL", "text", false),
		}},

		{"cos", "avatar", "Tencent Cloud COS", []Field{
			f("region", "Region", "text", true),
			f("bucket", "Bucket (name-APPID)", "text", true),
			f("download_domain", "COS download HTTPS origin (private buckets)", "text", false),
			f("secret_id", "SecretId", "secret", true),
			f("secret_key", "SecretKey", "secret", true),
			f("session_token", "Session token (optional)", "secret", false),
			{Key: "access", Label: "Download access", Type: "select", Required: true, Options: []string{"private", "public"}},
			f("public_base_url", "Public bucket / CDN URL", "text", false),
		}},
	}
}
