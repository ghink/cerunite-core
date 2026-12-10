package connector

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
)

// initialiseSealing 为凭据密封测试安装固定的加密密钥
func initialiseSealing(t *testing.T) {
	t.Helper()
	if e := security.Init(base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")), 2); e != nil {
		t.Fatal(e)
	}
}

// TestStrictFieldsAndEncryptedCredentials 验证严格字段和加密的凭据
func TestStrictFieldsAndEncryptedCredentials(t *testing.T) {
	initialiseSealing(t)
	values := map[string]any{"host": "smtp.example.com", "port": float64(587), "from": "Accounts <a@example.com>", "tls": "starttls"}
	secrets := map[string]string{"password": "smtp-password-never-echo"}
	if e := Validate("smtp", values, secrets); e != nil {
		t.Fatal(e)
	}

	// 拒绝公共设置、小数端口和标头注入中的凭据
	values["password"] = "private"
	if Validate("smtp", values, secrets) == nil {
		t.Fatal("secret accepted in public config")
	}
	delete(values, "password")
	values["port"] = 587.1
	if Validate("smtp", values, secrets) == nil {
		t.Fatal("fractional port")
	}
	values["port"] = float64(587)
	values["from"] = "a@example.com\r\nBcc: victim@example.com"
	if Validate("smtp", values, secrets) == nil {
		t.Fatal("SMTP injection")
	}

	// 签署凭据并确认它既不会静态存在，也不会在公共视野中出现
	values["from"] = "a@example.com"
	r := Record{ID: security.UID(), Kind: "smtp", Configuration: values}
	if e := r.Seal(secrets); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(r.SealedSecrets, secrets["password"]) {
		t.Fatal("plaintext secret at rest")
	}
	public, e := r.Public()
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(public)
	text := string(raw)
	if strings.Contains(text, secrets["password"]) || strings.Contains(text, "sealed_secrets") || !strings.Contains(text, "configured_secrets") {
		t.Fatal("secret leaked in read")
	}

	// 确认密文已绑定到其连接器
	r.ID = security.UID()
	if _, e = r.Secrets(); e == nil {
		t.Fatal("ciphertext accepted for a different connector")
	}
}

// TestSMTPClientNameIsAnOptionalHostName 验证 EHLO 覆盖选项是否仅接受 DNS 主机名
func TestSMTPClientNameIsAnOptionalHostName(t *testing.T) {
	values := map[string]any{"host": "smtp.example.com", "port": float64(587), "from": "a@example.com", "tls": "starttls"}
	if e := Validate("smtp", values, map[string]string{}); e != nil {
		t.Fatal(e)
	}

	for _, name := range []string{"mail.example.com", "relay-1", "MX.Example.NET"} {
		values["client_name"] = name
		if e := Validate("smtp", values, map[string]string{}); e != nil {
			t.Fatal(name, e)
		}
	}
	for _, name := range []string{"mail example.com", "-mail.example.com", "mail..example.com", "[192.0.2.1]", "mail.example.com:25", "邮件.example.com"} {
		values["client_name"] = name
		if e := Validate("smtp", values, map[string]string{}); !errors.Is(e, apperrors.ErrConnectorInvalid) {
			t.Fatal("invalid EHLO host name accepted", name)
		}
	}
}

// TestStorageValidationAndNoUnknownFields 验证存储有效性，确保没有未知字段
func TestStorageValidationAndNoUnknownFields(t *testing.T) {
	values := map[string]any{
		"region": "ap-shanghai", "bucket": "avatar-bucket-1250000000", "access": "private", "download_domain": "https://images.example.com",
	}
	secrets := map[string]string{"secret_id": "id", "secret_key": "secret"}
	if e := Validate("cos", values, secrets); e != nil {
		t.Fatal(e)
	}
	domains := []string{
		"http://images.example.com", "https://u:p@images.example.com", "https://images.example.com/path",
		"https://images.example.com/?token=secret",
	}
	for _, bad := range domains {
		values["download_domain"] = bad
		if Validate("cos", values, secrets) == nil {
			t.Fatalf("bad domain accepted: %s", bad)
		}
	}

	values["download_domain"] = "https://images.example.com"
	values["bucket"] = "../../private"
	if Validate("cos", values, secrets) == nil {
		t.Fatal("invalid bucket")
	}
	if Validate("local", map[string]any{"directory": "/etc"}, map[string]string{}) == nil {
		t.Fatal("administrator-controlled filesystem root")
	}
	webhook := map[string]any{"endpoint": "https://events.example.com", "events": []any{"auth.login"}}
	if Validate("webhook", webhook, map[string]string{"signing_secret": "short"}) == nil {
		t.Fatal("weak signing secret")
	}
}

// cloudSMSFixture 描述一个具有有效设置和凭据的云短信驱动程序
type cloudSMSFixture struct {
	kind    string
	values  map[string]any
	secrets map[string]string
}

// cloudSMSFixtures 列出每个云短信驱动器的有效设置
func cloudSMSFixtures() []cloudSMSFixture {
	pair := map[string]string{"access_key": "private-id", "secret_key": "private-secret"}
	return []cloudSMSFixture{
		{"sms_aliyun", map[string]any{"globe_templates": `{"global":"Your code is ${code}"}`}, maps.Clone(pair)},
		{"sms_qcloud", map[string]any{"sms_app_id": "12345", "region": "ap-nanjing"},
			map[string]string{"secret_id": "private-id", "secret_key": "private-secret"}},
		{"sms_bce", map[string]any{}, maps.Clone(pair)},
		{"sms_ucloud", map[string]any{"project_id": "project"},
			map[string]string{"public_access_key": "private-id", "private_access_key": "private-secret"}},
		{"sms_volc", map[string]any{"sms_account": "account"}, maps.Clone(pair)},
	}
}

// TestCloudSMSCredentialsStayPrivate 验证云短信凭据是否保持私密
func TestCloudSMSCredentialsStayPrivate(t *testing.T) {
	initialiseSealing(t)
	for _, fixture := range cloudSMSFixtures() {
		t.Run(fixture.kind, func(t *testing.T) { checkCloudSMSFixture(t, fixture) })
	}

	if Validate("sms_aliyun", map[string]any{"globe_templates": "null"}, map[string]string{"access_key": "id", "secret_key": "secret"}) == nil {
		t.Fatal("invalid global templates accepted")
	}
}

// checkCloudSMSFixture 验证某个驱动程序是否保持凭据密封，并拒绝自定义端点
func checkCloudSMSFixture(t *testing.T, fixture cloudSMSFixture) {
	if e := Validate(fixture.kind, fixture.values, fixture.secrets); e != nil {
		t.Fatal(e)
	}
	d, _ := DriverFor(fixture.kind)
	if d.Capability != "sms" {
		t.Fatal(d)
	}

	// 签署凭据并查看公开信息
	r := Record{ID: security.UID(), Kind: fixture.kind, Capability: "sms", Configuration: fixture.values}
	if e := r.Seal(fixture.secrets); e != nil {
		t.Fatal(e)
	}
	public, e := r.Public()
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(public)
	text := string(raw)
	if strings.Contains(text, "private-id") || strings.Contains(text, "private-secret") || len(public.ConfiguredSecrets) != len(fixture.secrets) {
		t.Fatal("SMS credentials leaked or missing")
	}

	// 拒绝作为公共设置的凭据和端点
	for key := range fixture.secrets {
		fixture.values[key] = "private"
		if Validate(fixture.kind, fixture.values, fixture.secrets) == nil {
			t.Fatal("secret accepted in public settings")
		}
		delete(fixture.values, key)
	}
	fixture.values["endpoint"] = "https://arbitrary.test"
	if Validate(fixture.kind, fixture.values, fixture.secrets) == nil {
		t.Fatal("custom cloud endpoint accepted")
	}
}

// TestConnectorLiteralAddressesHonourDeliveryPolicy 在保存之前拒绝被阻止的直译目的地
func TestConnectorLiteralAddressesHonourDeliveryPolicy(t *testing.T) {
	for _, host := range []string{"169.254.169.254", "192.168.1.10", "0.0.0.0"} {
		if ValidURL(data.StrConcat("https://", host, "/notify")) {
			t.Fatal("blocked literal address accepted", host)
		}
		if Validate("smtp", map[string]any{"host": host, "port": 587, "from": "a@example.com", "tls": "starttls"}, map[string]string{}) == nil {
			t.Fatal("blocked SMTP address accepted", host)
		}
	}
	if !ValidURL("https://8.8.8.8/notify") {
		t.Fatal("public literal address rejected")
	}
}

// webhookSettings 使用给定的订阅信息构建有效的 Webhook 设置
func webhookSettings(events ...any) (map[string]any, map[string]string) {
	return map[string]any{"endpoint": "https://events.example.com/hook", "events": events},
		map[string]string{"signing_secret": "0123456789abcdef0123456789abcdef"}
}

// TestWebhookSubscriptionsFollowTheEventCatalogue 验证名称是否未知，并拒绝使用通配符模式
func TestWebhookSubscriptionsFollowTheEventCatalogue(t *testing.T) {
	accepted := append([]any{AllEvents}, "auth.login", "account.password_change", "identity.mini_login", "management.token_issued")
	values, secrets := webhookSettings(accepted...)
	if err := Validate("webhook", values, secrets); err != nil {
		t.Fatal(err)
	}
	for _, name := range EventCatalogue() {
		if !ValidEvent(name) {
			t.Fatal("catalogued event rejected", name)
		}
	}

	// 拒绝前缀通配符、拼写错误、仅失败事件以及格式不正确的名称
	rejected := []string{
		// cspell:disable-next-line
		"auth.*", "account.pasword_change", "oidc.rejected", "auth.rejected", "webhook.test", "AUTH.LOGIN", " auth.login",
		"auth.login\n", "**", "", "auth.", strings.Repeat("a", 200),
	}
	for _, name := range rejected {
		values, secrets = webhookSettings("auth.login", name)
		err := Validate("webhook", values, secrets)
		var detail *apperrors.RejectedValueError
		if !errors.Is(err, apperrors.ErrWebhookEventUnsupported) || !errors.As(err, &detail) {
			t.Fatalf("subscription %q was not rejected as unsupported: %v", name, err)
		}
		if detail.Field != "events" || len(name) <= 80 && strings.TrimSpace(name) == name && detail.Value != name {
			t.Fatalf("rejection of %q identifies %q in %q", name, detail.Value, detail.Field)
		}
	}

	// 保持结构故障与目录故障的区分
	for _, events := range [][]any{{}, {7}, {nil}} {
		values, secrets = webhookSettings(events...)
		err := Validate("webhook", values, secrets)
		if !errors.Is(err, apperrors.ErrConnectorInvalid) || errors.Is(err, apperrors.ErrWebhookEventUnsupported) {
			t.Fatalf("malformed subscription %v reported as %v", events, err)
		}
	}
}

// TestWebhookDriverPublishesTheEventCatalogue 检查模式是否提供了通配符，并且每次事件都进行验证
func TestWebhookDriverPublishesTheEventCatalogue(t *testing.T) {
	driver, _ := DriverFor("webhook")
	var options []string
	for _, field := range driver.Fields {
		if field.Key == "events" {
			options = field.Options
		}
	}

	catalogue := EventCatalogue()
	if len(options) != len(catalogue)+1 || options[0] != AllEvents || !slices.Equal(options[1:], catalogue) {
		t.Fatal("webhook schema does not publish the event catalogue")
	}
	if !slices.IsSorted(catalogue) || len(slices.Compact(slices.Clone(catalogue))) != len(catalogue) {
		t.Fatal("event catalogue is unsorted or repeats a name")
	}
}

// TestCataloguePublishesDefaultsBoundsAndTransmittedCredentials 验证编辑器所需的提示是否来自数据库模式
func TestCataloguePublishesDefaultsBoundsAndTransmittedCredentials(t *testing.T) {
	fields := map[string]Field{}
	for _, driver := range Catalogue() {
		for _, field := range driver.Fields {
			fields[strings.Join([]string{driver.Kind, field.Key}, ".")] = field
		}
	}

	// 网络端口会携带其初始值和被接受的范围
	port := fields["smtp.port"]
	if port.Default != 587 || port.Minimum == nil || *port.Minimum != 1 || port.Maximum == nil || *port.Maximum != 65535 {
		t.Fatal("mail port does not publish its default and range", port)
	}

	// 目标设置以及发送到它们的凭据在两侧都有标记
	if !fields["smtp.host"].Destination || !fields["smtp.password"].Transmitted || fields["smtp.username"].Transmitted {
		t.Fatal("mail destination or transmitted credential is not marked")
	}
	if !fields["s3.endpoint"].Destination || !fields["s3.access_key"].Transmitted || fields["s3.secret_key"].Transmitted {
		t.Fatal("storage destination or transmitted credential is not marked")
	}

	// 默认订阅仅包含已编目的事件
	selected, _ := fields["webhook.events"].Default.([]string)
	if len(selected) == 0 {
		t.Fatal("webhook subscription has no default")
	}
	for _, name := range selected {
		if !slices.Contains(EventCatalogue(), name) {
			t.Fatal("default subscription names an uncatalogued event", name)
		}
	}
}

// noticeEvent 在安全通知会员列表中，与某个引用的事件名称匹配
var noticeEvent = regexp.MustCompile(`\('([a-z]+\.[a-z0-9_]+)'\)`)

// TestEventCatalogueCoversSecurityNoticeEvents 检查每个触发通知的事件，这些事件也可以被订阅
func TestEventCatalogueCoversSecurityNoticeEvents(t *testing.T) {
	directory := filepath.Join("..", "..", "infra", "database", "migrations")
	files, err := filepath.Glob(filepath.Join(directory, "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatal("migrations are not readable", err)
	}
	checked := 0

	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for statement := range strings.SplitSeq(string(raw), ";") {
			if !strings.Contains(statement, "INSERT INTO security_notice_events") {
				continue
			}
			for _, match := range noticeEvent.FindAllStringSubmatch(statement, -1) {
				checked++
				if !ValidEvent(match[1]) {
					t.Errorf("security notice event %q from %s is not catalogued", match[1], filepath.Base(path))
				}
			}
		}
	}
	if checked < 20 {
		t.Fatal("security notice membership was not found in the migrations", checked)
	}
}
