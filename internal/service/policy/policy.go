// Package policy 持有实例级消费者身份设置，不包括角色或租户信息
package policy

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"github.com/nyaruka/phonenumbers"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

const (
	// LoginPassword 表示登录页优先显示密码表单
	LoginPassword = "password"
	// LoginCode 表示登录页优先显示验证码表单
	LoginCode = "code"
)

// Settings 包含实例身份和密码设置
type Settings struct {
	// MessagePriority 为没有显式路由的消息选择发送方
	MessagePriority model.MessagePriority `json:"message_priority"`
	// MessageRoutes 根据身份验证目的分配消息发送方
	MessageRoutes model.MessageRoutes `json:"message_routes"`
	// ClientIDMetadataEnabled 允许由 HTTPS 元数据文档标识的应用程序
	ClientIDMetadataEnabled bool `json:"client_id_metadata_enabled"`
	// DeviceAuthorisationEnabled 允许 OAuth 设备授权
	DeviceAuthorisationEnabled bool `json:"device_authorization_enabled"`
	// SecurityNotificationsSMS 通过短信启用账号安全通知
	SecurityNotificationsSMS bool `json:"security_notifications_sms"`
	// SMSTemplates 将语言和消息目的映射到短信模板
	SMSTemplates map[string]map[string]model.SMSTemplate `json:"sms_templates"`
	// DefaultLocale 选择用于身份消息的回退语言
	DefaultLocale string `json:"default_locale"`
	// CodeMailTemplates 将本地化设置映射到验证码电子邮件模板
	CodeMailTemplates map[string]model.MailTemplate `json:"code_mail_templates"`
	// BrandNameI18n 包含品牌名称的译者自编译文
	BrandNameI18n content.Text `json:"brand_name_i18n"`
	// BrandTaglineI18n 包含品牌标语的译者翻译
	BrandTaglineI18n content.Text `json:"brand_tagline_i18n"`
	// SecurityNotifications 启用账号安全通知
	SecurityNotifications bool `json:"security_notifications"`
	// MinLength 设置最小密码长度，要求密码由 Unicode 字符组成
	MinLength int `json:"min_length"`
	// MinClasses 设置密码字符类的最小数量
	MinClasses int `json:"min_classes"`
	// RejectRepeated 拒绝重复的密码字符，并分割字符串
	RejectRepeated bool `json:"reject_repeated"`
	// RejectUserInfo 拒绝包含账号标识符的密码
	RejectUserInfo bool `json:"reject_user_info"`
	// BreachCheck 将密码与配置好的安全漏洞检测服务进行比对验证
	BreachCheck bool `json:"breach_check"`
	// BlockWords 列出密码中禁止使用的词汇
	BlockWords []string `json:"block_words"`
	// PasswordMaxAgeDays 在更换密码之前，需要限制密码使用期限
	PasswordMaxAgeDays int `json:"password_max_age_days"`
	// LockoutAttempts 设置标识符和账号因素锁定失败的尝试阈值
	LockoutAttempts int `json:"lockout_attempts"`
	// LockoutWindowMinutes 设置用于计算失败登录尝试的间隔
	LockoutWindowMinutes int `json:"lockout_window_minutes"`
	// LockoutMinutes 设置标识符和账号因素锁定时长
	LockoutMinutes int `json:"lockout_minutes"`
	// AllowedEmailDomains 当列表不为空时，限制账号电子邮件域名
	AllowedEmailDomains []string `json:"allowed_email_domains"`
	// BlockedEmailDomains 拒绝列出的账号电子邮件域名
	BlockedEmailDomains []string `json:"blocked_email_domains"`
	// LoginPreference 决定有验证码渠道时登录页首先展示的方式
	LoginPreference string `json:"login_preference"`
	// Registration 允许新消费者账号注册
	Registration bool `json:"registration"`
	// AccountSessionMinutes 设置新生成的账号浏览器会话的生命周期
	AccountSessionMinutes int `json:"account_session_minutes"`
	// AdminSessionMinutes 设置新颁发的管理员浏览器会话的寿命
	AdminSessionMinutes int `json:"admin_session_minutes"`
	// RetentionBatch 在计划的清理过程中，限制每条语句删除的行数
	RetentionBatch int `json:"retention_batch"`
	// BrandLogoURL 定位主要品牌标志
	BrandLogoURL string `json:"brand_logo_url"`
	// BrandLogoLightURL 定位品牌标志的浅色版本
	BrandLogoLightURL string `json:"brand_logo_light_url"`
	// BrandFaviconURL 定位该品牌的浏览器图标
	BrandFaviconURL string `json:"brand_favicon_url"`
	// BrandTagline 包含默认运营商撰写的品牌标语
	BrandTagline string `json:"brand_tagline"`
	// BrandName 包含默认运营商创建的品牌名称
	BrandName string `json:"brand_name"`
	// TermsURL 定位服务条款
	TermsURL string `json:"terms_url"`
	// PrivacyURL 定位操作员隐私通知
	PrivacyURL string `json:"privacy_url"`
}

// DefaultCodeMailBody 为未单独编写纯文本的验证码邮件提供可独立阅读的正文
func DefaultCodeMailBody(locale string) string {
	return i18n.Text(locale, "你的 {{brand}} 验证码是：{{code}}。有效期 {{minutes}} 分钟。若非本人操作，请忽略。",
		"Your {{brand}} {{purpose}} code is {{code}}. It expires in {{minutes}} minutes. If you did not request this, ignore this message.")
}

// Defaults 返回默认的身份设置
func Defaults() Settings {
	return Settings{
		MessageRoutes:   model.MessageRoutes{Email: map[string]string{}, SMS: map[string]string{}},
		MessagePriority: model.MessagePriority{Email: []string{}, SMS: []string{}},
		SMSTemplates:    DefaultSMSTemplates(),
		CodeMailTemplates: map[string]model.MailTemplate{
			"zh-CN": {
				Subject: "{{brand}} 验证码",
				Body:    DefaultCodeMailBody("zh-CN"),
			},
			"en": {
				Subject: "{{brand}} verification code",
				Body:    DefaultCodeMailBody("en"),
			},
		},

		DefaultLocale:         "zh-CN",
		MinLength:             12,
		RejectRepeated:        true,
		RejectUserInfo:        true,
		BlockWords:            []string{},
		LockoutAttempts:       10,
		LockoutWindowMinutes:  15,
		LockoutMinutes:        15,
		AllowedEmailDomains:   []string{},
		BlockedEmailDomains:   []string{},
		LoginPreference:       LoginPassword,
		Registration:          true,
		AccountSessionMinutes: 30 * 24 * 60,
		AdminSessionMinutes:   2 * 60,
		RetentionBatch:        5000,
		BrandName:             "Cerunite 壹枢",
	}
}

// SaveIdentity 在同一事务中保存实例设置，并使开关切换前签发的协议授权失效
func SaveIdentity(tx *xorm.Session, settings Settings) error {
	raw, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	const save = `INSERT INTO instance_settings(key,value,revision) VALUES('identity',?::jsonb,1)
		ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,revision=instance_settings.revision+1,updated_at=now()`
	if _, err := tx.Exec(save, string(raw)); err != nil {
		return err
	}
	return updateGrantPolicies(tx, settings.DeviceAuthorisationEnabled, settings.ClientIDMetadataEnabled)
}

// updateGrantPolicies 仅在对应开关发生变化时推进版本，关闭后重新开启也会使旧授权失效
func updateGrantPolicies(tx *xorm.Session, device, metadata bool) error {
	if _, err := tx.Table("oidc_device_policy").Where("id=1 AND enabled<>?", device).
		Incr("version").Update(map[string]any{"enabled": device}); err != nil {
		return err
	}
	_, err := tx.Table("oidc_metadata_policy").Where("id=1 AND enabled<>?", metadata).
		Incr("version").Update(map[string]any{"enabled": metadata})
	return err
}

// Get 加载当前的身份设置或重用请求的不变快照
func Get(ctx context.Context) (Settings, error) {
	return GetWithEngine(ctx, database.ForContext(ctx))
}

// GetWithEngine 使用提供的数据库加载身份策略，并请求快照
func GetWithEngine(ctx context.Context, engine *xorm.Engine) (Settings, error) {
	if snapshot, ok := ctx.Value(requestSnapshotKey{}).(*requestSnapshot); ok {
		snapshot.once.Do(func() { snapshot.settings, snapshot.err = readSettings(ctx, engine) })
		return cloneSettings(snapshot.settings), snapshot.err
	}
	return readSettings(ctx, engine)
}

// readSettings 当调用者没有拥有事务时，通过会话加载策略
func readSettings(ctx context.Context, engine *xorm.Engine) (Settings, error) {
	if engine == nil {
		return Defaults(), apperrors.ErrPolicyUnavailable
	}

	tx := engine.NewSession().Context(ctx)
	defer tx.Close()
	return GetIn(ctx, tx)
}

// GetIn 通过调用者的数据库会话加载身份设置
func GetIn(ctx context.Context, tx *xorm.Session) (Settings, error) {
	p, _, err := ReadRevision(tx.Context(ctx))
	return p, err
}

// ReadRevision 通过现有的会话加载有效的身份设置及其版本
func ReadRevision(tx *xorm.Session) (Settings, int64, error) {
	p := Defaults()
	var row struct {
		Value    string
		Revision int64
	}
	found, err := tx.Table("instance_settings").Cols("value", "revision").Where("key=?", "identity").Get(&row)

	if err != nil {
		return p, 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPolicyUnavailable, err), "policy.read")
	}

	if !found {
		return p, 0, nil
	}

	p.CodeMailTemplates = nil
	p.SMSTemplates = nil
	err = json.Unmarshal([]byte(row.Value), &p)
	return p, row.Revision, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPolicyUnavailable, err), "policy.decode")
}

// BrowserSessionLifetime 返回为请求的浏览器受众验证后的生命周期
func (p *Settings) BrowserSessionLifetime(administrator bool) (time.Duration, error) {
	field, minutes, maximum := "account_session_minutes", p.AccountSessionMinutes, 90*24*60
	if administrator {
		field, minutes, maximum = "admin_session_minutes", p.AdminSessionMinutes, 24*60
	}
	if minutes < 1 || minutes > maximum {
		return 0, apperrors.WithFieldRange(apperrors.ErrFieldNumberRange, field, 1, maximum)
	}
	return time.Duration(minutes) * time.Minute, nil
}

// ValidateRetentionBatch 在维护操作或设置更新之前，检查行限制
func (p *Settings) ValidateRetentionBatch() error {
	if p.RetentionBatch < 100 || p.RetentionBatch > 100000 {
		return apperrors.WithFieldRange(apperrors.ErrFieldNumberRange, "retention_batch", 100, 100000)
	}
	return nil
}

var usernamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// ValidUsername 检查登录用户名格式是否正确
func ValidUsername(value string) bool { return usernamePattern.MatchString(value) }

// LockedRevision 读取身份策略并保留其版本，直到事务完成
func LockedRevision(tx *xorm.Session) (Settings, int64, error) {
	if err := database.LockSharedIdentityPolicy(tx); err != nil {
		return Settings{}, 0, apperrors.WithContext(apperrors.WithCause(apperrors.ErrPolicyUnavailable, err), "policy.lock")
	}
	return ReadRevision(tx)
}

// CheckContactAdmission 验证由书写事务持有的策略下已验证的联系人
func CheckContactAdmission(tx *xorm.Session, identifier string, publicRegistration bool) error {
	return checkContactAdmission(tx, identifier, publicRegistration, nil)
}

// checkContactAdmission 在一个策略锁定下，验证与联系人相关的可选密码版本
func checkContactAdmission(tx *xorm.Session, identifier string, publicRegistration bool, password *PasswordWrite) error {
	current, revision, err := LockedRevision(tx)
	if err != nil {
		return err
	}
	if publicRegistration && !current.Registration {
		return apperrors.ErrRegistrationUnavailable
	}
	if err := CheckEmail(current, identifier); err != nil {
		return err
	}
	if password != nil && password.revision != revision {
		return apperrors.ErrSettingsChanged
	}
	return nil
}

// CheckEmail 检查允许的电子邮件域名
func CheckEmail(p Settings, email string) error {
	parts := strings.Split(strings.ToLower(email), "@")

	if len(parts) != 2 {
		return nil
	}

	domain := parts[1]

	if slices.Contains(p.BlockedEmailDomains, domain) || len(p.AllowedEmailDomains) > 0 && !slices.Contains(p.AllowedEmailDomains, domain) {
		return apperrors.ErrEmailDomainBlocked
	}

	return nil
}

// validatePassword 将提供的密码设置应用于候选者和账号
func validatePassword(ctx context.Context, p Settings, password string, u *model.User) error {
	if !utf8.ValidString(password) || utf8.RuneCountInString(password) < p.MinLength || len(password) > 128 {
		return &apperrors.PasswordLengthError{MinimumCharacters: p.MinLength, MaximumBytes: 128}
	}

	if err := checkPasswordClasses(password, p.MinClasses); err != nil {
		return err
	}

	lower := strings.ToLower(password)

	if err := checkRepeatedPassword(lower, p.RejectRepeated); err != nil {
		return err
	}
	// 在可选的违规查找之前，检查配置好的单词和账号标识符
	for _, word := range p.BlockWords {
		if word != "" && strings.Contains(lower, strings.ToLower(word)) {
			return apperrors.ErrPasswordBlockedWord
		}
	}

	if p.RejectUserInfo && u != nil {
		if err := checkPasswordUserInfo(lower, u); err != nil {
			return err
		}
	}

	if p.BreachCheck {
		return checkBreach(ctx, password)
	}

	return nil
}

// checkPasswordClasses 验证所需的字符多样性
func checkPasswordClasses(password string, minimum int) error {
	classes := make([]bool, 4)

	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			classes[0] = true
		case unicode.IsLower(r):
			classes[1] = true
		case unicode.IsDigit(r):
			classes[2] = true
		default:
			classes[3] = true
		}
	}

	count := 0

	// 统计实际出现的字符类别数，再与策略要求的最低种类数比较
	for _, v := range classes {
		if v {
			count++
		}
	}

	if count < minimum {
		return apperrors.ErrPasswordClasses
	}

	return nil
}

// checkRepeatedPassword 拒绝重复字符和片段
func checkRepeatedPassword(lower string, reject bool) error {
	if reject {
		runes := []rune(lower)
		repeat := true

		for i := 1; i < len(runes); i++ {
			if runes[i] != runes[0] {
				repeat = false
				break
			}
		}

		for size := 1; size <= len(runes)/3 && !repeat; size++ {
			// 只有能整除总长度的片段才可能重复覆盖整个密码，按候选长度逐段检查
			if len(runes)%size == 0 {
				repeat = true

				for i := size; i < len(runes); i++ {
					if runes[i] != runes[i%size] {
						repeat = false
						break
					}
				}

				if repeat {
					break
				}
			}
		}

		if repeat {
			return apperrors.ErrPasswordRepeated
		}
	}

	return nil
}

// checkBreach 将密码与已知的泄露记录进行比对
func checkBreach(ctx context.Context, password string) error {
	enabled, err := connector.Enabled(ctx, "breach")

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPasswordBreachUnavailable, err), "policy.breach.connector")
	}

	if !enabled {
		return apperrors.ErrPasswordBreachUnavailable
	}

	// 在比较返回的后缀之前，先查询填充的哈希前缀端点
	sum := sha1.Sum([]byte(password))
	hash := strings.ToUpper(hex.EncodeToString(sum[:]))
	req, err := http.NewRequestWithContext(ctx, "GET", data.StrConcat("https://api.pwnedpasswords.com/range/", hash[:5]), nil)

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPasswordBreachUnavailable, err), "policy.breach")
	}

	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "Cerunite-password-policy")
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPasswordBreachUnavailable, err), "policy.breach.request")
	}

	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return apperrors.ErrPasswordBreachUnavailable
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))

	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPasswordBreachUnavailable, err), "policy.breach")
	}

	if len(raw) > 2<<20 {
		return apperrors.ErrPasswordBreachUnavailable
	}

	return checkBreachRange(raw, hash[5:])
}

var breachSuffix = regexp.MustCompile(`^[0-9A-Fa-f]{35}$`)

// checkBreachRange 验证每一段哈希记录，并检查其出现的频率
func checkBreachRange(raw []byte, wanted string) error {
	matched := false
	for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		suffix, count, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
		n, err := strconv.ParseUint(count, 10, 64)
		if !ok || !breachSuffix.MatchString(suffix) || err != nil {
			return apperrors.WithContext(apperrors.ErrPasswordBreachUnavailable, "policy.breach.response")
		}
		if n > 0 && strings.EqualFold(suffix, wanted) {
			matched = true
		}
	}
	if matched {
		return apperrors.ErrPasswordBreached
	}
	return nil
}

// PasswordExpired 验证用户是否必须更换原始密码
func PasswordExpired(p Settings, u *model.User) bool {
	return u.MustChangePassword || p.PasswordMaxAgeDays > 0 && !u.PasswordChangedAt.IsZero() &&
		time.Since(u.PasswordChangedAt) >= time.Duration(p.PasswordMaxAgeDays)*24*time.Hour
}

// checkPasswordUserInfo 拒绝包含足够长账号标识符的密码
func checkPasswordUserInfo(lower string, u *model.User) error {
	for _, value := range userInfoFragments(u) {
		if utf8.RuneCountInString(value) >= 4 && strings.Contains(lower, strings.ToLower(value)) {
			return apperrors.ErrPasswordUserInfo
		}
	}
	return nil
}

// userInfoFragments 标识需要避免的已识别个人数据
func userInfoFragments(u *model.User) []string {
	values := []string{u.DisplayName}

	if u.Username != nil {
		values = append(values, *u.Username)
	}

	if u.Email != nil {
		values = append(values, strings.Split(*u.Email, "@")[0])
	}

	if u.Phone != nil {
		values = append(values, strings.TrimPrefix(*u.Phone, "+"))
		if phone, err := phonenumbers.Parse(*u.Phone, ""); err == nil {
			values = append(values, phonenumbers.GetNationalSignificantNumber(phone))
		}
	}
	return values
}
