package auth

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"github.com/nyaruka/phonenumbers"
)

// contactCodeLifetime 限制颁发的联系人验证代码的生命周期
const contactCodeLifetime = 10 * time.Minute

// CodeChallenge 存储一个具有特定用途的质询挑战
type CodeChallenge struct {
	// Identifier 标识接收代码的规范化联系人
	Identifier string `json:"identifier"`
	// Purpose 限制代码授权的操作
	Purpose string `json:"purpose"`
	// Hash 存储与质询标识符相关联的代码 MAC 值
	Hash string `json:"hash"`
	// Browser 将质询绑定到浏览器或原生摘要凭证
	Browser string `json:"browser"`
	// Audience 选择允许的身份验证受众
	Audience string `json:"audience"`
	// UserID 标识该账号的权限修订与质询相关联的账号
	UserID string `json:"user_id"`
	// Stamp 在创建质询时捕获账号权限修订
	Stamp string `json:"stamp"`
	// ClientID 记录发起审计归属的应用
	ClientID string `json:"client_id"`
	// snapshot 仅保留本次核验读取的原始记录，供提交时复核
	snapshot string
}

// NormaliseIdentifier 对验证过的电子邮件或国际电话号码标识符进行标准化处理
func NormaliseIdentifier(input string) (string, error) {
	input = strings.TrimSpace(input)

	if strings.Contains(input, "@") {
		input = strings.ToLower(input)
		address, err := mail.ParseAddress(input)

		if err != nil || address.Address != input || len(input) > 254 || strings.ContainsAny(input, "\r\n") {
			return "", apperrors.ErrEmailInvalid
		}

		return input, nil
	}

	if !strings.HasPrefix(input, "+") {
		return "", apperrors.ErrPhoneCountryCodeRequired
	}

	phone, err := phonenumbers.Parse(input, "")

	if err != nil || !phonenumbers.IsValidNumber(phone) {
		return "", apperrors.ErrPhoneInvalid
	}

	return phonenumbers.Format(phone, phonenumbers.E164), nil
}

// NormaliseLoginIdentifier 对用户名或验证后的联系人登录标识符进行标准化处理
func NormaliseLoginIdentifier(input string) (string, error) {
	value := strings.TrimSpace(input)

	if strings.Contains(value, "@") || strings.HasPrefix(value, "+") {
		return NormaliseIdentifier(value)
	}

	if !policy.ValidUsername(value) {
		return "", apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.normalise_login_identifier")
	}

	return strings.ToLower(value), nil
}

// CodePrincipal 在应用中识别一个已验证的平台账号
type CodePrincipal struct {
	// ClientID 标识已验证的原生应用
	ClientID string
	// SubjectHash 在该应用中识别已验证的平台主体
	SubjectHash string
}

// codeRateRule 指定一个验证码配额
type codeRateRule struct {
	kind, key string
	limit     int
	window    time.Duration
}

// SendCode 按源地址限流，为浏览器请求发送验证码
func SendCode(ctx context.Context, identifier, purpose, browser, audience, userID, ip string, source SourceApplication) (string, error) {
	return sendCode(ctx, identifier, purpose, browser, audience, userID, ip, source.ID,
		[]codeRateRule{{"code-ip", ip, 12, time.Hour}})
}

// SendNativeCode 为已验证的原生应用和主体发送绑定验证码
func SendNativeCode(ctx context.Context, identifier, binding, userID, ip string, principal CodePrincipal) (string, error) {
	if principal.ClientID == "" || len(principal.ClientID) > 128 || len(principal.SubjectHash) != 64 {
		return "", apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.send_native_code")
	}

	rules := []codeRateRule{
		{"code-native-principal", strings.Join([]string{principal.ClientID, principal.SubjectHash}, "\x00"), 12, time.Hour},
		{"code-native-application", principal.ClientID, 1200, time.Hour},
		{"code-native-ip", ip, 12000, time.Hour},
	}
	return sendCode(ctx, identifier, "mini_link", binding, "native", userID, ip, principal.ClientID, rules)
}

// sendCode 检查策略和限流，保存挑战并发送对应的验证码
func sendCode(ctx context.Context, identifier, purpose, browser, audience, userID, ip, clientID string, rules []codeRateRule) (string, error) {

	p, err := policy.Get(ctx)

	if err != nil {
		return "", err
	}

	if purpose == "register" || purpose == "contact" {
		if err = policy.CheckEmail(p, identifier); err != nil {
			return "", err
		}
	}

	if err := limitCodeDelivery(ctx, identifier, rules); err != nil {
		return "", err
	}

	id := security.Token()
	code := security.Code()
	stamp := ""

	if userID != "" {
		u, err := repository.ByID(ctx, userID)

		if err != nil {
			return "", err
		}

		stamp = AuthStamp(u)
	}

	// 将代码绑定到调用者、受众和当前账号版本
	hash, err := security.MAC(strings.Join([]string{id, code}, ":"))
	if err != nil {
		return "", err
	}
	challenge := CodeChallenge{
		Identifier: identifier, Purpose: purpose, Hash: hash, Browser: security.Digest(browser),
		Audience: audience, UserID: userID, Stamp: stamp, ClientID: clientID,
	}

	if err := cache.Put(ctx, "code", id, challenge, contactCodeLifetime); err != nil {
		return "", err
	}

	if err := events.DeliverCode(ctx, identifier, purpose, code, ip, clientID); err != nil {
		// 从缓存中原子取出一次性挑战，同一标识只能由一个请求继续处理
		if cleanupErr := cache.Take(ctx, "code", id, &challenge); cleanupErr != nil && !errors.Is(cleanupErr, apperrors.ErrRecordNotFound) {
			return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrCacheUnavailable, errors.Join(cleanupErr, err)), "authentication.code.cleanup")
		}

		return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrVerificationDeliveryUnavailable, err), "authentication.code.deliver")
	}

	return id, nil
}

// VerifyCode 验证一个质询，并可以选择性地使用它
func VerifyCode(ctx context.Context, id, code, purpose, browser, audience string, consume bool) (*CodeChallenge, error) {
	if len(id) > 128 || len(code) > 32 {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.verify_code")
	}

	var challenge CodeChallenge

	snapshot, err := cache.GetSnapshot(ctx, "code", id, &challenge)
	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.verify_code")
	}

	if challenge.Purpose != purpose || challenge.Audience != audience || !security.Equal(challenge.Browser, security.Digest(browser)) {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.verify_code")
	}

	hash, err := security.MAC(strings.Join([]string{id, code}, ":"))
	if err != nil {
		return nil, err
	}
	challenge.snapshot = snapshot
	valid := security.Equal(challenge.Hash, hash)

	if err := acceptCodeAttempt(ctx, id, &challenge, valid, consume); err != nil {
		return nil, err
	}

	return &challenge, nil
}
