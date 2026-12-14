package auth

import (
	"context"
	"encoding/base64"
	stdjson "encoding/json"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// WebUser 为 WebAuthn 适配一个账号及其凭据
type WebUser struct {
	// User 包含用于 WebAuthn 验证的所选账号
	User *model.User
	// Credentials 包含属于该账号的解析后的凭据
	Credentials []webauthn.Credential
	// Rows 将编码的凭据标识符映射到其存储的快照
	Rows map[string]string
}

// WebAuthnID 返回 WebAuthn 的公共账号标识符
func (u *WebUser) WebAuthnID() []byte { return []byte(u.User.UID) }

// WebAuthnName 返回 WebAuthn 的账号登录名
func (u *WebUser) WebAuthnName() string { return u.User.UID }

// WebAuthnDisplayName 返回 WebAuthn 的账号显示名称
func (u *WebUser) WebAuthnDisplayName() string { return u.User.DisplayName }

// WebAuthnCredentials 返回账号的 WebAuthn 凭据
func (u *WebUser) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// passkeyChallenge 存储与浏览器相关的通行密钥质询状态
type passkeyChallenge struct {
	Session   webauthn.SessionData `json:"session"`
	Browser   string               `json:"browser"`
	Audience  string               `json:"audience"`
	Origin    string               `json:"origin"`
	UserID    string               `json:"user_id"`
	SessionID string               `json:"session_id"`
	Kind      string               `json:"kind"`
}

// WebAuthn 创建已配置的 WebAuthn 服务
func WebAuthn(ctx context.Context) (*webauthn.WebAuthn, error) {
	cfg := config.Get()
	p, err := policy.Get(ctx)

	if err != nil {
		return nil, err
	}

	return webauthn.New(
		&webauthn.Config{
			RPID:          cfg.Security.RPID,
			RPDisplayName: p.BrandName,
			RPOrigins:     []string{cfg.URLs.Account},
			AuthenticatorSelection: protocol.AuthenticatorSelection{
				UserVerification: protocol.VerificationRequired,
				ResidentKey:      protocol.ResidentKeyRequirementRequired,
			},
		},
	)
}

// LoadWebUser 加载用于 WebAuthn 验证的账号凭据
func LoadWebUser(ctx context.Context, u *model.User) (*WebUser, error) {
	rows := []model.Credential{}

	if err := database.ForContext(ctx).Context(ctx).Where("user_id = ?", u.ID).Find(&rows); err != nil {
		return nil, err
	}

	result := &WebUser{User: u, Credentials: make([]webauthn.Credential, 0, len(rows)), Rows: make(map[string]string)}

	for _, row := range rows {
		var credential webauthn.Credential

		if err := json.Unmarshal([]byte(row.Data), &credential); err != nil {
			return nil, err
		}

		result.Credentials = append(result.Credentials, credential)
		result.Rows[row.ID] = row.Data
	}

	return result, nil
}

// BeginPasskeyLogin 为浏览器登录创建一个可发现的通行密钥质询
func BeginPasskeyLogin(ctx context.Context, request BrowserAuthentication) (any, string, error) {
	wa, pending, err := preparePasskeyChallenge(ctx, request, "login")
	if err != nil {
		return nil, "", err
	}
	assertion, data, err := wa.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired), webauthn.WithLoginOrigin(pending.Origin),
	)
	if err != nil {
		return nil, "", err
	}
	id, err := storePasskeyChallenge(ctx, pending, data)
	return assertion.Response, id, err
}

// BeginPasskeyAssertionFor 为当前账号的通行密钥创建一个单独的质询
func BeginPasskeyAssertionFor(ctx context.Context, request BrowserAuthentication) (any, string, error) {
	session, user := CurrentBrowserAuthority(ctx)
	if session == nil || user == nil || session.UserID != user.ID {
		return nil, "", apperrors.ErrAuthenticationRequired
	}

	// 将本次会话与浏览器绑定到提权挑战，再用该用户已登记的凭据生成验证选项
	wa, pending, err := preparePasskeyChallenge(ctx, request, "elevation")
	if err != nil {
		return nil, "", err
	}
	actor, err := LoadWebUser(ctx, user)
	if err != nil {
		return nil, "", err
	}
	if len(actor.Credentials) == 0 {
		return nil, "", apperrors.ErrPasskeyReauthenticationRequired
	}

	assertion, data, err := wa.BeginLogin(
		actor, webauthn.WithUserVerification(protocol.VerificationRequired), webauthn.WithLoginOrigin(pending.Origin),
	)
	if err != nil {
		return nil, "", err
	}
	pending.UserID, pending.SessionID = user.ID, session.ID
	id, err := storePasskeyChallenge(ctx, pending, data)
	return assertion.Response, id, err
}

// BeginAccountPasskey 将已验证的浏览器和账号权限与通行密钥质询绑定
func BeginAccountPasskey(ctx context.Context, request BrowserAuthentication, session *model.Session, user *model.User) (any, string, error) {
	if session == nil || user == nil || session.UserID != user.ID {
		return nil, "", apperrors.ErrAuthenticationRequired
	}
	wa, pending, err := preparePasskeyChallenge(ctx, request, "register")
	if err != nil {
		return nil, "", err
	}
	options, data, err := beginPasskeyRegistration(ctx, wa, user, pending.Origin)
	if err != nil {
		return nil, "", err
	}
	pending.UserID, pending.SessionID = user.ID, session.ID

	// 保存通行密钥挑战和授权绑定，完成步骤须与这次发起的请求匹配
	id, err := storePasskeyChallenge(ctx, pending, data)
	return options, id, err
}

// preparePasskeyChallenge 应用通用配额，并绑定浏览器和源服务器
func preparePasskeyChallenge(ctx context.Context, request BrowserAuthentication, kind string) (*webauthn.WebAuthn, passkeyChallenge, error) {
	if allowed, err := cache.Allow(ctx, "passkey-ip", request.Address, 40, 5*time.Minute); err != nil {
		return nil, passkeyChallenge{}, err
	} else if !allowed {
		return nil, passkeyChallenge{}, apperrors.ErrRequestRateLimited
	}
	wa, err := WebAuthn(ctx)
	if err != nil {
		return nil, passkeyChallenge{}, err
	}
	browser, err := request.challengeBinding()
	if err != nil {
		return nil, passkeyChallenge{}, err
	}
	return wa, passkeyChallenge{
		Browser: security.Digest(browser), Audience: string(browserRequestFor(ctx).audience), Origin: request.Origin, Kind: kind,
	}, nil
}

// storePasskeyChallenge 存储完整的质询及其所有授权绑定
func storePasskeyChallenge(ctx context.Context, pending passkeyChallenge, data *webauthn.SessionData) (string, error) {
	pending.Session = *data
	id := security.Token()
	if err := cache.Put(ctx, "passkey", id, pending, 5*time.Minute); err != nil {
		return "", err
	}
	return id, nil
}

// takePasskey 消耗一个与浏览器相关的通行密钥质询
func takePasskey(ctx context.Context, id, kind string, request BrowserAuthentication) (*passkeyChallenge, error) {
	if len(id) > 128 {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.take_passkey")
	}

	var pending passkeyChallenge

	if err := cache.Get(ctx, "passkey", id, &pending); err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.take_passkey")
	}

	if pending.Kind != kind || pending.Audience != string(browserRequestFor(ctx).audience) ||
		pending.Origin != request.Origin || !security.Equal(pending.Browser, security.Digest(request.Browser)) {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.take_passkey")
	}

	if pending.SessionID != "" {
		session, user := CurrentBrowserAuthority(ctx)
		if session == nil || user == nil || pending.SessionID != session.ID || pending.UserID != user.ID {
			return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.take_passkey")
		}
	}

	// 从缓存中原子取出一次性挑战，同一标识只能由一个请求继续处理
	if err := cache.Take(ctx, "passkey", id, &pending); err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.take_passkey")
	}

	return &pending, nil
}

// passkeyAuthentication 携带已验证的账号和明确的会话生成证据
type passkeyAuthentication struct {
	user     *model.User
	evidence AuthenticationEvidence
}

// finishPasskeyLogin 验证通行密钥登录响应并记录凭据凭证
func finishPasskeyLogin(ctx context.Context, id string, response stdjson.RawMessage, request BrowserAuthentication) (*passkeyAuthentication, error) {
	pending, err := takePasskey(ctx, id, "login", request)

	if err != nil {
		return nil, err
	}

	wa, err := WebAuthn(ctx)

	if err != nil {
		return nil, err
	}

	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)

	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrAuthenticationDenied, err)
	}
	// 在更新所选账号的凭证之前，验证其存储的凭证
	user, credential, err := wa.ValidatePasskeyLogin(func(rawID, handle []byte) (webauthn.User, error) {
		return loadPasskeyUser(ctx, rawID, handle)
	}, pending.Session, parsed)

	if err != nil {
		return nil, passkeyFailure(err)
	}

	if credential == nil || credential.Authenticator.CloneWarning || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.finish_passkey_login")
	}

	actor := user.(*WebUser)

	evidence, err := recordPasskeyProof(ctx, actor, credential)
	if err != nil {
		return nil, err
	}

	return &passkeyAuthentication{user: actor.User, evidence: evidence}, nil
}

// finishPasskeyAssertionFor 验证与当前账号和权限提升会话相关的质询
func finishPasskeyAssertionFor(ctx context.Context, id string, response stdjson.RawMessage, request BrowserAuthentication) (*passkeyAuthentication, error) {
	pending, err := takePasskey(ctx, id, "elevation", request)
	if err != nil {
		return nil, err
	}
	_, user := CurrentBrowserAuthority(ctx)
	actor, err := LoadWebUser(ctx, user)
	if err != nil {
		return nil, err
	}
	wa, err := WebAuthn(ctx)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrAuthenticationDenied, err)
	}

	// 核对挑战和认证器返回的证明，再记录这次验证使用的凭据
	credential, err := wa.ValidateLogin(actor, pending.Session, parsed)
	if err != nil {
		return nil, passkeyFailure(err)
	}
	if credential == nil || credential.Authenticator.CloneWarning || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.finish_passkey_assertion")
	}
	evidence, err := recordPasskeyProof(ctx, actor, credential)
	if err != nil {
		return nil, err
	}
	return &passkeyAuthentication{user: user, evidence: evidence}, nil
}

// loadPasskeyUser 通过通行密钥断言加载所选的账号和凭据
func loadPasskeyUser(ctx context.Context, rawID, handle []byte) (webauthn.User, error) {
	uid := string(handle)

	if !security.ValidUID(uid) {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.load_passkey_user")
	}

	u, err := repository.ByUID(ctx, uid)

	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.load_passkey_user")
	}

	if u == nil || u.Disabled {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.load_passkey_user")
	}

	actor, err := LoadWebUser(ctx, u)

	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.load_passkey_user")
	}

	if _, exists := actor.Rows[base64.RawURLEncoding.EncodeToString(rawID)]; !exists {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.load_passkey_user")
	}

	return actor, nil
}

// passkeyFailure 区分无效的断言和账号存储失败
func passkeyFailure(err error) error {
	if !apperrors.Known(err) {

		if _, ok := errors.AsType[*protocol.Error](err); ok {
			err = apperrors.WithCause(apperrors.ErrAuthenticationDenied, err)
		}
	}

	return SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.passkey_failure")
}

// recordPasskeyProof 更新已验证的凭据，但不覆盖并发断言
func recordPasskeyProof(ctx context.Context, actor *WebUser, credential *webauthn.Credential) (AuthenticationEvidence, error) {
	data, err := json.Marshal(credential)

	if err != nil {
		return AuthenticationEvidence{}, SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.record_passkey_proof")
	}

	credentialID := base64.RawURLEncoding.EncodeToString(credential.ID)

	// 只有凭据记录成功更新，才把这次验证作为会话的认证依据
	n, err := database.ForContext(ctx).Context(ctx).Table(new(model.Credential)).Where(
		"id = ? AND user_id = ? AND data = ?",
		credentialID,
		actor.User.ID,
		actor.Rows[credentialID],
	).Update(
		map[string]any{"data": string(data)},
	)

	if err != nil {
		return AuthenticationEvidence{}, SessionFailure(err, apperrors.ErrAuthenticationDenied, "auth.record_passkey_proof")
	}

	if n != 1 {
		return AuthenticationEvidence{}, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.record_passkey_proof")
	}

	return verifiedPasskeyEvidence(credentialID), nil
}

// PasskeyRegistrationInput 为一次注册质询提供响应和显示名称
type PasskeyRegistrationInput struct {
	// ChallengeID 标识待处理的注册质询
	ChallengeID string
	// Name 设置通行密钥的显示名称
	Name string
	// Credential 包含对注册质询的 WebAuthn 响应
	Credential stdjson.RawMessage
}

// CompleteAccountPasskey 验证原始的注册权限并存储其通行密钥
func CompleteAccountPasskey(ctx context.Context, request BrowserAuthentication, session *model.Session, u *model.User, input PasskeyRegistrationInput) error {
	if session == nil || u == nil || session.UserID != u.ID {
		return apperrors.ErrAuthenticationRequired
	}

	// 消费绑定当前浏览器的通行密钥挑战，再校验这次返回的凭据
	pending, err := takePasskey(ctx, input.ChallengeID, "register", request)

	if err != nil {
		return err
	}

	if pending.UserID != u.ID || pending.SessionID != session.ID {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.finish_passkey_registration")
	}

	credential, err := registrationCredential(ctx, u, pending, input.Credential)

	if err != nil {
		return err
	}

	data, err := json.Marshal(credential)

	if err != nil {
		return err
	}

	row := &model.Credential{
		ID: base64.RawURLEncoding.EncodeToString(credential.ID), UserID: u.ID, Name: input.Name, Data: string(data), CreatedAt: time.Now().UTC(),
	}
	return persistPasskeyRegistration(ctx, u, session, row, request.Address)
}

// beginPasskeyRegistration 准备居民凭据选项并将它们绑定到账号会话
func beginPasskeyRegistration(
	ctx context.Context, wa *webauthn.WebAuthn, user *model.User, origin string,
) (any, *webauthn.SessionData, error) {
	actor, err := LoadWebUser(ctx, user)
	if err != nil {
		return nil, nil, err
	}
	if len(actor.Credentials) >= 20 {
		return nil, nil, apperrors.ErrPasskeyCapacityReached
	}
	creation, session, err := wa.BeginRegistration(
		actor,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(actor.Credentials).CredentialDescriptors()),
		webauthn.WithRegistrationOrigin(origin),
	)
	if err != nil {
		return nil, nil, err
	}
	return creation.Response, session, nil
}

// registrationCredential 验证注册响应及其所需的用户验证
func registrationCredential(
	ctx context.Context, u *model.User, pending *passkeyChallenge, response stdjson.RawMessage,
) (*webauthn.Credential, error) {
	wa, err := WebAuthn(ctx)

	if err != nil {
		return nil, err
	}

	actor, err := LoadWebUser(ctx, u)

	if err != nil {
		return nil, err
	}

	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)

	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrAuthenticationDenied, err)
	}

	// 将客户端返回的数据与注册挑战一起校验，并要求用户已在认证器上完成验证
	credential, err := wa.CreateCredential(actor, pending.Session, parsed)

	if err != nil {
		return nil, passkeyFailure(err)
	}

	if credential == nil || !credential.Flags.UserVerified {
		return nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.registration_credential")
	}

	return credential, nil
}

// persistPasskeyRegistration 在锁定原始浏览器权限后，保存凭据和审计记录
func persistPasskeyRegistration(ctx context.Context, u *model.User, session *model.Session, row *model.Credential, address string) error {
	return database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		if err := LockRecentAccount(tx, session, u); err != nil {
			return err
		}
		count, err := tx.Where("user_id = ?", u.ID).Count(new(model.Credential))
		if err != nil {
			return err
		}
		if count >= 20 {
			return apperrors.ErrPasskeyCapacityReached
		}

		// 编写新的通行密钥及其审计信息
		if _, err := tx.Insert(row); err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, u.UID, u.UID, auditevent.AccountPasskeyAdd, address)
		return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
	})
}
