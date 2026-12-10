package oidc

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"slices"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/oidcscope"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/authrequest"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// CreateAuthRequest 验证并持久化 OIDC 授权请求
func (s *Storage) CreateAuthRequest(ctx context.Context, a *protocol.AuthRequest, expectedSubject string) (op.AuthRequest, error) {
	client, e := s.validateAuthorisationRequest(ctx, a)
	if e != nil {
		return nil, e
	}
	b := browser(ctx)
	if b.Binding == "" {
		return nil, protocol.ErrInvalidRequest().WithDescription("browser binding required")
	}

	db := database.ForContext(ctx)
	now, e := database.WallClock(db.Context(ctx))
	if e != nil {
		return nil, apperrors.WithContext(e, "oidc.request.clock")
	}

	req := &Request{
		ID: security.Token(), Auth: *a, ExpectedSubject: expectedSubject, Binding: b.Binding, CreatedAt: now,
		RequireMFA: client.Model.RequireMFA, MaxSessionAgeSeconds: client.Model.MaxSessionAgeSeconds,
	}

	// 动态客户端还要绑定本次读取的元数据，后续授权沿用同一份客户端信息
	if client.Model.Dynamic {
		snapshot := metadataSnapshot(ctx)
		if snapshot == nil || snapshot.ClientID != a.ClientID || client.Metadata.Version != snapshot.Version {
			return nil, protocol.ErrInvalidClient()
		}
		req.MetadataVersion, req.MetadataPolicyVersion = snapshot.Version, snapshot.PolicyVersion
	}

	if e := s.authenticateAuthorisation(ctx, req, client, b); e != nil {
		return nil, e
	}
	data, e := json.Marshal(req)
	if e != nil {
		return nil, e
	}
	e = insertAuthRequest(db.Context(ctx), req.ID, data, req.CreatedAt.Add(10*time.Minute))
	return req, e
}

// insertAuthRequest 将授权请求及其截止时间写入调用方的会话或事务
func insertAuthRequest(tx *xorm.Session, id string, payload []byte, expires time.Time) error {
	_, err := tx.Table("oidc_requests").Insert(map[string]any{"id": id, "data": string(payload), "expires_at": expires})
	return err
}

// validateAuthorisationRequest 验证支持的协议选项和应用凭证策略
func (s *Storage) validateAuthorisationRequest(ctx context.Context, a *protocol.AuthRequest) (*Client, error) {
	if protocolState(ctx).requestURI {
		return nil, (&protocol.Error{ErrorType: "request_uri_not_supported"}).WithParent(apperrors.ErrOAuthRequestURIUnsupported)
	}
	if !slices.Contains(a.Scopes, "openid") {
		return nil, protocol.ErrInvalidScope()
	}
	for _, scope := range a.Scopes {
		if !oidcscope.Valid(scope, true) {
			return nil, protocol.ErrInvalidScope()
		}
	}
	if a.ResponseType != protocol.ResponseTypeCode {
		return nil, &protocol.Error{ErrorType: "unsupported_response_type"}
	}
	if a.ResponseMode != "" && a.ResponseMode != protocol.ResponseModeQuery && a.ResponseMode != protocol.ResponseModeFormPost {
		return nil, protocol.ErrInvalidRequest().WithDescription("unsupported response mode")
	}

	client, e := s.GetClientByClientID(ctx, a.ClientID)
	if e != nil {
		return nil, e
	}
	clientModel := client.(*Client).Model

	// 在客户端配置下检查授权证明和请求的作用域
	if !validAuthorisationProof(a, clientModel) {
		return nil, protocol.ErrInvalidRequest().WithDescription("S256 PKCE is required for this client")
	}
	if e := validateGrantedScopes(clientModel.AllowedScopes, a.Scopes); e != nil {
		return nil, e
	}
	return client.(*Client), nil
}

// authenticateAuthorisation 将现有的会话和授权同意应用于新的请求
func (s *Storage) authenticateAuthorisation(ctx context.Context, req *Request, client *Client, b browserContext) error {
	logged := !req.requiresAuthentication(b.Session, b.User)
	consent := false
	var e error
	if logged && !client.Model.Dynamic {
		consent, e = s.HasConsent(ctx, b.User.ID, req.Auth.ClientID, req.Auth.Scopes)
		if e != nil {
			return e
		}
	}

	// 静默授权无法展示登录或同意页面，缺少所需条件时直接返回协议错误
	if slices.Contains(req.Auth.Prompt, protocol.PromptNone) {
		if !logged {
			return protocol.ErrLoginRequired()
		}
		if !consent {
			return &protocol.Error{ErrorType: "consent_required"}
		}
	}
	if logged && consent && !slices.Contains(req.Auth.Prompt, protocol.PromptConsent) && !slices.Contains(req.Auth.Prompt, protocol.PromptSelectAccount) {
		req.Authenticate(b.Session, b.User)
	}
	return nil
}

// matchesSubject 验证经过认证的主体与验证后的身份是否一致
func (r *Request) matchesSubject(subject string) bool {
	return subject != "" && (r.Auth.IDTokenHint == "" || r.ExpectedSubject != "") && (r.ExpectedSubject == "" || subject == r.ExpectedSubject)
}

// withClientAuthentication 将请求的原始要求与当前应用策略相结合
func (r Request) withClientAuthentication(requireMFA bool, maxAge int) Request {
	r.RequireMFA = r.RequireMFA || requireMFA
	if maxAge > 0 && (r.MaxSessionAgeSeconds == 0 || maxAge < r.MaxSessionAgeSeconds) {
		r.MaxSessionAgeSeconds = maxAge
	}
	return r
}

// requiresAuthentication 验证账号身份和会话认证要求
func (r *Request) requiresAuthentication(s *model.Session, u *model.User) bool {
	return r.NeedsLogin(s) || u == nil || s.UserID != u.ID || !r.matchesSubject(u.UID)
}

// NeedsLogin 判断请求是否需要新的账号身份验证
func (r *Request) NeedsLogin(s *model.Session) bool {
	return s == nil || r.needsLoginAt(s, s.AuthorityTime())
}

// needsLoginAt 在指定的授权时间检查会话证据和请求的新鲜度
func (r *Request) needsLoginAt(s *model.Session, now time.Time) bool {
	if !s.Proof.Valid() {
		return true
	}

	if r.RequireMFA && !s.Proof.HasMFA() {
		return true
	}

	age := now.Sub(s.AuthTime)
	if r.MaxSessionAgeSeconds > 0 && age > time.Duration(r.MaxSessionAgeSeconds)*time.Second {
		return true
	}

	// 强制重新登录和最长认证时长都以已有会话的认证时间为基准
	if slices.Contains(r.Auth.Prompt, protocol.PromptLogin) && s.AuthTime.Before(r.CreatedAt) {
		return true
	}

	if r.Auth.MaxAge != nil {
		if *r.Auth.MaxAge == 0 {
			return s.AuthTime.Before(r.CreatedAt)
		}
		if uint64(*r.Auth.MaxAge) > uint64(math.MaxInt64/time.Second) {
			return false
		}
		return age > time.Duration(*r.Auth.MaxAge)*time.Second
	}

	return false
}

// Authenticate 将已认证的账号会话绑定到授权请求
func (r *Request) Authenticate(s *model.Session, u *model.User) {
	r.SupportAuthority = supportAuthority(s)
	r.Subject = u.UID
	r.AuthTime = s.AuthTime
	r.SessionID = s.ID
	r.Complete = s.Proof.Valid()
	r.Proof = s.Proof
	r.AMR = r.Proof.AMR()
}

// HasConsent 验证授权账号是否授予了所需的应用作用域
func (s *Storage) HasConsent(ctx context.Context, userID, clientID string, scopes []string) (bool, error) {
	covered, err := repository.ConsentCovers(ctx, database.ForContext(ctx).DB().DB, userID, clientID, scopes)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return covered, storageFailure(err, "oidc.consent.lookup")
}

// Request 加载并验证一个已保存的 OIDC 授权请求
func (s *Storage) Request(ctx context.Context, id string) (*Request, error) {
	r := new(Request)
	var referenceError error
	r.revision, referenceError = authrequest.ReadRevision(ctx, database.ForContext(ctx).DB().DB, id, r)
	if referenceError != nil {
		return nil, referenceError
	}
	if r.MetadataVersion > 0 {
		return r, dynamic.Check(ctx, r.Auth.ClientID, r.MetadataVersion, r.MetadataPolicyVersion)
	}
	return r, nil
}

// AuthRequestByID 加载与当前浏览器关联的完整授权请求
func (s *Storage) AuthRequestByID(ctx context.Context, id string) (op.AuthRequest, error) {
	r, e := s.Request(ctx, id)
	if e != nil {
		return nil, e
	}
	if !r.boundToBrowser(browser(ctx)) {
		return nil, apperrors.WithContext(apperrors.ErrAuthorisationCallbackInvalid, "oidc.callback.binding")
	}
	return r, nil
}

// Accept 在原子事务中验证并记录授权同意
func (s *Storage) Accept(ctx context.Context, r *Request, session *model.Session, u *model.User) error {
	return s.accept(ctx, r, session, u, "")
}

// accept 在同一笔事务中记录授权同意及其审计事件
func (s *Storage) accept(ctx context.Context, r *Request, session *model.Session, u *model.User, ip string) error {
	if r.NativeConnectionID != "" || r.Complete || r.Denied || r.requiresAuthentication(session, u) {
		return apperrors.ErrInteractionAuthentication
	}
	accepted := *r
	accepted.Authenticate(session, u)

	// 原子性地提交经过授权的请求、授权同意和审计记录
	err := database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {

		// 验证最新的权限并绑定相关操作
		if err := lockConsentAuthority(ctx, tx, r, session, u); err != nil {
			return err
		}
		if err := authrequest.Update(ctx, tx, r.ID, r.revision, &accepted); err != nil {
			return apperrors.WithContext(err, "oidc.consent.update")
		}
		if err := repository.MergeConsent(ctx, tx, u.ID, r.Auth.ClientID, r.Auth.Scopes); err != nil {
			return err
		}
		return consentAudit(ctx, tx, u.UID, r.Auth.ClientID, auditevent.OIDCConsent, ip)
	})
	if err != nil {
		return err
	}
	accepted.revision++
	*r = accepted
	return nil
}

// lockConsentAuthority 在授权同意之前，验证当前账号、应用策略以及凭证
func lockConsentAuthority(ctx context.Context, tx database.Transaction, r *Request, session *model.Session, u *model.User) error {
	var userID string
	var disabled bool
	const userQuery = "SELECT id,disabled FROM users WHERE uid=$1 FOR SHARE"

	if e := tx.QueryRowContext(ctx, userQuery, u.UID).Scan(&userID, &disabled); e != nil {
		return grantReadFailure(e, protocol.ErrLoginRequired(), "oidc.consent.account")
	}

	if disabled || userID != u.ID {
		return protocol.ErrInvalidGrant()
	}

	// 锁定应用后重新校验回调和授权条件，避免用已变更的配置保存同意决定
	client, err := lockGrantClient(ctx, tx, r.Auth.ClientID)
	if err != nil {
		return err
	}
	if client.dynamic != (r.MetadataVersion > 0) || !client.permitsRedirect(r.Auth.RedirectURI) {
		return protocol.ErrInvalidClient()
	}
	authority := TokenData{
		ClientID: r.Auth.ClientID, Scopes: r.Auth.Scopes, AuthTime: session.AuthTime, Proof: session.Proof,
		MetadataVersion: r.MetadataVersion, MetadataPolicyVersion: r.MetadataPolicyVersion,
	}
	if err := validateGrantClient(ctx, tx, &authority, client, true); err != nil {
		return err
	}
	effective := r.withClientAuthentication(client.requireMFA, client.maxSessionAge)
	return lockConsentSession(ctx, tx, &effective, session, userID)
}

var consentSessionSQL = data.StrConcat(
	"WITH locked AS (SELECT auth_time,authentication,expires_at FROM sessions WHERE id=$1 AND user_id=$2 AND audience='account' FOR SHARE) ",
	"SELECT auth_time,authentication::text,", database.WallClockMicros,
	" FROM locked WHERE expires_at>clock_timestamp()",
)

// lockConsentSession 验证已锁定的浏览器凭证，并在数据库时间检查请求的时效性
func lockConsentSession(ctx context.Context, tx database.Transaction, r *Request, session *model.Session, userID string) error {
	var authTime time.Time
	var proofJSON string
	var databaseMicros int64
	// 在锁定源行后，对时钟进行采样并比较到期时间

	if e := tx.QueryRowContext(ctx, consentSessionSQL, session.ID, userID).Scan(&authTime, &proofJSON, &databaseMicros); e != nil {
		return grantReadFailure(e, protocol.ErrLoginRequired(), "oidc.consent.session")
	}

	var proof model.AuthenticationProof

	if json.Unmarshal([]byte(proofJSON), &proof) != nil || !proof.Valid() || !authTime.Equal(session.AuthTime) || proof != session.Proof {
		return protocol.ErrLoginRequired()
	}
	now := time.UnixMicro(databaseMicros)
	if r.needsLoginAt(session, now) {
		return protocol.ErrLoginRequired()
	}
	return nil
}

// consentAudit 使用调用者的事务记录生成一个授权同意事件
func consentAudit(ctx context.Context, tx database.Transaction, subject, clientID, event, ip string) error {
	record := repository.AuditRecord(ctx, subject, clientID, event, ip)
	record.ClientID = clientID
	return repository.WriteAudit(ctx, tx, record)
}

// validAuthorisationProof 验证凭证或明确允许的机密流程
func validAuthorisationProof(a *protocol.AuthRequest, client model.Client) bool {
	if a.CodeChallenge == "" && a.CodeChallengeMethod == "" {
		return client.Kind == "confidential" && client.AllowWithoutPKCE && !client.Dynamic
	}
	return a.CodeChallengeMethod == protocol.CodeChallengeMethodS256 && validEncodedProof(a.CodeChallenge)
}
