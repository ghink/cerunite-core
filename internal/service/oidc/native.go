package oidc

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"go.gh.ink/json"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/authrequest"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"

	"xorm.io/xorm"
)

type nativeRequest struct {
	RequestID      string `xorm:"pk 'request_id'"`
	HandleHash     string
	ConnectionID   string `xorm:"'connection_id'"`
	AuthorityEpoch int64
	SubjectKind    string
	SubjectHash    string
	IdentityID     string `xorm:"'identity_id'"`
	Status         string
	Association    string
	ExpiresAt      time.Time `xorm:"timestampz"`
}

// TableName 返回数据库表名
func (nativeRequest) TableName() string { return "native_requests" }

type miniIdentity = identity.AccountIdentity

// nativeExchange 选择可信平台代码交换实现
var nativeExchange = identity.ExchangeMiniProgramCode

// nativeFailure 返回通用的过期或无效的本地事务失败信息
func nativeFailure() error {
	return apperrors.ErrNativeLoginExpired
}

// nativeLimit 对经过验证的应用或平台主体应用一个分钟配额
func nativeLimit(ctx context.Context, kind, key string, limit int) error {
	allowed, err := cache.Allow(ctx, kind, key, limit, time.Minute)
	if err != nil {
		return err
	}
	if !allowed {
		return apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, time.Minute)
	}
	return nil
}

// nativePrincipalLimit 需要验证的平台账号才能进行交互调用
func nativePrincipalLimit(ctx context.Context, clientID, subject string) error {
	return nativeLimit(ctx, "native-principal", strings.Join([]string{clientID, subject}, "\x00"), 120)
}

// nativeSubject 在应用程序命名空间中哈希平台身份
func nativeSubject(s identity.Subject) (string, error) {
	raw, _ := json.Marshal([]string{"mini-subject/v1", s.Platform, s.Namespace, s.Kind, s.Value})
	return security.MAC(string(raw))
}

// lockNativeConnection 锁定并验证原生连接和应用权限
func lockNativeConnection(tx *xorm.Session, id, clientID string, epoch int64, linking bool) (*identity.Connection, *model.Client, error) {
	var clients []model.Client
	if e := tx.SQL("SELECT * FROM oidc_clients WHERE id=? FOR SHARE", clientID).Find(&clients); e != nil {
		return nil, nil, apperrors.WithContext(e, "oidc.native.client.lock")
	}
	if len(clients) != 1 || clients[0].Disabled || clients[0].Kind != "public" {
		return nil, nil, nativeFailure()
	}
	query := "SELECT * FROM platform_connections WHERE id=? FOR SHARE"
	if linking {
		query = "SELECT * FROM platform_connections WHERE id=? FOR UPDATE"
	}
	var conns []identity.Connection
	if e := tx.SQL(query, id).Find(&conns); e != nil {
		return nil, nil, apperrors.WithContext(e, "oidc.native.connection.lock")
	}
	if len(conns) != 1 || conns[0].ClientID != clientID || conns[0].Status != "active" || conns[0].AuthorityEpoch != epoch {
		return nil, nil, nativeFailure()
	}
	return &conns[0], &clients[0], nil
}

// lockNativeRequest 锁定并重新验证原始请求和 OIDC 事务
func lockNativeRequest(tx *xorm.Session, n *nativeRequest, r *Request, readOnly bool) error {
	query := "SELECT * FROM native_requests WHERE request_id=? FOR UPDATE"
	if readOnly {
		query = "SELECT * FROM native_requests WHERE request_id=? FOR SHARE"
	}
	var values []nativeRequest
	if e := tx.SQL(query, n.RequestID).Find(&values); e != nil {
		return apperrors.WithContext(e, "oidc.native.request.lock")
	}
	if len(values) != 1 || values[0].Status != "pending" || values[0].AuthorityEpoch != r.NativeEpoch {
		return nativeFailure()
	}
	now, e := database.WallClock(tx)
	if e != nil {
		return apperrors.WithContext(e, "oidc.native.request.clock")
	}
	if !values[0].ExpiresAt.After(now) {
		return nativeFailure()
	}
	*n = values[0]
	return nil
}

// validateNativeClient 验证应用程序当前的身份验证策略
func validateNativeClient(client *model.Client, r *Request) error {
	// 使用客户端登记的回调规则核对请求地址，通过后才允许继续授权
	if !registeredRedirect(&Client{Model: *client}, r.Auth.RedirectURI) {
		return nativeFailure()
	}
	for _, scope := range r.Auth.Scopes {
		if !slices.Contains(client.AllowedScopes, scope) {
			return nativeFailure()
		}
	}
	return nil
}

// nativeCompletion 通过授权操作保持锁定应用和账号的状态
type nativeCompletion struct {
	native     *nativeRequest
	request    *Request
	connection *identity.Connection
	client     *model.Client
	user       *model.User
	identity   *miniIdentity
}

// nativeReady 创建本地会话并完成相关的 OIDC 请求
func nativeReady(ctx context.Context, tx *xorm.Session, grant nativeCompletion, s *model.Session, peer nativeflow.Peer) error {
	if e := validateNativeClient(grant.client, grant.request); e != nil {
		return e
	}

	if grant.identity.ID != grant.native.IdentityID || grant.identity.UserID != grant.user.ID {
		return nativeFailure()
	}

	now, e := database.WallClock(tx)
	if e != nil {
		return apperrors.WithContext(e, "oidc.native.session.clock")
	}
	s, e = nativeSession(grant, s, peer, now)
	if e != nil {
		return e
	}

	if _, e := tx.Insert(s); e != nil {
		return e
	}

	if _, e := tx.Table("native_sessions").
		Insert(map[string]any{
			"session_id":      s.ID,
			"connection_id":   grant.connection.ID,
			"authority_epoch": grant.connection.AuthorityEpoch,
			"identity_id":     grant.identity.ID,
		}); e != nil {
		return e
	}

	// 仅在独立会话存在后保留原生授权
	r := grant.request
	r.Authenticate(s, grant.user)
	r.NativeIdentityID = grant.identity.ID
	grant.native.Status = "ready"
	if e := authrequest.Update(ctx, database.TransactionOf(tx), r.ID, r.revision, r); e != nil {
		return e
	}

	if _, e := tx.Table("native_requests").Where("request_id=?", grant.native.RequestID).
		Update(map[string]any{"status": "ready", "identity_id": grant.identity.ID}); e != nil {
		return e
	}

	if _, e := tx.Table(new(model.User)).Where("id=?", grant.user.ID).Update(map[string]any{"last_sign_in_at": now}); e != nil {
		return e
	}

	ctx = repository.WithAuditClient(ctx, grant.client.ID)
	record := repository.AuditRecord(ctx, grant.user.UID, grant.identity.ID, auditevent.IdentityMiniLogin, peer.Address)

	// 将小程序登录同时关联到应用、用户和平台身份，供后续按任一方追查
	return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
}

// tryNativeSilent 为已关联且已授权的账号完成原生登录
func tryNativeSilent(ctx context.Context, n *nativeRequest, r *Request, linked *miniIdentity, peer nativeflow.Peer) error {
	interactive := false
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		// 无需账号-site Cookie 即可认证，平台用户可自动验证身份
		var users []model.User
		if e := tx.Where("id=?", linked.UserID).ForUpdate().Find(&users); e != nil {
			return apperrors.WithContext(e, "oidc.native.silent.user")
		}
		if len(users) != 1 || users[0].Disabled {
			return nativeFailure()
		}
		u := &users[0]

		conn, client, e := lockNativeConnection(tx, n.ConnectionID, r.Auth.ClientID, n.AuthorityEpoch, false)
		if e != nil {
			return e
		}
		if e = lockNativeRequest(tx, n, r, false); e != nil {
			return e
		}

		current := new(miniIdentity)
		found, e := tx.ID(linked.ID).Get(current)
		if e != nil {
			return apperrors.WithContext(e, "oidc.native.silent.identity")
		}
		if !found || current.UserID != u.ID {
			return nativeFailure()
		}

		// 需要交互式身份验证才能进行多因素认证或更改密码
		if u.TOTPSecret != "" || u.MustChangePassword || client.RequireMFA {
			interactive = true
			return apperrors.ErrInteractionAuthentication
		}
		covered, err := repository.ConsentCovers(ctx, database.TransactionOf(tx), u.ID, r.Auth.ClientID, r.Auth.Scopes)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return storageFailure(err, "oidc.native.consent")
		}
		if !covered {
			interactive = true
			return apperrors.ErrInteractionAuthentication
		}
		grant := nativeCompletion{native: n, request: r, connection: conn, client: client, user: u, identity: current}
		return nativeReady(ctx, tx, grant, nil, peer)
	})
	if interactive {
		return nil
	}
	return err
}

// nativeFactor 标识已通过原生身份认证的平台
func nativeFactor(platform string) model.AuthenticationFactor {
	switch platform {
	case "wechat":
		return model.FactorWeChat
	case "alipay":
		return model.FactorAlipay
	default:
		return ""
	}
}

// nativeSession 在保留继承的因素和支持范围的同时，创建独立的平台权威
func nativeSession(grant nativeCompletion, s *model.Session, peer nativeflow.Peer, now time.Time) (*model.Session, error) {
	lifetime := time.Duration(grant.client.RefreshTokenDays) * 24 * time.Hour
	// 从已验证的身份认证中创建一个独立的本地会话
	if s == nil {
		s = &model.Session{
			ID: security.Token(), UserID: grant.user.ID, TokenHash: security.Digest(security.Token()), CSRF: security.Token(),
			Audience: "native", Proof: model.NewAuthenticationProof(nativeFactor(grant.connection.Platform)), AuthTime: now,
			ExpiresAt: now.Add(lifetime), IP: peer.Address, UserAgent: peer.UserAgent,
		}
	} else {
		copy := *s
		s = &copy
		s.ID = security.Token()

		// 记录凭据摘要供后续校验，明文仅用于本次交付
		s.TokenHash = security.Digest(security.Token())
		s.CSRF = security.Token()
		s.Audience = "native"
		s.ExpiresAt = now.Add(lifetime)

		if copy.SupportStamp != "" {
			s.ExpiresAt = minTime(s.ExpiresAt, copy.ExpiresAt)
		}
	}

	if !s.Proof.Valid() {
		return nil, nativeFailure()
	}

	return s, nil
}
