package oidc

import (
	"context"
	"slices"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"go.gh.ink/json"

	"xorm.io/xorm"
)

// nativeRequestLifetime 限制完成原生交互所需的时间
const nativeRequestLifetime = 10 * time.Minute

// BeginNativeLogin 从经过验证的平台身份开始小程序登录
func BeginNativeLogin(ctx context.Context, input nativeflow.BeginInput, peer nativeflow.Peer) (nativeflow.Started, error) {
	if len(input.ClientID) > 128 || len(input.ConnectionID) > 128 ||
		len(input.Code) < 1 || len(input.Code) > 2048 || !validEncodedProof(input.Challenge) ||
		len(input.Nonce) < 16 || len(input.Nonce) > 256 || len(input.State) < 16 || len(input.State) > 256 ||
		len(input.Scopes) > 6 || !slices.Contains(input.Scopes, "openid") {
		return nativeflow.Started{}, nativeFailure()
	}

	client, conn, e := loadNativeApplication(ctx, input)
	if e != nil {
		return nativeflow.Started{}, e
	}
	if e := nativeLimit(ctx, "native-application", client.ID, 3000); e != nil {
		return nativeflow.Started{}, e
	}

	verified, e := verifyNativePlatformCode(ctx, conn, input.Code)
	if e != nil {
		return nativeflow.Started{}, e
	}
	subject, e := nativeSubject(verified.AppSubject)
	if e != nil {
		return nativeflow.Started{}, e
	}
	if e := nativeLimit(ctx, "native-login-principal", strings.Join([]string{client.ID, subject}, "\x00"), 10); e != nil {
		return nativeflow.Started{}, e
	}

	handle, r, n := prepareNativeRequest(input, client, conn, verified.AppSubject.Kind, subject)

	// 先持久化平台身份与本次登录的关联，随后返回供客户端继续操作的句柄
	linked, e := persistNativeRequest(ctx, r, n, conn, client)
	if e != nil {
		return nativeflow.Started{}, e
	}
	if linked != nil {
		if e = tryNativeSilent(ctx, n, r, linked, peer); e != nil {
			return nativeflow.Started{}, e
		}
	}
	return nativeflow.Started{Handle: handle, Status: n.Status, ExpiresIn: int(nativeRequestLifetime / time.Second)}, nil
}

// loadNativeApplication 验证请求的应用程序的作用域和平台连接
func loadNativeApplication(ctx context.Context, input nativeflow.BeginInput) (*model.Client, *identity.Connection, error) {
	client := new(model.Client)
	found, e := database.ForContext(ctx).Context(ctx).ID(input.ClientID).Get(client)
	if e != nil {
		return nil, nil, e
	}

	// 使用客户端登记的回调规则核对请求地址，通过后才允许继续授权
	if !found || client.Disabled || client.Kind != "public" || !registeredRedirect(&Client{Model: *client}, input.RedirectURI) {
		return nil, nil, nativeFailure()
	}
	for i, scope := range input.Scopes {
		if !slices.Contains(client.AllowedScopes, scope) || slices.Contains(input.Scopes[:i], scope) {
			return nil, nil, nativeFailure()
		}
	}

	conn := new(identity.Connection)
	found, e = database.ForContext(ctx).Context(ctx).ID(input.ConnectionID).Get(conn)
	if e != nil {
		return nil, nil, e
	}
	if !found || conn.ClientID != client.ID || conn.Status != "active" {
		return nil, nil, nativeFailure()
	}
	return client, conn, nil
}

// verifyNativePlatformCode 为绑定的应用身份保留并交换平台代码
func verifyNativePlatformCode(ctx context.Context, conn *identity.Connection, code string) (*identity.MiniProgramIdentity, error) {
	// 在发起外部交换之前，请保留平台代码
	key, err := cache.Key("native-platform-code", strings.Join([]string{conn.Platform, conn.AppID, code}, "\x00"))
	if err != nil {
		return nil, err
	}
	if cache.ForContext(ctx).Redis == nil {
		return nil, apperrors.WithContext(apperrors.ErrCacheUnavailable, "oidc.native.code_reservation")
	}
	reserved, e := cache.ForContext(ctx).Redis.SetNX(ctx, key, "used", 10*time.Minute).Result()
	if e != nil {
		return nil, apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, e), "oidc.native.code_reservation")
	}
	if !reserved {
		return nil, nativeFailure()
	}

	verified, e := nativeExchange(ctx, conn, code)
	if e != nil {
		return nil, apperrors.WithContext(apperrors.Rejected(apperrors.ErrNativePlatformLoginRejected, e), "oidc.native.exchange")
	}
	if verified == nil || verified.AppSubject.Validate() != nil || verified.AppSubject.Platform != conn.Platform ||
		verified.AppSubject.Namespace != conn.AppID ||
		!(verified.AppSubject.Kind == "openid" || conn.Platform == "alipay" && verified.AppSubject.Kind == "user_id") {
		return nil, nativeFailure()
	}
	return verified, nil
}

// prepareNativeRequest 构建链接的 OIDC 和原生交互记录
func prepareNativeRequest(
	input nativeflow.BeginInput, client *model.Client, conn *identity.Connection, subjectKind, subject string,
) (string, *Request, *nativeRequest) {
	handle := security.Token()
	r := &Request{
		ID: security.Token(), RequireMFA: client.RequireMFA, MaxSessionAgeSeconds: client.MaxSessionAgeSeconds,
		NativeConnectionID: conn.ID, NativeEpoch: conn.AuthorityEpoch,
		Auth: protocol.AuthRequest{
			ClientID: client.ID, RedirectURI: input.RedirectURI, CodeChallenge: input.Challenge,
			CodeChallengeMethod: protocol.CodeChallengeMethodS256, Nonce: input.Nonce, State: input.State,
			Scopes: input.Scopes, ResponseType: protocol.ResponseTypeCode,
		},
	}
	n := &nativeRequest{
		RequestID: r.ID, HandleHash: security.Digest(handle), ConnectionID: conn.ID, AuthorityEpoch: conn.AuthorityEpoch,
		SubjectKind: subjectKind, SubjectHash: subject,
		Status: "pending",
	}
	return handle, r, n
}

// persistNativeRequest 重新验证连接权限，并原子性地存储两个交互记录
func persistNativeRequest(ctx context.Context, r *Request, n *nativeRequest, conn *identity.Connection, client *model.Client) (*miniIdentity, error) {
	var linked *miniIdentity
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		locked, _, e := lockNativeConnection(tx, conn.ID, client.ID, conn.AuthorityEpoch, false)
		if e != nil {
			return e
		}

		candidate := new(miniIdentity)
		found, e := tx.Where("platform=? AND app_id=? AND subject_kind=? AND subject_hash=?",
			locked.Platform, locked.AppID, n.SubjectKind, n.SubjectHash).Get(candidate)
		if e != nil {
			return e
		}
		if found {
			linked = candidate
			n.IdentityID = linked.ID
		}

		// 为这两条记录设置相同的数据库时钟截止时间
		now, e := database.WallClock(tx)
		if e != nil {
			return apperrors.WithContext(e, "oidc.native.begin.clock")
		}
		r.CreatedAt, n.ExpiresAt = now, now.Add(nativeRequestLifetime)

		raw, e := json.Marshal(r)
		if e != nil {
			return apperrors.WithContext(e, "oidc.native.begin.encode")
		}
		if e = insertAuthRequest(tx, r.ID, raw, n.ExpiresAt); e != nil {
			return e
		}
		if _, e = tx.Insert(n); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return linked, nil
}
