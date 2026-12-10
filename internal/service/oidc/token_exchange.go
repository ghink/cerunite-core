package oidc

import (
	"context"
	"errors"
	"net/http"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	protocolHTTP "github.com/zitadel/oidc/v3/pkg/http"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"xorm.io/xorm"
)

type tokenIssuanceKey struct{}

// tokenIssuance 保持令牌的持久性和响应准备在一个事务中
type tokenIssuance struct {
	session        *xorm.Session
	replayedFamily string
	unclaimedCode  *Request
	accessLifetime time.Duration
}

// currentTokenIssuance 返回由标准令牌交换所拥有的事务
func currentTokenIssuance(ctx context.Context) *tokenIssuance {
	issuance, _ := ctx.Value(tokenIssuanceKey{}).(*tokenIssuance)
	return issuance
}

// transactTokenIssuance 参与交换事务或拥有独立存储调用的事务
func transactTokenIssuance(ctx context.Context, work func(database.Transaction) error) error {
	if issuance := currentTokenIssuance(ctx); issuance != nil {
		return work(database.TransactionOf(issuance.session))
	}
	return database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, work)
}

// tokenResponseCreator 使用提供方的加密技术，并保留存储错误，直到响应边界结束
type tokenResponseCreator struct {
	op.TokenCreator
	storage *Storage
}

// Storage 提供协议库对事务签发方存储的访问权限
func (c tokenResponseCreator) Storage() op.Storage { return c.storage }

// exchangeStandardTokens 在提供方的 HTTP 中间件中准备标准令牌响应
func exchangeStandardTokens(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth/token" || r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}

		switch protocol.GrantType(r.FormValue("grant_type")) {
		case protocol.GrantTypeCode:
			response, err := exchangeAuthorisationCode(r)
			writeStandardTokenResponse(w, r, response, err)
		case protocol.GrantTypeRefreshToken:
			response, err := exchangeRefreshToken(r)
			writeStandardTokenResponse(w, r, response, err)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// exchangeAuthorisationCode 在准备令牌响应之前，先验证代码授权
func exchangeAuthorisationCode(r *http.Request) (*protocol.AccessTokenResponse, error) {
	input, err := op.ParseAccessTokenRequest(r, Provider.Decoder())
	if err != nil {
		return nil, err
	}
	if input.Code == "" {
		return nil, protocol.ErrInvalidRequest().WithDescription("code missing")
	}
	request, client, err := op.ValidateAccessTokenRequest(r.Context(), input, Provider)
	if err != nil {
		return nil, err
	}
	return S.issueStandardTokens(r.Context(), request, client, input.Code, "")
}

// exchangeRefreshToken 在轮换凭据之前，先验证刷新授权
func exchangeRefreshToken(r *http.Request) (*protocol.AccessTokenResponse, error) {
	input, err := op.ParseRefreshTokenRequest(r, Provider.Decoder())
	if err != nil {
		return nil, err
	}
	if input.RefreshToken == "" {
		return nil, protocol.ErrInvalidRequest().WithDescription("refresh_token missing")
	}
	request, client, err := op.AuthorizeRefreshClient(r.Context(), input, Provider)
	if err != nil {
		return nil, err
	}
	if err = S.validateRefreshGrant(r.Context(), request, client.GetID(), input.Scopes); err != nil {
		return nil, contextualProtocolFailure(r.Context(), err, "oidc.refresh.validate")
	}
	return S.issueStandardTokens(r.Context(), request, client, "", input.RefreshToken)
}

// issueStandardTokens 在提交凭据更改之前，先准备一个已签名的响应
func (s *Storage) issueStandardTokens(
	ctx context.Context, request op.IDTokenRequest, client op.Client, code, refresh string,
) (*protocol.AccessTokenResponse, error) {
	if err := s.rejectCodeReplay(ctx, request); err != nil {
		return nil, contextualProtocolFailure(ctx, err, "oidc.code.replay")
	}

	// 在事务提交之前，请先准备完整的协议响应
	var response *protocol.AccessTokenResponse
	issuance := new(tokenIssuance)
	prepared := false
	err := database.Transact(ctx, database.ForContext(ctx), func(session *xorm.Session) error {
		issuance.session = session
		issue := context.WithValue(ctx, tokenIssuanceKey{}, issuance)
		creator := tokenResponseCreator{TokenCreator: Provider, storage: s}
		var failure error
		response, failure = op.CreateTokenResponse(issue, request, client, creator, true, code, refresh)
		if failure == nil {
			failure = checkClientSecretDeadline(issue, database.TransactionOf(session))
		}
		prepared = failure == nil
		return failure
	})

	// 在重放撤销事务之前释放该事务
	if issuance.unclaimedCode != nil {
		return nil, contextualProtocolFailure(ctx, s.rejectCompetingCode(ctx, issuance.unclaimedCode), "oidc.code.replay")
	}
	if issuance.replayedFamily != "" {
		err = s.revokeReplayedFamily(ctx, issuance.replayedFamily)
		return nil, contextualProtocolFailure(ctx, err, "oidc.refresh.replay")
	}
	if err != nil {
		return nil, tokenIssuanceFailure(ctx, err, refresh != "" && !prepared)
	}
	// 宣传不透明访问令牌的数据库时钟生命周期
	response.ExpiresIn = uint64(issuance.accessLifetime / time.Second)
	return response, nil
}

// tokenIssuanceFailure 当刷新失败且从未达到提交阶段时，报告可重试的拒绝
func tokenIssuanceFailure(ctx context.Context, err error, retryable bool) error {
	const operation = "oidc.token.issue"
	var protocolError *protocol.Error
	if retryable && (!errors.As(err, &protocolError) || protocolError.ErrorType == protocol.ServerError) &&
		!errors.Is(err, op.ErrInvalidRefreshToken) {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrOAuthServiceUnavailable, err), operation)
	}
	return contextualProtocolFailure(ctx, err, operation)
}

// writeStandardTokenResponse 在成功提交后才会发送凭据
func writeStandardTokenResponse(w http.ResponseWriter, r *http.Request, response *protocol.AccessTokenResponse, err error) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if errors.Is(err, apperrors.ErrOAuthServiceUnavailable) {
		if response, ok := w.(*protocolResponse); ok && response.failure == nil {
			response.failure = err
		}
		rejectProtocol(w, err)
		return
	}
	if err != nil {
		op.RequestError(w, r, err, nil)
		return
	}
	protocolHTTP.MarshalJSON(w, response)
}
