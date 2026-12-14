package oidc

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"xorm.io/builder"
)

// authorisationCodeLifetime 为浏览器或原生代码限定交换窗口
const authorisationCodeLifetime = time.Minute

// AuthRequestByCode 加载一个经过哈希处理的单次使用授权请求
func (s *Storage) AuthRequestByCode(ctx context.Context, code string) (op.AuthRequest, error) {
	var id string
	hash := security.Digest(code)
	lookup := builder.Postgres().Select("request_id").From("oidc_codes").
		Where(builder.Eq{"hash": hash}.And(builder.Expr("expires_at>clock_timestamp()")))
	e := database.ScanBuilder(ctx, database.ForContext(ctx).DB().DB, lookup, &id)
	if errors.Is(e, sql.ErrNoRows) {
		return readCodeRedemption(ctx, hash)
	}
	if e != nil {
		return nil, storageFailure(e, "oidc.code.lookup")
	}

	// 将验证后的请求与必须声明的代码绑定
	r, e := s.Request(ctx, id)
	if errors.Is(e, sql.ErrNoRows) {
		return readCodeRedemption(ctx, hash)
	}
	if e != nil {
		return nil, metadataGrantFailure(e, protocol.ErrInvalidGrant(), "oidc.code.request")
	}
	if !r.Done() {
		return nil, protocol.ErrInvalidGrant()
	}
	r.codeHash, r.codeFamily = hash, security.Token()
	return r, nil
}

// consumeAuthCode 消耗一个活跃的代码，并在同一条声明中记录其家族和客户端凭证
const consumeAuthCode = `WITH consumed AS (
 DELETE FROM oidc_codes WHERE hash=$1 AND request_id=$3 AND expires_at>clock_timestamp() RETURNING request_id
), recorded AS (
 INSERT INTO oidc_code_redemptions (hash,family,client_id,redirect_uri,code_challenge,code_challenge_method,expires_at)
 SELECT $1,$2,auth->>'client_id',auth->>'redirect_uri',COALESCE(auth->>'code_challenge',''),
  COALESCE(auth->>'code_challenge_method',''),clock_timestamp()+interval '10 minutes'
 FROM consumed JOIN oidc_requests AS request ON request.id=consumed.request_id
 CROSS JOIN LATERAL (SELECT COALESCE(request.data::jsonb->'auth',request.data::jsonb->'Auth') AS auth) AS value
 WHERE request.expires_at>clock_timestamp() AND request.revision=$4
 RETURNING hash
)
SELECT request_id FROM consumed CROSS JOIN recorded`

// transactGrant 在相同的事务中，验证一个代码并颁发其凭据
func (s *Storage) transactGrant(
	ctx context.Context, req op.TokenRequest, data *TokenData, initial bool, work func(database.Transaction, *grantClient) error,
) error {
	r, _ := req.(*Request)
	var missed bool
	err := transactTokenIssuance(ctx, func(tx database.Transaction) error {
		client, err := lockGrant(ctx, tx, data, initial)
		if err != nil {
			return err
		}
		if r == nil || r.codeHash == "" {
			return work(tx, client)
		}

		// 在锁定账号和应用后，获取代码
		var id string
		err = tx.QueryRowContext(ctx, consumeAuthCode, r.codeHash, r.codeFamily, r.ID, r.revision).Scan(&id)
		if err != nil {
			missed = errors.Is(err, sql.ErrNoRows)
			return grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.code.claim")
		}
		return work(tx, client)
	})
	if !missed {
		return err
	}

	// 在事务释放连接后，解决竞争性的兑换问题
	if issuance := currentTokenIssuance(ctx); issuance != nil {
		issuance.unclaimedCode = r
		return err
	}
	return s.rejectCompetingCode(ctx, r)
}

// rejectCompetingCode 在撤销其家族关系之前，重新检查原始交换绑定
func (s *Storage) rejectCompetingCode(ctx context.Context, r *Request) error {
	used, err := readCodeRedemption(ctx, r.codeHash)
	if err != nil {
		return err
	}
	if used.Auth.ClientID != r.Auth.ClientID || used.Auth.RedirectURI != r.Auth.RedirectURI ||
		used.Auth.CodeChallenge != r.Auth.CodeChallenge || used.Auth.CodeChallengeMethod != r.Auth.CodeChallengeMethod {
		return protocol.ErrInvalidGrant()
	}
	return s.rejectCodeReplay(ctx, used)
}

// readCodeRedemption 加载适量的已使用代码以验证其原始交换参数
func readCodeRedemption(ctx context.Context, hash string) (*Request, error) {
	r := &Request{codeReplay: true}
	query := builder.Postgres().Select("family", "client_id", "redirect_uri", "code_challenge", "code_challenge_method").From("oidc_code_redemptions").
		Where(builder.Eq{"hash": hash}.And(builder.Expr("expires_at>clock_timestamp()")))
	err := database.ScanBuilder(ctx, database.ForContext(ctx).DB().DB, query,
		&r.codeFamily, &r.Auth.ClientID, &r.Auth.RedirectURI, &r.Auth.CodeChallenge, &r.Auth.CodeChallengeMethod,
	)
	if err != nil {
		return nil, grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.code.redemption")
	}
	return r, nil
}

// SaveAuthCode 为已完成的请求持续存储哈希后的授权码
func (s *Storage) SaveAuthCode(ctx context.Context, id, code string) error {
	r, e := s.Request(ctx, id)
	if e != nil {
		return e
	}
	if !r.Done() || r.NativeConnectionID != "" {
		return apperrors.ErrInteractionIncomplete
	}
	return storeAuthCode(ctx, database.ForContext(ctx).DB().DB, id, code)
}

// storeAuthCode 记录一个代码的期限从数据库时钟开始计算
func storeAuthCode(ctx context.Context, tx database.Transaction, id, code string) error {
	const query = `INSERT INTO oidc_codes(hash,request_id,expires_at) VALUES($1,$2,clock_timestamp()+$3*interval '1 second')
		ON CONFLICT (request_id) DO NOTHING`
	result, err := tx.ExecContext(ctx, query, security.Digest(code), id, int64(authorisationCodeLifetime/time.Second))
	if err != nil {
		return err
	}

	// 未命中可兑换的记录时按交互已被使用返回，防止重复签发
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return apperrors.ErrInteractionConsumed
	}
	return err
}

// DeleteAuthRequest 删除已完成的 OIDC 授权请求
func (s *Storage) DeleteAuthRequest(ctx context.Context, id string) error {
	var connection database.Transaction = database.ForContext(ctx).DB().DB
	if issuance := currentTokenIssuance(ctx); issuance != nil {
		connection = database.TransactionOf(issuance.session)
	}
	_, e := database.ExecBuilder(ctx, connection, builder.Postgres().Delete(builder.Eq{"id": id}).From("oidc_requests"))
	return e
}
