package logout

import (
	"context"
	"net/url"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// readReceiptTargets 填充一个通知页面并返回其继续光标
func readReceiptTargets(ctx context.Context, tx database.Transaction, r receipt, p *page) (string, bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT r.sid,r.frontchannel_uri FROM oidc_rp_sessions r JOIN oidc_clients c ON c.id=r.client_id
 WHERE r.subject=$1 AND r.session_id=$2 AND r.sid>$3 AND r.ended_at BETWEEN $4 AND $5
  AND r.frontchannel_uri<>'' AND r.frontchannel_uri=c.frontchannel_logout_uri
  AND r.frontchannel_version=c.frontchannel_logout_version AND r.expires_at>clock_timestamp()
 ORDER BY r.sid LIMIT 21`, r.Subject, r.Session, r.Cursor, r.Since, r.Until)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	cursor, more := "", false

	// 多读取一行来判断是否还有下一页，该行留到下一页使用
	for rows.Next() {
		var sid, raw string
		if err := rows.Scan(&sid, &raw); err != nil {
			return "", false, err
		}
		if len(p.Targets) == pageSize {
			more = true
			break
		}
		u, err := url.Parse(raw)
		if err != nil || Origin(raw) == "" {
			return "", false, apperrors.ErrLogoutURLInvalid
		}

		q := u.Query()
		q.Set("iss", config.Get().URLs.API)
		q.Set("sid", sid)
		u.RawQuery = q.Encode()
		p.Targets = append(p.Targets, target{u.String(), Origin(raw)})
		cursor = sid
	}
	return cursor, more, rows.Err()
}

// continueReceipt 在调用者事务中创建下一个有界回执
func continueReceipt(ctx context.Context, tx database.Transaction, r receipt, binding, cursor string) (string, error) {
	next := security.Token()
	_, err := database.ExecBuilder(ctx, tx, builder.Postgres().
		Insert(builder.Eq{
			"hash":          security.Digest(next),
			"binding_hash":  binding,
			"subject":       r.Subject,
			"session_id":    r.Session,
			"started_at":    r.Since,
			"ended_before":  r.Until,
			"cursor_sid":    cursor,
			"return_url":    r.Return,
			"return_client": r.Client,
			"locale":        r.Locale,
			"expires_at":    builder.Expr("clock_timestamp()+interval '90 seconds'"),
		}).Into("oidc_logout_receipts"))
	if err != nil {
		return "", err
	}
	return data.StrConcat(config.Get().URLs.API, "/logout/complete?ticket=", next), nil
}
