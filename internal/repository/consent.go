package repository

import (
	"context"
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/json"
	"xorm.io/builder"
)

// mergeConsentStatement 原子地合并最新的已提交授权同意行的作用域
const mergeConsentStatement = `INSERT INTO consents(user_id,client_id,scopes) VALUES($1,$2,$3::jsonb)
	ON CONFLICT(user_id,client_id) DO UPDATE SET scopes=(
		SELECT COALESCE(jsonb_agg(scope ORDER BY scope),'[]'::jsonb) FROM (
			SELECT DISTINCT jsonb_array_elements_text(consents.scopes || EXCLUDED.scopes) AS scope
		) AS combined
	)`

// MergeConsent 在调用者的现有事务中进行授权同意的累积
func MergeConsent(ctx context.Context, tx database.Transaction, userID, clientID string, scopes []string) error {
	owned := append([]string{}, scopes...)
	slices.Sort(owned)
	encoded, err := json.Marshal(slices.Compact(owned))
	if err == nil {
		_, err = tx.ExecContext(ctx, mergeConsentStatement, userID, clientID, string(encoded))
	}
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "consent.merge")
}

// ConsentCovers 检查记录的作用域，如果没有授权同意，则返回 sql.ErrNoRows
func ConsentCovers(ctx context.Context, db database.Transaction, userID, clientID string, scopes []string) (bool, error) {
	var raw string
	query := builder.Postgres().Select("scopes::text").From("consents").Where(builder.Eq{"user_id": userID, "client_id": clientID})
	if err := database.ScanBuilder(ctx, db, query, &raw); err != nil {
		return false, err
	}
	var approved []string
	if err := json.Unmarshal([]byte(raw), &approved); err != nil {
		return false, apperrors.WithContext(err, "consent.decode")
	}

	// 已批准的范围必须覆盖本次请求的每一项，新增范围需要重新取得同意
	for _, scope := range scopes {
		if !slices.Contains(approved, scope) {
			return false, nil
		}
	}
	return true, nil
}
