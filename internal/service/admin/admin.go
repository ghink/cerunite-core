// Package admin 管理实例策略、账号、应用和连接器
package admin

import (
	"context"
	"net/url"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// ListUsers 读取包含请求目录过滤条件的用户账号页面
func ListUsers(ctx context.Context, engine *xorm.Engine, values url.Values) (*model.PageResult, error) {
	page, order, err := directoryOptions(values)
	if err != nil {
		return nil, err
	}
	pattern, err := catalogueSearchPattern(values.Get("q"))
	if err != nil {
		return nil, err
	}

	disabled, disabledErr := catalogueFlag(values, "disabled")
	admin, adminErr := catalogueFlag(values, "admin")
	if disabledErr != nil || adminErr != nil {
		return nil, apperrors.ErrUserFilterInvalid
	}
	s := engine.Context(ctx)
	defer s.Close()
	return readDirectoryPage(s, page, order, pattern, disabled, admin)
}

// readDirectoryPage 读取一个快照中的过滤目录和总数
func readDirectoryPage(s *xorm.Session, page model.Page, order, pattern string, disabled, admin *bool) (*model.PageResult, error) {
	const filter = ` FROM users WHERE ($1::text='' OR uid ILIKE $1 OR email ILIKE $1 OR phone ILIKE $1 OR display_name ILIKE $1 OR
		username ILIKE $1) AND ($2::boolean IS NULL OR disabled=$2)
		AND ($3::boolean IS NULL OR admin=$3)`
	const columns = `SELECT id,uid,username,profile,email,phone,display_name,avatar_url,disabled,admin,created_at,updated_at,
		last_sign_in_at,must_change_password,registration_client_id,totp_secret<>'' AS has_totp,password_hash<>'' AS
		has_password`
	statement := data.StrConcat(
		"WITH tally AS (SELECT count(*) AS total", filter, ") SELECT page.*,tally.total FROM tally LEFT JOIN (",
		columns, filter, " ORDER BY ", order, " LIMIT $4 OFFSET $5) page ON TRUE ORDER BY ", order,
	)

	var rows []struct {
		Account     model.User `xorm:"extends"`
		Total       int64
		HasTOTP     bool `xorm:"'has_totp'"`
		HasPassword bool `xorm:"'has_password'"`
	}
	if err := s.SQL(statement, pattern, disabled, admin, page.Size, page.Offset()).Find(&rows); err != nil {
		return nil, apperrors.WithContext(err, "admin.users.list")
	}

	// 保持空窗口的总承载量，并针对每个实际账号进行项目化处理
	var count int64
	items := make([]UserSummary, 0, len(rows))
	for _, row := range rows {
		count = row.Total
		if row.Account.ID != "" {
			item := summary(row.Account)
			item.TOTPEnabled, item.HasPassword = row.HasTOTP, row.HasPassword
			items = append(items, item)
		}
	}
	return &model.PageResult{Page: page, Items: items, Total: count}, nil
}

// deliverySummary 在没有回调载荷的情况下，呈现应用注销结果
type deliverySummary struct {
	ID            int64     `xorm:"'id'" json:"id"`
	State         string    `json:"state"`
	Attempts      int       `json:"attempts"`
	LastResult    string    `xorm:"'last_result'" json:"last_result"`
	UpdatedAt     time.Time `xorm:"'updated_at'" json:"updated_at"`
	NextAttemptAt time.Time `xorm:"'next_attempt_at'" json:"next_attempt_at"`
}

// ListApplicationLogoutDeliveries 读取应用注销结果中的隐去页面内容
func ListApplicationLogoutDeliveries(ctx context.Context, engine *xorm.Engine, id string, page model.Page) ([]deliverySummary, int64, error) {
	rows := []deliverySummary{}
	tx := engine.Context(ctx)
	defer tx.Close()
	query := tx.Table("oidc_logout_jobs").Where("client_id=?", id)
	total, err := query.Cols("id", "state", "attempts", "last_result", "updated_at", "next_attempt_at").
		Desc("id").Limit(page.Size, page.Offset()).FindAndCount(&rows)
	return rows, total, resourceFailure(err, "admin.application.logout_deliveries", id)
}
