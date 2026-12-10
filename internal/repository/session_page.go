package repository

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

const activeSessionSource = " FROM sessions WHERE user_id=? AND expires_at>statement_timestamp()"

const activeSessionColumns = "id,audience,authentication,method,mfa,auth_time,expires_at,created_at,ip,user_agent"

var activeSessionPageSQL = data.StrConcat(
	"SELECT page.*, tally.total FROM (SELECT count(*) AS total", activeSessionSource, ") tally",
	" LEFT JOIN LATERAL (SELECT ", activeSessionColumns, activeSessionSource,
	" ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?) page ON TRUE",
	" ORDER BY page.created_at DESC,page.id DESC",
)

// ActiveSessionPage 读取同一数据库时刻的会话元数据及其总数
func ActiveSessionPage(tx *xorm.Session, userID string, size, offset int) ([]model.Session, int64, error) {
	type sessionRow struct {
		model.Session `xorm:"extends"`
		Total         int64
	}
	var rows []sessionRow
	if err := tx.SQL(activeSessionPageSQL, userID, userID, size, offset).Find(&rows); err != nil {
		return nil, 0, err
	}

	// 即使在请求的窗口中没有会话，也保留完整的计数
	items := make([]model.Session, 0, len(rows))
	var total int64
	for _, row := range rows {
		total = row.Total
		if row.ID != "" {
			items = append(items, row.Session)
		}
	}
	return items, total, nil
}
