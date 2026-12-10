package repository

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// ApplicationGrant 描述账号的现有应用授权
type ApplicationGrant struct {
	// ClientID 标识应用
	ClientID string `json:"client_id" xorm:"'client_id'"`
	// Name 包含默认应用名称
	Name string `json:"name"`
	// NameI18n 根据语言标签存储本地化的应用名称
	NameI18n content.Text `json:"name_i18n" xorm:"'name_i18n' json"`
	// Scopes 列出该账号已授权的权限
	Scopes []string `json:"scopes" xorm:"json"`
	// CreatedAt 在账号授权访问时记录
	CreatedAt time.Time `json:"created_at"`
	// Protocol 确认用于授权的协议
	Protocol string `json:"protocol"`
}

const grantColumns = "SELECT c.id AS client_id,c.name,c.name_i18n,s.scopes,s.created_at,'oidc' AS protocol "
const grantSource = "FROM consents s JOIN oidc_clients c ON c.id=s.client_id WHERE s.user_id=?"
const grantOrder = " ORDER BY s.created_at DESC,s.client_id DESC"

var countApplicationGrantsSQL = data.StrConcat("SELECT count(*) AS total ", grantSource)

// CountApplicationGrants 统计账号当前的应用授权情况
func CountApplicationGrants(session *xorm.Session, userID string) (int64, error) {
	var result struct{ Total int64 }
	_, err := session.SQL(countApplicationGrantsSQL, userID).Get(&result)
	return result.Total, err
}

var applicationGrantPageSQL = data.StrConcat(
	"WITH count AS (SELECT count(*) AS total ", grantSource, ") ",
	"SELECT page.*, count.total FROM count LEFT JOIN LATERAL (", grantColumns, grantSource, grantOrder,
	" LIMIT ? OFFSET ?) page ON TRUE", " ORDER BY page.created_at DESC,page.client_id DESC",
)

// ApplicationGrantPage 从某个 PostgreSQL 快照中读取总数据和有限窗口数据
func ApplicationGrantPage(session *xorm.Session, userID string, size, offset int) ([]ApplicationGrant, int64, error) {
	type grantRow struct {
		ApplicationGrant `xorm:"extends"`
		Total            int64
	}
	// 即使请求的页面为空，左连接仍然保留总数
	var rows []grantRow
	if err := session.SQL(applicationGrantPageSQL, userID, userID, size, offset).Find(&rows); err != nil {
		return nil, 0, err
	}

	items := make([]ApplicationGrant, 0, len(rows))
	var total int64
	for _, row := range rows {
		total = row.Total
		if row.ClientID != "" {
			items = append(items, row.ApplicationGrant)
		}
	}
	return items, total, nil
}
