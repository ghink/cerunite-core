package admin

import (
	"context"
	"net/url"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// applicationSummary 提供应用列表和选择器所需的详细信息
type applicationSummary struct {
	ID                 string       `xorm:"'id'" json:"client_id"`
	Name               string       `json:"name"`
	NameI18n           content.Text `xorm:"jsonb 'name_i18n'" json:"name_i18n"`
	ApplicationType    string       `json:"application_type"`
	Kind               string       `json:"kind"`
	Disabled           bool         `json:"disabled"`
	Redirects          []string     `xorm:"jsonb" json:"redirect_uris"`
	AllowedScopes      []string     `xorm:"jsonb" json:"allowed_scopes"`
	AllowImpersonation bool         `json:"allow_impersonation"`
	CreatedAt          time.Time    `json:"created_at"`
}

// applicationPageRow 将预测的应用与同一快照的总量进行配对
type applicationPageRow struct {
	Summary applicationSummary `xorm:"extends"`
	Total   int64
}

// ListClients 通过文字搜索和稳定排序方式，列出已注册的应用程序页面
func ListClients(ctx context.Context, engine *xorm.Engine, values url.Values) (*model.PageResult, error) {
	options, err := ParseCatalogueOptions(values, "application_type", "disabled", "allow_impersonation")
	if err != nil {
		return nil, err
	}
	category := values.Get("application_type")
	if category != "" && !validApplicationType(category) {
		return nil, apperrors.WithField(apperrors.ErrRequestInvalid, "application_type")
	}
	disabled, err := catalogueFlag(values, "disabled")
	if err != nil {
		return nil, err
	}
	impersonation, err := catalogueFlag(values, "allow_impersonation")
	if err != nil {
		return nil, err
	}

	return readApplicationPage(ctx, engine, options, category, disabled, impersonation)
}

// readApplicationPage 读取同一数据库快照中的过滤后的总计和排序后的行数据
func readApplicationPage(
	ctx context.Context, engine *xorm.Engine, options CatalogueOptions, category string, disabled, impersonation *bool,
) (*model.PageResult, error) {
	// 在存储和翻译的姓名中进行匹配，同时排除动态注册元数据
	const filter = ` FROM oidc_clients WHERE NOT dynamic AND ($1::text='' OR application_type=$1)
		AND ($2::boolean IS NULL OR disabled=$2) AND ($3::boolean IS NULL OR allow_impersonation=$3)
		AND ($4::text='' OR id ILIKE $4 OR name ILIKE $4 OR EXISTS (
			SELECT 1 FROM jsonb_each_text(CASE WHEN jsonb_typeof(name_i18n)='object' THEN name_i18n ELSE '{}'::jsonb END)
			AS translated WHERE translated.value ILIKE $4))`
	const projection = "SELECT id,name,name_i18n,application_type,kind,disabled,redirects,allowed_scopes,allow_impersonation,created_at"
	statement := data.StrConcat(
		"WITH tally AS (SELECT count(*) AS total", filter, ") ",
		"SELECT page.*, tally.total FROM tally LEFT JOIN (", projection, filter, " ORDER BY ", options.order,
		" LIMIT $5 OFFSET $6) page ON TRUE ORDER BY ", options.order,
	)
	parameters := []any{category, disabled, impersonation, options.pattern, options.page.Size, options.page.Offset()}
	tx := engine.Context(ctx)
	defer tx.Close()
	var rows []applicationPageRow
	if err := tx.SQL(statement, parameters...).Find(&rows); err != nil {
		return nil, apperrors.WithContext(err, "admin.applications.list")
	}

	// 空白页面仍然保留着左连接的总计数据
	items := make([]applicationSummary, 0, len(rows))
	var total int64
	for _, row := range rows {
		total = row.Total
		item := row.Summary
		if item.ID == "" {
			continue
		}
		item.Redirects = data.MakeSliceNotNil(item.Redirects)
		item.AllowedScopes = data.MakeSliceNotNil(item.AllowedScopes)
		items = append(items, item)
	}
	return &model.PageResult{Page: options.page, Items: items, Total: total}, nil
}

// catalogueFlag 读取一个布尔过滤器，并将省略项与错误项区分开来
func catalogueFlag(values url.Values, field string) (*bool, error) {
	switch value := values.Get(field); value {
	case "":
		return nil, nil
	case "true", "false":
		flag := value == "true"
		return &flag, nil
	default:
		return nil, apperrors.WithField(apperrors.ErrRequestInvalid, field)
	}
}
