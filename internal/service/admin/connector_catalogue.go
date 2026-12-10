package admin

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	"xorm.io/xorm"
)

// connectorGroups 定义服务目录中显示的能力组
var connectorGroups = map[string][]string{
	"messaging": {"email", "sms"}, "security": {"captcha", "breach"}, "storage": {"avatar"}, "events": {"webhook"},
}

const maximumConnectorSelection = 100
const maximumConnectorIDLength = 128

// connectorFilters 存储经过验证的目录和有限选择过滤器
type connectorFilters struct {
	CatalogueOptions
	platforms  bool
	category   []string
	capability string
	enabled    string
	ids        []string
}

// connectorListOptions 仅读取声明的目录字段和选择查询字段
func connectorListOptions(values url.Values, platforms bool) (connectorFilters, error) {
	keys := []string{"capability", "enabled", "ids"}
	if !platforms {
		keys = append(keys, "category")
	}
	options, err := ParseCatalogueOptions(values, keys...)
	if err != nil {
		return connectorFilters{}, err
	}
	if values.Get("sort") == "" {
		options.order = "created_at ASC, id ASC"
	}

	filters := connectorFilters{CatalogueOptions: options, platforms: platforms, capability: values.Get("capability"), enabled: values.Get("enabled")}
	if category := values.Get("category"); category != "" && category != "all" {
		filters.category = connectorGroups[category]
		if len(filters.category) == 0 {
			return connectorFilters{}, apperrors.WithField(apperrors.ErrRequestInvalid, "category")
		}
	}

	// 校验启用状态筛选值后再交给查询层
	if filters.enabled != "" && filters.enabled != "true" && filters.enabled != "false" {
		return connectorFilters{}, apperrors.WithField(apperrors.ErrRequestInvalid, "enabled")
	}
	if filters.capability != "" && !connectorCapabilityExists(filters.capability, platforms) {
		return connectorFilters{}, apperrors.WithField(apperrors.ErrRequestInvalid, "capability")
	}
	filters.ids, err = connectorSelectionIDs(values.Get("ids"))
	return filters, err
}

// connectorCapabilityExists 验证某个作用域是否提供了请求的能力
func connectorCapabilityExists(capability string, platforms bool) bool {
	for _, driver := range connectorCatalogueDrivers(platforms) {
		if driver.Capability == capability {
			return true
		}
	}
	return false
}

// connectorSelectionIDs 验证明确选中的连接器列表
func connectorSelectionIDs(raw string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > maximumConnectorSelection*(maximumConnectorIDLength+1)-1 || !utf8.ValidString(raw) {
		return nil, apperrors.WithField(apperrors.ErrRequestInvalid, "ids")
	}
	ids := strings.Split(raw, ",")
	if len(ids) > maximumConnectorSelection {
		return nil, apperrors.WithField(apperrors.ErrRequestInvalid, "ids")
	}
	for _, id := range ids {
		if len(id) == 0 || len(id) > maximumConnectorIDLength || strings.TrimSpace(id) != id || strings.ContainsRune(id, 0) {
			return nil, apperrors.WithField(apperrors.ErrRequestInvalid, "ids")
		}
	}
	return ids, nil
}

// connectorCatalogueDrivers 列出所选目录可用的驱动程序
func connectorCatalogueDrivers(platforms bool) []connector.Driver {
	drivers := []connector.Driver{}
	for _, driver := range connector.Catalogue() {
		if (driver.Kind == "wechat" || driver.Kind == "alipay") == platforms {
			drivers = append(drivers, driver)
		}
	}
	return drivers
}

// connectorDirectoryQuery 在当前快照中应用常见的目录和选择器约束
func connectorDirectoryQuery(query *xorm.Session, filters connectorFilters) *xorm.Session {
	if filters.platforms {
		query.Where("kind IN ('wechat','alipay')")
	} else {
		query.Where("kind NOT IN ('wechat','alipay')")
	}
	if filters.pattern != "" {
		query.And("(name ILIKE ? OR id ILIKE ?)", filters.pattern, filters.pattern)
	}
	if filters.capability != "" {
		query.And("capability=?", filters.capability)
	}
	if filters.enabled != "" {
		query.And("enabled=?", filters.enabled == "true")
	}
	if len(filters.ids) != 0 {
		query.In("id", filters.ids)
	}
	return query
}

// connectorDirectoryCounts 独立于所选目录类别，统计过滤后的功能
func connectorDirectoryCounts(tx *xorm.Session, filters connectorFilters) (map[string]int64, error) {
	var rows []struct {
		Capability string
		Total      int64
	}
	query := connectorDirectoryQuery(tx, filters).Table("connectors").Select("capability, count(*) AS total").GroupBy("capability")
	if err := query.Find(&rows); err != nil {
		return nil, err
	}
	counts := make(map[string]int64, len(rows))
	for _, row := range rows {
		counts[row.Capability] = row.Total
	}
	return counts, nil
}

// connectorDirectoryPage 将受限制的连接器行转换为公共投影
func connectorDirectoryPage(tx *xorm.Session, filters connectorFilters) ([]connector.Public, error) {
	rows := []connector.Record{}
	query := connectorDirectoryQuery(tx, filters)
	if len(filters.category) != 0 {
		query.In("capability", filters.category)
	}
	page := filters.page
	if err := query.OrderBy(filters.order).Limit(page.Size, page.Offset()).Find(&rows); err != nil {
		return nil, err
	}
	items := make([]connector.Public, 0, len(rows))
	for _, row := range rows {
		item, err := row.Public()
		if err != nil {
			return nil, apperrors.WithCause(apperrors.ErrConnectorCredentialsUnavailable, err)
		}
		items = append(items, item)
	}
	return items, nil
}

// ConnectorDirectory 描述了一个经过过滤的页面，包含可用的驱动程序和功能
type ConnectorDirectory struct {
	// 结果包含选定的连接器和总数
	model.PageResult
	// Drivers 列出可用的驱动程序描述
	Drivers []connector.Driver
	// CapabilityCounts 按能力统计匹配的连接器
	CapabilityCounts map[string]int64
}

// ListConnectors 加载一个带有公共连接器及驱动程序元数据的有限目录
func ListConnectors(ctx context.Context, engine *xorm.Engine, values url.Values, platforms bool) (*ConnectorDirectory, error) {
	filters, err := connectorListOptions(values, platforms)
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.connectors.query")
	}

	var items []connector.Public
	var counts map[string]int64

	// 在同一读取快照内获取列表与分类计数，使管理页的两处数字一致
	err = database.InspectSnapshot(ctx, engine, func(tx *xorm.Session) error {
		var err error
		items, err = connectorDirectoryPage(tx, filters)
		if err != nil {
			return err
		}
		counts, err = connectorDirectoryCounts(tx, filters)
		return apperrors.WithContext(err, "admin.connectors.counts")
	})
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.connectors.list")
	}

	var total int64
	for capability, count := range counts {
		if len(filters.category) == 0 || slices.Contains(filters.category, capability) {
			total += count
		}
	}
	return &ConnectorDirectory{
		Page: filters.page, Items: items, Total: total,
		Drivers: connectorCatalogueDrivers(platforms), CapabilityCounts: counts,
	}, nil
}
