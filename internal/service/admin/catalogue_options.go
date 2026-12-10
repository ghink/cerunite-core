package admin

import (
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/data"
)

// CatalogueOptions 为管理员目录携带经过验证的分页、排序和搜索控制功能
type CatalogueOptions struct {
	page    model.Page
	order   string
	pattern string
}

// Page 返回目录中选定的页面
func (options CatalogueOptions) Page() model.Page { return options.page }

// ParseCatalogueOptions 验证已接受的查询密钥、页面大小、排序和字面搜索文本
func ParseCatalogueOptions(values url.Values, filters ...string) (CatalogueOptions, error) {
	for key, entries := range values {
		common := key == "page" || key == "page_size" || key == "q" || key == "sort"
		if len(entries) != 1 || (!common && !slices.Contains(filters, key)) {
			return CatalogueOptions{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.catalogue.query")
		}
	}

	// 解决有限的页面大小问题并排序顺序
	size := 25
	switch values.Get("page_size") {
	case "", "25":
	case "50":
		size = 50
	case "100":
		size = 100
	default:
		return CatalogueOptions{}, apperrors.WithField(apperrors.ErrRequestInvalid, "page_size")
	}
	page, err := model.ParsePage(values.Get("page"), size)
	if err != nil {
		return CatalogueOptions{}, err
	}
	order, err := catalogueOrder(values.Get("sort"))
	if err != nil {
		return CatalogueOptions{}, err
	}

	pattern, err := catalogueSearchPattern(values.Get("q"))
	if err != nil {
		return CatalogueOptions{}, err
	}
	return CatalogueOptions{page: page, order: order, pattern: pattern}, nil
}

// catalogueOrder 为两个目录选择一种固定的顺序，并采用独特的决胜规则
func catalogueOrder(sort string) (string, error) {
	switch sort {
	case "", "newest":
		return "created_at DESC, id DESC", nil
	case "oldest":
		return "created_at ASC, id ASC", nil
	case "name_ascending":
		return "lower(name) ASC, id ASC", nil
	case "name_descending":
		return "lower(name) DESC, id DESC", nil
	default:
		return "", apperrors.WithField(apperrors.ErrRequestInvalid, "sort")
	}
}

// catalogueSearchPattern 校验目录搜索文本，并转义 LIKE 模式字符以按字面值匹配
func catalogueSearchPattern(value string) (string, error) {
	query := strings.TrimSpace(value)
	if query == "" {
		return "", nil
	}
	if !utf8.ValidString(query) || strings.ContainsRune(query, 0) {
		return "", apperrors.WithField(apperrors.ErrRequestInvalid, "q")
	}
	if utf8.RuneCountInString(query) > 200 {
		return "", apperrors.ErrSearchTextTooLong
	}
	return data.StrConcat("%", strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query), "%"), nil
}
