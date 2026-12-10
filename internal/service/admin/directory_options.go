package admin

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"

	"net/url"
)

// directoryOptions 读取请求的页面大小，并选择固定的稳定排序方式
func directoryOptions(values url.Values) (model.Page, string, error) {
	size := 25
	switch values.Get("page_size") {
	case "", "25":
	case "50":
		size = 50
	case "100":
		size = 100
	default:
		return model.Page{}, "", apperrors.WithField(apperrors.ErrUserFilterInvalid, "page_size")
	}

	order, err := directoryOrder(values.Get("sort"))
	if err != nil {
		return model.Page{}, "", err
	}

	// 拒绝重复的页码参数，再把页码转换为数据库分页位置
	if len(values["page"]) > 1 {
		return model.Page{}, "", apperrors.WithContext(apperrors.ErrRequestInvalid, "pagination.page")
	}
	page, err := model.ParsePage(values.Get("page"), size)
	return page, order, err
}

// directoryOrder 将每个公开的排序映射到一个确定的数据库顺序
func directoryOrder(sort string) (string, error) {
	switch sort {
	case "", "newest":
		return "created_at DESC, id DESC", nil
	case "oldest":
		return "created_at ASC, id ASC", nil
	case "name_ascending":
		return "lower(display_name) ASC, id ASC", nil
	case "name_descending":
		return "lower(display_name) DESC, id DESC", nil
	default:
		return "", apperrors.WithField(apperrors.ErrUserFilterInvalid, "sort")
	}
}
