package model

import (
	"strconv"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// MaximumPage 该列表能接受的最高页码是多少？
const MaximumPage = 100000

// Page 标识列表中的一页，每页包含固定数量的记录
type Page struct {
	// Number 统计页码
	Number int
	// Size 说明一页中包含多少条记录
	Size int
}

// PageResult 包含选定的记录及分页前的数量
type PageResult struct {
	// Page 标识选定的记录窗口
	Page Page
	// Items 按查询顺序包含记录
	Items any
	// Total 统计所有与查询条件匹配的记录
	Total int64
}

// ParsePage 验证提供的页码，或选择第一页
func ParsePage(value string, size int) (Page, error) {
	number := 1
	if value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > MaximumPage {
			return Page{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "pagination.page")
		}
		number = parsed
	}

	return Page{Number: number, Size: size}, nil
}

// Offset 返回页面之前的记录数
func (p Page) Offset() int {
	return (p.Number - 1) * p.Size
}
