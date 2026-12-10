package repository

import (
	"time"

	"xorm.io/xorm"
)

// PasskeySummary 描述未包含认证器数据的注册通行密钥
type PasskeySummary struct {
	// ID 标识已注册的通行密钥
	ID string `xorm:"'id'" json:"id"`
	// Name 包含该账号的通行密钥标签
	Name string `json:"name"`
	// CreatedAt 记录通行密钥注册的时间
	CreatedAt time.Time `xorm:"'created_at'" json:"created_at"`
}

// ReadPasskeySummaries 按照调用者选择的顺序读取公共通行密钥元数据
func ReadPasskeySummaries(query *xorm.Session, userID string) ([]PasskeySummary, error) {
	items := []PasskeySummary{}
	err := query.Table("credentials").Cols("id", "name", "created_at").Where("user_id = ?", userID).Find(&items)
	return items, err
}
