package model

import "time"

// AccountDeletionRequest 存储账号删除审查记录和保留的公共标识符
type AccountDeletionRequest struct {
	// ID 标识存储的记录
	ID string `xorm:"pk text 'id'" json:"id"`
	// UserID 将待处理的请求与账号关联，直到删除私钥问题得到解决
	UserID *string `xorm:"uuid 'user_id'" json:"-"`
	// UserUID 通过公共标识符识别请求删除的账号
	UserUID string `xorm:"varchar(12) 'user_uid'" json:"user_uid"`
	// Status 记录删除审核状态
	Status string `xorm:"text 'status'" json:"status"`
	// RejectionReason 包含对被拒绝的删除请求的解释
	RejectionReason string `xorm:"text 'rejection_reason'" json:"rejection_reason"`
	// ReviewerUID 标识审查删除请求的管理员身份
	ReviewerUID string `xorm:"text 'reviewer_uid'" json:"reviewer_uid"`
	// CreatedAt 记录资源创建的时间
	CreatedAt time.Time `xorm:"timestampz 'created_at'" json:"created_at"`
	// ReviewedAt 在删除请求被审核时记录
	ReviewedAt *time.Time `xorm:"timestampz 'reviewed_at'" json:"reviewed_at"`
	// WithdrawnAt 当删除请求被撤回时记录
	WithdrawnAt *time.Time `xorm:"timestampz 'withdrawn_at'" json:"withdrawn_at"`
}

// TableName 返回数据库表名
func (AccountDeletionRequest) TableName() string { return "account_deletion_requests" }
