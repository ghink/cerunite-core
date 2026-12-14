package repository

import (
	"context"

	"git.ghink.net/ghink/cerunite-core/internal/model"
)

// AuditContext 包含用于审计记录的有界请求元数据
type AuditContext struct {
	// RequestID 标识产生该事件的请求
	RequestID string `json:"request_id"`
	// UserAgent 标识该请求所报告的客户端软件
	UserAgent string `json:"user_agent"`
	// ClientID 将审计结果分配给一个已验证的应用
	ClientID string `json:"client_id"`
	// Credential 包含已隐去的审计归属信息，用于经过认证的 bearer 或 Basic 凭据
	Credential AuditCredential `json:"-"`
	// LoginTarget 在登录失败的情况下解析的账号
	LoginTarget string `json:"-"`
}

// AuditCredentialKind 标识用于请求归属的凭据族
type AuditCredentialKind string

const (
	// AuditManagementCredential 标识机器管理归属
	AuditManagementCredential AuditCredentialKind = "management"
	// AuditPersonalCredential 标识个人持有者归属
	AuditPersonalCredential AuditCredentialKind = "personal"
)

// AuditCredential 包含公共凭据身份及其审计操作者
type AuditCredential struct {
	// ID 标识凭据，但不携带其凭证或秘密
	ID string
	// Actor 标识凭据所关联的已认证账号或机器
	Actor string
	// Kind 标识凭据族
	Kind AuditCredentialKind
}

// auditKey 在请求上下文中识别不可变的审计归属信息
type auditKey struct{}

// WithAuditContext 附加请求审计元数据的不可变副本
func WithAuditContext(ctx context.Context, value AuditContext) context.Context {
	return context.WithValue(ctx, auditKey{}, value)
}

// RequestAuditContext 返回当前审计元数据，但不授予请求权限
func RequestAuditContext(ctx context.Context) AuditContext {
	value, _ := ctx.Value(auditKey{}).(AuditContext)
	return value
}

// AuditRecord 使用请求元数据构建有界审计记录
func AuditRecord(ctx context.Context, actor, target, event, ip string) *model.Audit {
	record := &model.Audit{Actor: actor, Target: target, Event: event, IP: ip, Outcome: "success"}
	metadata := RequestAuditContext(ctx)
	record.RequestID, record.UserAgent, record.ClientID = metadata.RequestID, metadata.UserAgent, metadata.ClientID
	return record
}

// WithAuditClient 在调用者的审计元数据不变的情况下，附加客户端归属信息
func WithAuditClient(ctx context.Context, id string) context.Context {
	value := RequestAuditContext(ctx)
	value.ClientID = id
	return WithAuditContext(ctx, value)
}

// WithAuditCredential 将经过认证的凭据的审计属性隐藏起来，不暴露其秘密
func WithAuditCredential(ctx context.Context, credential AuditCredential) context.Context {
	value := RequestAuditContext(ctx)
	value.Credential = credential
	return WithAuditContext(ctx, value)
}

// WithAuditLoginTarget 记录失败的登录审计中解析的账号信息
func WithAuditLoginTarget(ctx context.Context, uid string) context.Context {
	value := RequestAuditContext(ctx)
	value.LoginTarget = uid
	return WithAuditContext(ctx, value)
}
