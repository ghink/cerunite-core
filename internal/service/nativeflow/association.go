package nativeflow

import (
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
)

// AssociationInput 验证本地交互并为其下一个账号关联操作提供信息
type AssociationInput struct {
	// Handle 标识原生交互
	Handle string
	// ClientID 标识发起交互的应用
	ClientID string
	// Verifier 证明拥有原始的 PKCE 验证器
	Verifier string
	// Action 选择下一个关联操作
	Action string
	// Identifier 验证正在验证的联系地址
	Identifier string
	// CodeID 标识联系验证质询
	CodeID string
	// Code 持有联系挑战回答或第二因素凭证
	Code string
	// Confirmation 授权所选的账号创建或链接操作
	Confirmation string
}

// Association 记录待定关联的结果及任何公开信息
type Association struct {
	// Status 记录关联是处于待处理状态还是已准备就绪
	Status string
	// Step 标识当前的验证或确认步骤
	Step string
	// Client 在待处理的交互过程中描述请求的应用程序
	Client AssociationClient
	// Platform 标识已验证的小程序提供方
	Platform string
	// Scopes 列出所需的授权作用域
	Scopes []string
	// Identifier 包含此步骤所选的联系地址
	Identifier string
	// CodeID 标识一个未解决的联系质询
	CodeID string
	// Confirmation 在发放时持有一次性账号确认信息
	Confirmation string
	// Account 在确认了账号的所有权之后，描述该账号的情况
	Account *AssociationAccount
}

// AssociationClient 描述用户正在确认访问权限的应用程序
type AssociationClient struct {
	// ID 标识请求的应用程序
	ID string
	// Name 提供其默认显示名称
	Name string
	// NameI18n 包含其翻译后的显示名称
	NameI18n content.Text
	// Branding 包含公共外观和策略链接
	Branding model.ApplicationBranding
}

// AssociationAccount 标识用户可以关联的账号
type AssociationAccount struct {
	// UID 公共账号标识符
	UID string
	// DisplayName 在确认过程中显示的名称
	DisplayName string
}
