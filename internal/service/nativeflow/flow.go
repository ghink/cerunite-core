// Package nativeflow 定义原生登录使用场景的输入和输出
package nativeflow

// Proof 标识一个原生交互，并将其访问权限绑定到原始验证者
type Proof struct {
	// Handle 标识原生交互
	Handle string
	// ClientID 标识发起交互的应用
	ClientID string
	// Verifier 证明拥有原始的 PKCE 验证器
	Verifier string
}

// Result 报告当前原生登录状态以及完成时的单次使用代码
type Result struct {
	// Status 记录交互是待处理、被拒绝还是已完成
	Status string
	// Code 在完成后持有一次性授权码
	Code string
	// State 标识原始应用请求
	State string
	// RedirectURI 记录已注册的应用回调
	RedirectURI string
	// ExpiresIn 记录代码的生命周期（以秒为单位）
	ExpiresIn int
}

// BeginInput 包含平台凭证和请求的本地登录参数
type BeginInput struct {
	// ClientID 标识请求登录的公共应用
	ClientID string
	// ConnectionID 标识其配置好的小程序连接
	ConnectionID string
	// Code 包含一次性平台登录代码
	Code string
	// RedirectURI 选择已注册的应用回调
	RedirectURI string
	// Challenge 将结果投递与原始的 PKCE 验证器绑定
	Challenge string
	// Nonce 将颁发的 ID 令牌绑定到原生客户端
	Nonce string
	// State 将回调绑定到原生登录尝试中
	State string
	// Scopes 列出请求的身份范围
	Scopes []string
}

// Peer 包含通过原生会话记录的请求元数据
type Peer struct {
	// Address 提供在传输层选定的连接地址
	Address string
	// UserAgent 描述执行请求的客户端
	UserAgent string
}

// Started 报告为已验证的平台账号创建的本地交互
type Started struct {
	// Handle 用于结果查询和取消的互动标识
	Handle string
	// ExpiresIn 记录交互生命周期（以秒为单位）
	ExpiresIn int
	// Status 记录交互是否需要更多输入或已经准备就绪
	Status string
}
