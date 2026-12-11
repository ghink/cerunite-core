package handler

import (
	"context"
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/handler/middleware"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"github.com/gofiber/fiber/v3"
)

// browserAPIPath 安装账号和管理员浏览器 API
const browserAPIPath = "/api/v1"

// personalAPIPath 使用个人访问令牌授权 API
const personalAPIPath = "/personal/v1"

// nativeAPIPath 挂载平台客户端会话路由
const nativeAPIPath = "/native/v1"

// browserAuthRouteGroup 前缀账号身份验证操作
const browserAuthRouteGroup = "/auth"

// administratorAuthRouteGroup 前缀管理员 身份验证 操作
const administratorAuthRouteGroup = "/admin-auth"

// sessionRoute 读取选定受众的当前会话信息
const sessionRoute = "/session"

// accountRouteGroup 标记已登录账号的操作
const accountRouteGroup = "/account"

// administratorRouteGroup 浏览器管理员操作
const administratorRouteGroup = "/admin"

// accountAvatarRoute 在账号资源中定位头像
const accountAvatarRoute = "/avatar"

// administratorUserRoutePrefix 介绍管理员的目标账号标识符
const administratorUserRoutePrefix = "/users/"

// administratorAvatarRoute 访问选定账号上的头像
const administratorAvatarRoute = "/users/:uid/avatar"

// managementRouteGroup 前缀 machine credential 和管理资源操作
const managementRouteGroup = "/management"

// managementTokenRoute 用无证书令牌交换管理凭据
const managementTokenRoute = "/management/token"

// managementRevokeRoute 使管理令牌无效
const managementRevokeRoute = "/management/revoke"

// issuerDiscoveryPath 服务开放 ID 提供者配置文档
const issuerDiscoveryPath = "/.well-known/openid-configuration"

// errorFormat 表示导致请求失败的方案
type errorFormat uint8

const (
	accountErrorFormat errorFormat = iota
	nativeErrorFormat
	machineOAuthErrorFormat
	issuerOAuthErrorFormat
)

// routePolicy 指定请求正文上限、错误响应格式和被拒请求的审计范围
type routePolicy struct {
	rejection        middleware.RejectionAudit
	errors           errorFormat
	avatarBytes      bool
	templateSettings bool
}

// routePolicyKey 在请求上下文中识别 HTTP 路由策略
type routePolicyKey struct{}

// bindRoutePolicy 在请求到达身份验证和主体验证之前，选择路由策略
func bindRoutePolicy(ctx context.Context, c fiber.Ctx) context.Context {
	policy := classifyRoute(c.Method(), c.Path())
	ctx = middleware.WithRejectionAudit(ctx, policy.rejection)
	return context.WithValue(ctx, routePolicyKey{}, policy)
}

// policyForRequest 返回选定的策略，或识别早期监听器的失败
func policyForRequest(c fiber.Ctx) routePolicy {
	if policy, ok := c.Context().Value(routePolicyKey{}).(routePolicy); ok {
		return policy
	}
	return classifyRoute(c.Method(), c.Path())
}

// classifyRoute 应用已注册 HTTP 路由组的协议和审计策略
func classifyRoute(method, path string) routePolicy {
	var policy routePolicy

	// 先识别请求属于哪类接口，再选择匹配的身份验证和错误响应约定
	resource, browser := strings.CutPrefix(path, browserAPIPath)

	switch {
	case browser && (withinRouteGroup(resource, browserAuthRouteGroup) || withinRouteGroup(resource, administratorAuthRouteGroup)):
		policy.rejection.Scope = middleware.AuditAuthentication
		_, action, _ := strings.Cut(resource[1:], "/")
		policy.rejection.SessionProbe = method == fiber.MethodGet && action == strings.TrimPrefix(sessionRoute, "/")
	case browser && strings.HasPrefix(resource, "/"):
		policy.rejection.Scope = middleware.AuditBrowser
		policy.avatarBytes = method == fiber.MethodPost && avatarUploadPath(resource)
		policy.templateSettings = templateSettingsWrite(method, resource)
	case withinRouteGroup(path, personalAPIPath):
		policy.rejection.Scope = middleware.AuditPersonal

	case withinRouteGroup(path, managementRouteGroup):
		policy.rejection.Scope = middleware.AuditManagement
		if path == managementTokenRoute || path == managementRevokeRoute {
			policy.errors = machineOAuthErrorFormat
		}
	case withinRouteGroup(path, nativeAPIPath):
		policy.errors = nativeErrorFormat
	case path == issuerDiscoveryPath || slices.Contains(issuerProtocolPaths[:], strings.TrimRight(path, "/")):
		policy.errors = issuerOAuthErrorFormat
	}

	return policy
}

// templateSettingsWrite 只为可编辑多语言邮件模板的管理操作提高正文上限
func templateSettingsWrite(method, resource string) bool {
	resource = strings.TrimSuffix(resource, "/")
	if method == fiber.MethodPost {
		return resource == "/admin/clients"
	}
	if method != fiber.MethodPatch {
		return false
	}
	if resource == "/admin/settings" {
		return true
	}
	id, found := strings.CutPrefix(resource, "/admin/clients/")
	return found && id != "" && !strings.Contains(id, "/")
}

// withinRouteGroup 仅在路径片段的边界处与某个组匹配
func withinRouteGroup(path, group string) bool {
	rest, ok := strings.CutPrefix(path, group)
	return ok && strings.HasPrefix(rest, "/")
}

// avatarUploadPath 匹配账号和管理员二元上传路由
func avatarUploadPath(path string) bool {
	if resource, ok := strings.CutPrefix(path, accountRouteGroup); ok && resource == accountAvatarRoute {
		return true
	}

	group, ok := strings.CutPrefix(path, administratorRouteGroup)
	if !ok {
		return false
	}
	account, ok := strings.CutPrefix(group, administratorUserRoutePrefix)
	if !ok {
		return false
	}
	uid, ok := strings.CutSuffix(account, accountAvatarRoute)
	return ok && security.ValidUID(uid)
}
