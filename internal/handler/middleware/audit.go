package middleware

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/requestid"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/transport/httpfault"
)

// AuditScope 标识处理被拒绝请求的服务边界
type AuditScope uint8

const (
	// AuditBrowser 记录普通账号 API 拒绝情况
	AuditBrowser AuditScope = iota + 1
	// AuditAuthentication 记录登录和权限提升拒绝情况
	AuditAuthentication
	// AuditPersonal 记录被拒绝的个人主体操作
	AuditPersonal
	// AuditManagement 记录被拒绝的机器管理操作
	AuditManagement
)

// RejectionAudit 描述记录被拒绝请求的路由策略
type RejectionAudit struct {
	// Scope 选择请求的事件类别
	Scope AuditScope
	// SessionProbe 省略了匿名浏览器会话可用性探测
	SessionProbe bool
}

// rejectionAuditKey 标识路由拒绝的审计策略
type rejectionAuditKey struct{}

// WithRejectionAudit 在不改变审计归属的情况下，绑定该路由的策略审计
func WithRejectionAudit(ctx context.Context, policy RejectionAudit) context.Context {
	return context.WithValue(ctx, rejectionAuditKey{}, policy)
}

// AuditContext 附加审计元数据并记录被拒绝的身份验证操作
func AuditContext(c fiber.Ctx) error {
	requestID := requestid.FromContext(c)
	if len(requestID) > 128 {
		requestID = ""
	}
	ua := auditUserAgent(c.Get("User-Agent"))
	c.SetContext(repository.WithAuditContext(c.Context(), repository.AuditContext{RequestID: requestID, UserAgent: ua}))

	err := c.Next()
	policy, _ := c.Context().Value(rejectionAuditKey{}).(RejectionAudit)
	personal := policy.Scope == AuditPersonal
	management := policy.Scope == AuditManagement
	if policy.Scope == 0 || (err == nil && !(management && c.Response().StatusCode() >= 400)) {
		return err
	}
	code := failureStatus(c, err)
	if skipFailureAudit(policy.SessionProbe, err, code) {
		return err
	}

	// 记录被拒绝的操作及其经过验证的操作者凭据
	metadata := repository.RequestAuditContext(c.Context())
	credential := metadata.Credential
	if (credential.Kind != repository.AuditPersonalCredential || !personal) &&
		(credential.Kind != repository.AuditManagementCredential || !management) {
		credential = repository.AuditCredential{}
	}
	actor, target := failureActorTarget(c, personal, credential, metadata.LoginTarget)
	event := failureEvent(policy.Scope, code)
	record := repository.AuditRecord(c.Context(), actor, target, event, c.IP())
	record.Outcome = "failure"
	if credential.ID != "" {
		record.Details = map[string]any{"credential_id": credential.ID, "credential_type": credential.Kind}
	}
	repository.AuditFailure(c.Context(), record, c.Route().Path)
	return err
}

// auditUserAgent 将报告的客户端名称限制在有效的数据库文本范围内
func auditUserAgent(value string) string {
	const limit = 512
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(value, string(utf8.RuneError)))
	if len(value) <= limit {
		return value
	}
	end := limit
	for !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end]
}

// failureStatus 选择用于分类被拒绝操作的边界状态
func failureStatus(c fiber.Ctx, err error) int {
	code := c.Response().StatusCode()
	if err != nil {
		code = 500
	}
	if fe, ok := errors.AsType[*fiber.Error](err); ok {
		code = fe.Code
	}
	if status, _, ok := httpfault.Classify(err); ok {
		code = status
	}
	return code
}

// failureActorTarget 通过失败审计解析主体和受影响的账号
func failureActorTarget(c fiber.Ctx, personal bool, credential repository.AuditCredential, loginTarget string) (string, string) {
	actor, target := "", ""
	_, u := auth.CurrentBrowserAuthority(c.Context())
	if u != nil {
		actor = u.UID
	}
	if personal || credential.Actor != "" {
		actor = credential.Actor
	}
	if security.ValidUID(c.Params("uid")) {
		target = c.Params("uid")
	}
	if actor == "" && loginTarget != "" {
		target = loginTarget
	}
	return actor, target
}

// failureEvent 为被拒绝的路由或限流选择审计类别
func failureEvent(scope AuditScope, status int) string {
	if status == 429 {
		return auditevent.SecurityRateLimited
	}
	switch scope {
	case AuditAuthentication:
		return auditevent.AuthRejected
	case AuditPersonal:
		return auditevent.PersonalRejected
	case AuditManagement:
		return auditevent.ManagementRejected
	default:
		return auditevent.APIRejected
	}
}

// skipFailureAudit 排除在身份验证之前被拒绝的匿名探测和失败情况
func skipFailureAudit(probe bool, err error, status int) bool {
	switch status {
	case 404, 405, 413, 415:
		return true
	}
	if errors.Is(err, apperrors.ErrOriginUntrusted) || errors.Is(err, apperrors.ErrClientHeaderRequired) {
		return true
	}
	return status == 401 && probe
}
