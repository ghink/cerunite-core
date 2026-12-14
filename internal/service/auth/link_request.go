package auth

import (
	"context"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"go.gh.ink/json"
	"xorm.io/builder"
)

// linkRequestLifetime 限定后台处理一次登录或找回密码请求的时间
const linkRequestLifetime = 10 * time.Minute

// linkRequest 保存投递登录或找回密码链接所需的请求信息
type linkRequest struct {
	// Email 无需账号查找即可识别标准化目标
	Email string `json:"email"`
	// Purpose 选择登录或密码恢复
	Purpose string `json:"purpose"`
	// Browser 将登录链接绑定到原始摘要浏览器
	Browser string `json:"browser"`
	// RequestID 保留原始的授权请求
	RequestID string `json:"request_id"`
	// Locale 选择所需的消息语言
	Locale string `json:"locale"`
	// Address 保留最终审计所需的可信源地址
	Address string `json:"address"`
	// Audit 保留有界请求元数据及其外部归属信息
	Audit repository.AuditContext `json:"audit"`
	// SourceClientID 存储经过验证的应用以选择投递策略
	SourceClientID string `json:"source_client_id"`
}

// enqueueLinkRequest 为每个接受的目标保持相同的加密任务
func enqueueLinkRequest(ctx context.Context, email, purpose, requestID string, browser BrowserAuthentication) error {
	request := linkRequest{Email: email, Purpose: purpose, RequestID: requestID,
		Locale: i18n.Locale(ctx, "zh-CN"), Address: browser.Address}

	if purpose == "login" {
		binding, err := browser.challengeBinding()
		if err != nil {
			return err
		}
		request.Browser = security.Digest(binding)
	}

	metadata := repository.AuditRecord(ctx, "", "", "", "")
	request.Audit = repository.AuditContext{RequestID: metadata.RequestID,
		UserAgent: metadata.UserAgent, ClientID: metadata.ClientID}
	request.SourceClientID = CurrentSourceApplication(ctx).ID
	raw, err := json.Marshal(request)

	if err != nil {
		return linkRequestFailure(err, "authentication.link.encode")
	}

	// 在写入存储前封装敏感值，后续使用时再打开
	sealed, err := security.Seal(string(raw))

	if err != nil {
		return linkRequestFailure(err, "authentication.link.seal")
	}

	// 接收时间和截止时间使用同一个数据库时钟，所有实例执行相同的队列期限
	job := builder.Postgres().Insert(builder.Eq{
		"payload": sealed, "created_at": builder.Expr("statement_timestamp()"),
		"expires_at": builder.Expr("statement_timestamp() + ? * interval '1 second'", int64(linkRequestLifetime/time.Second)),
	}).Into("auth_link_requests")
	_, err = database.ForContext(ctx).Context(ctx).Exec(job)

	if err != nil {
		return linkRequestFailure(err, "authentication.link.enqueue")
	}

	return nil
}

// linkRequestFailure 保留队列可用性类别背后的内部原因
func linkRequestFailure(err error, operation string) error {
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrLinkRequestQueue, err), operation)
}

// decodeLinkRequest 打开并验证存储的请求，同时不暴露其内容
func decodeLinkRequest(sealed string) (*linkRequest, error) {
	raw, err := security.Open(sealed)

	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrLinkRequestInvalid, err)
	}

	var request linkRequest

	if err = model.DecodeStoredJSON([]byte(raw), &request); err != nil {
		return nil, apperrors.WithCause(apperrors.ErrLinkRequestInvalid, err)
	}
	if request.SourceClientID == "" {
		// 从之前编写的任务中恢复源权限，该任务有自己的字段
		request.SourceClientID = request.Audit.ClientID
	}

	email, err := NormaliseIdentifier(request.Email)

	if err != nil || email != request.Email || !strings.Contains(email, "@") ||
		request.Purpose != "login" && request.Purpose != "reset" ||
		request.Purpose == "login" && len(request.Browser) != 64 || len(request.RequestID) > 128 {
		return nil, apperrors.ErrLinkRequestInvalid
	}

	return &request, nil
}
