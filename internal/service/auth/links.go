package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/events"
	"git.ghink.net/ghink/cerunite-core/internal/service/notify"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// OneTimeLink 存储一个用途明确的单次使用电子邮件链接
type OneTimeLink struct {
	// Hash 在不存储原始令牌的情况下识别链接
	Hash string `xorm:"pk 'hash'"`
	// Purpose 选择登录、邀请或密码重置权限
	Purpose string
	// Email 记录与链接关联的目标信息
	Email string
	// UserID 标识与链接关联的现有账号
	UserID *string `xorm:"uuid 'user_id'"`
	// Stamp 捕获现有的账号权限修订
	Stamp string
	// DisplayName 包含受邀账号的所需显示名称
	DisplayName string
	// RequestID 标识发起的身份验证请求
	RequestID string `xorm:"'request_id'"`
	// Browser 将登录链接绑定到其原始摘要浏览器
	Browser string
	// ExpiresAt 限制链接可兑换的次数
	ExpiresAt time.Time
	// UsedAt 记录账号变更事务中的消费行为
	UsedAt *time.Time
	// CreatedAt 记录链接发放的时间
	CreatedAt time.Time
	// InvitationID 独立于链接令牌来识别邀请
	InvitationID string `xorm:"'invitation_id'"`
	// IssuedBy 标识发出邀请的操作员
	IssuedBy string `xorm:"'issued_by'"`
}

// TableName 返回持久化表名称
func (OneTimeLink) TableName() string { return "one_time_links" }

// IssueLink 为特定用途预留的一次性电子邮件链接
func IssueLink(
	ctx context.Context, tx *xorm.Session, u *model.User, email, purpose, name, browser, requestID, locale string, source SourceApplication,
) error {
	link := OneTimeLink{Email: email, Purpose: purpose, DisplayName: name, Browser: browser, RequestID: requestID}
	_, err := issueAccountLink(ctx, tx, u, link, locale, source, 0)
	return err
}

// issueAccountLink 如果请求有效，则绑定账号并发出链接
func issueAccountLink(
	ctx context.Context, tx *xorm.Session, u *model.User, link OneTimeLink, locale string, source SourceApplication, order int64,
) (bool, error) {
	if u != nil {
		link.UserID = &u.ID
		link.Stamp = AuthStamp(u)
		if link.Purpose == "login" || link.Purpose == "reset" {
			current, err := claimLinkOrder(tx, u.ID, link.Purpose, order)
			if err != nil || !current {
				return false, err
			}
		}
	}
	err := issueLink(ctx, tx, link, locale, source)
	return err == nil, err
}

// claimLinkOrder 将账号和目的提升为更新的队列请求或直接请求
func claimLinkOrder(tx *xorm.Session, userID, purpose string, order int64) (bool, error) {
	result, err := tx.Exec(`INSERT INTO auth_link_orders(user_id,purpose,request_order)
VALUES(?,?,COALESCE(NULLIF(?::bigint,0),nextval(pg_get_serial_sequence('auth_link_requests','id'))))
ON CONFLICT(user_id,purpose) DO UPDATE SET request_order=EXCLUDED.request_order
WHERE auth_link_orders.request_order<EXCLUDED.request_order`, userID, purpose, order)
	if err != nil {
		return false, linkRequestFailure(err, "authentication.link.order")
	}
	rows, err := result.RowsAffected()
	return rows == 1, linkRequestFailure(err, "authentication.link.order")
}

// IssueInvitation 使用不透明的管理标识符和运算符排队一个邀请
func IssueInvitation(ctx context.Context, tx *xorm.Session, email, name, locale, invitationID, issuedBy string) error {
	if err := database.LockResource(tx, data.StrConcat("account-invitation:", email)); err != nil {
		return err
	}
	link := OneTimeLink{Email: email, Purpose: "invite", DisplayName: name, InvitationID: invitationID, IssuedBy: issuedBy}
	return issueLink(ctx, tx, link, locale, SourceApplication{})
}

// issueLink 在调用者的事务中存储一个一次性使用的链接及其加密的投递信息
func issueLink(ctx context.Context, tx *xorm.Session, link OneTimeLink, locale string, source SourceApplication) error {
	p, err := policy.ForApplicationIn(ctx, tx, source.ID)

	if err != nil {
		return err
	}

	sender := p.MessageRoutes.Email[link.Purpose]

	if sender == "" {
		return apperrors.ErrEmailDeliveryNotConfigured
	}

	ttl := 10 * time.Minute

	if link.Purpose == "invite" {
		ttl = 24 * time.Hour
	}

	raw := security.Token()
	link.Hash = security.Digest(raw)

	// 同一身份和用途下的新一次投递会替换此前未使用的链接
	if _, e := tx.Where("email=? AND purpose=? AND used_at IS NULL", link.Email, link.Purpose).Delete(new(OneTimeLink)); e != nil {
		return e
	}

	link.CreatedAt, err = database.WallClock(tx)
	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "authentication.link.clock")
	}
	link.ExpiresAt = link.CreatedAt.Add(ttl)
	if _, e := tx.Insert(&link); e != nil {
		return e
	}

	address := data.StrConcat(config.Get().URLs.Account, "/link#token=", raw)
	subject, body := notify.LinkMail(locale, link.Purpose, address, ttl, p.BrandNameI18n.Pick(locale, p.BrandName))
	return events.QueueMail(tx, events.Mail{
		ConnectorID: sender, Purpose: link.Purpose, To: link.Email, LinkHash: link.Hash,
		Subject: subject, Body: body, HTML: notify.SystemMailHTML(body, address),
	})
}

// RequestEmailLink 为每一个被接受的联系人排队执行相同的投递任务
func RequestEmailLink(ctx context.Context, email, purpose, requestID string, request BrowserAuthentication) error {
	if purpose != "login" && purpose != "reset" {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.request_link")
	}
	email, err := NormaliseIdentifier(email)
	if err != nil || !strings.Contains(email, "@") {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.request_link")
	}

	// 在打开延迟链接任务之前，同时应用投递配额和配额
	if allowed, err := cache.Allow(ctx, "link-ip", request.Address, 15, time.Hour); err != nil {
		return err
	} else if !allowed {
		return apperrors.ErrRequestRateLimited
	}
	if allowed, err := cache.Allow(ctx, "link-email", email, 3, time.Hour); err != nil {
		return err
	} else if !allowed {
		return apperrors.ErrRequestRateLimited
	}
	return enqueueLinkRequest(ctx, email, purpose, requestID, request)
}

// lookupLink 解决与提供的浏览器关联的未使用的电子邮件链接
func lookupLink(ctx context.Context, raw, browser string) (*OneTimeLink, error) {
	if len(raw) < 32 || len(raw) > 128 {
		return nil, denied()
	}
	var link OneTimeLink

	// 将提交的凭据转换为摘要后匹配数据库记录
	found, err := database.ForContext(ctx).Context(ctx).Where("hash=? AND expires_at>clock_timestamp() AND used_at IS NULL", security.Digest(raw)).Get(&link)
	if err != nil {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.lookup_link")
	}
	if !found || link.Browser != "" && !security.Equal(link.Browser, security.Digest(browser)) {
		return nil, denied()
	}
	return &link, nil
}

// LinkInspection 在兑换电子邮件链接之前，包含需要审核的安全信息
type LinkInspection struct {
	// Purpose 确认链接允许的操作类型
	Purpose string
	// Email 持有与链接关联的联系人信息
	Email string
	// ExpiresAt 限制链接的有效性
	ExpiresAt time.Time
	// RequestID 标识原始的授权请求
	RequestID string
}

// InspectEmailLink 返回当前浏览器中绑定的链接的元数据，无需消耗链接内容
func InspectEmailLink(ctx context.Context, raw string, request BrowserAuthentication) (LinkInspection, error) {
	if allowed, err := cache.Allow(ctx, "link-inspect-ip", request.Address, 30, 5*time.Minute); err != nil {
		return LinkInspection{}, err
	} else if !allowed {
		return LinkInspection{}, apperrors.ErrRequestRateLimited
	}
	link, err := lookupLink(ctx, raw, request.Browser)
	if err != nil {
		return LinkInspection{}, err
	}
	return LinkInspection{Purpose: link.Purpose, Email: link.Email, ExpiresAt: link.ExpiresAt, RequestID: link.RequestID}, nil
}

// RedeemEmailLink 完成恢复或将验证过的登录证据传递给浏览器身份验证
func RedeemEmailLink(ctx context.Context, raw, password, mfa string, request BrowserAuthentication) (AuthenticationResult, bool, error) {
	if allowed, err := cache.Allow(ctx, "link-complete-ip", request.Address, 15, 5*time.Minute); err != nil {
		return AuthenticationResult{}, false, err
	} else if !allowed {
		return AuthenticationResult{}, false, apperrors.ErrRequestRateLimited
	}
	link, err := lookupLink(ctx, raw, request.Browser)
	if err != nil {
		return AuthenticationResult{}, false, err
	}

	// 在消耗链接之前，验证账号和所需的验证因素
	user, err := linkUser(ctx, link)
	if err != nil {
		return AuthenticationResult{}, false, err
	}
	if link.Purpose == "login" {
		result, err := authenticateLink(ctx, link, user, policy.PasswordWrite{}, request)
		return result, false, err
	}
	checkAccount := func() error {
		return RejectCurrentPassword(ctx, user, password)
	}

	var result AuthenticationResult

	// 按当前实例的密码策略验证候选密码，再把通过校验的结果交给写入步骤
	err = policy.WithPassword(ctx, password, user, checkAccount, func(accepted policy.PasswordWrite) error {
		if link.Purpose == "reset" {
			return commitResetLink(ctx, link, user, mfa, accepted, request.Address)
		}
		var issueErr error
		result, issueErr = authenticateLink(ctx, link, user, accepted, request)
		return issueErr
	})
	return result, link.Purpose == "reset" && err == nil, err
}

// authenticateLink 将消费行为绑定到传递给此浏览器的会话或第二个验证因素上
func authenticateLink(
	ctx context.Context, link *OneTimeLink, user *model.User, accepted policy.PasswordWrite, request BrowserAuthentication,
) (AuthenticationResult, error) {
	write := func(tx *xorm.Session) error {
		return writeLink(ctx, tx, link, user, accepted, request.Address)
	}
	if link.Purpose == "invite" {
		return issueLoginSession(ctx, user, PrimaryEvidence(model.FactorPassword), request, sessionAccountChange{create: write})
	}

	return issueBoundLogin(ctx, user, model.NewAuthenticationProof(model.FactorEmailLink), request, write)
}

// linkUser 解决已验证的账号或准备被邀请的账号
func linkUser(ctx context.Context, link *OneTimeLink) (*model.User, error) {
	var e error
	var u *model.User

	if link.UserID != nil {
		u, e = repository.ByID(ctx, *link.UserID)

		if e != nil {
			return nil, SessionFailure(e, apperrors.ErrAuthenticationVerification, "auth.link_user")
		}

		// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
		if u == nil || u.Disabled || AuthStamp(u) != link.Stamp || u.Email == nil || *u.Email != link.Email {
			return nil, denied()
		}
	}

	// 在创建新账号快照之前应用邀请策略
	if link.Purpose == "invite" {
		p, e := policy.Get(ctx)

		if e != nil {
			return nil, e
		}

		if e = policy.CheckEmail(p, link.Email); e != nil {
			return nil, e
		}

		existing, err := repository.ByIdentifier(ctx, link.Email)

		if err != nil && !errors.Is(err, apperrors.ErrRecordNotFound) {
			return nil, err
		}

		if existing != nil {
			return nil, apperrors.ErrEmailAccountExists
		}

		u = &model.User{ID: security.UUID(), UID: security.UID(), Email: &link.Email, DisplayName: link.DisplayName}

		if u.DisplayName == "" {
			u.DisplayName = u.UID
		}
	}

	if u == nil {
		return nil, denied()
	}

	return u, nil
}

// commitResetLink 使用链接及其第二个验证因素，并替换密码
func commitResetLink(ctx context.Context, link *OneTimeLink, user *model.User, mfa string, accepted policy.PasswordWrite, address string) error {
	err := withPasswordRecovery(ctx, user, mfa, func(tx *xorm.Session) error {
		if err := consumeLink(tx, link); err != nil {
			return err
		}
		return replaceRecoveredPassword(ctx, tx, user, accepted, address)
	})
	if err != nil {
		return SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.password.link")
	}
	UnlockAfterPasswordChange(ctx, user)
	return nil
}

// writeLink 在身份验证过程中验证并消费登录或邀请链接
func writeLink(ctx context.Context, tx *xorm.Session, link *OneTimeLink, u *model.User, accepted policy.PasswordWrite, address string) error {
	if link.Purpose == "invite" {
		// 在写入事务内再次核对密码策略和联系方式，防止沿用过期的校验结果
		if err := accepted.HoldForContact(tx.Context(ctx), link.Email, false); err != nil {
			return err
		}
	} else if err := LockUser(tx, u); err != nil {
		return SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.link.account")
	}
	if err := consumeLink(tx, link); err != nil {
		return err
	}
	event, err := applyLinkAccount(tx, link, u, accepted.Hash)
	if err != nil {
		return err
	}
	err = repository.WriteAudit(ctx, database.TransactionOf(tx), repository.AuditRecord(ctx, u.UID, u.UID, event, address))
	return apperrors.WithContext(err, "auth.link.audit")
}

// consumeLink 在更新账号的同一事务中，将一个仍然有效的链接标为已使用
func consumeLink(tx *xorm.Session, link *OneTimeLink) error {
	// 将任意一个未使用的且未过期的链接标记为已使用
	n, e := tx.Table("one_time_links").
		Where("hash=? AND used_at IS NULL AND expires_at>clock_timestamp()", link.Hash).
		SetExpr("used_at", "now()").Update(map[string]any{})

	if e != nil {
		return apperrors.WithContext(e, "auth.link.consume.write")
	}

	// 以本次更新是否命中一条记录判断兑换结果，避免并发请求同时使用同一链接
	if n != 1 {
		return denied()
	}

	return nil
}

// applyLinkAccount 创建与邀请绑定的账号，并选择链接的审计事件
func applyLinkAccount(tx *xorm.Session, link *OneTimeLink, user *model.User, hash string) (string, error) {
	if link.Purpose != "invite" {
		return auditevent.AuthLinkRedeemed, nil
	}
	user.PasswordHash = hash
	if err := repository.NewUserRepository(tx).Create(user); err != nil {
		if _, conflict := database.UniqueViolation(err); conflict {
			return "", apperrors.WithCause(apperrors.ErrAccountAlreadyExists, err)
		}
		return "", apperrors.WithContext(err, "auth.link.invitation.create")
	}
	return auditevent.AuthRegister, nil
}
