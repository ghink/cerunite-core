package admin

import (
	"context"
	"errors"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/validate"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// invitationSummary 在没有链接权限的情况下，公开待处理的邀请元数据
type invitationSummary struct {
	ID          string    `xorm:"'invitation_id'" json:"id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	IssuedBy    string    `json:"issued_by"`
}

const pendingInvitationSource = " FROM one_time_links WHERE purpose='invite' AND invitation_id<>'' AND used_at IS NULL AND expires_at>statement_timestamp()"

var pendingInvitationPageSQL = data.StrConcat(
	"SELECT page.*, tally.total FROM (SELECT count(*) AS total", pendingInvitationSource, ") tally ",
	"LEFT JOIN (SELECT invitation_id,email,display_name,created_at,expires_at,issued_by", pendingInvitationSource,
	" ORDER BY created_at DESC, invitation_id DESC LIMIT ? OFFSET ?) page ON TRUE ORDER BY page.created_at DESC, page.invitation_id DESC",
)

// ListPendingInvitations 列出未使用的、未过期的邀请，最新的在前
func ListPendingInvitations(ctx context.Context, engine *xorm.Engine, page model.Page) ([]invitationSummary, int64, error) {
	var rows []struct {
		Invitation invitationSummary `xorm:"extends"`
		Total      int64
	}
	tx := engine.Context(ctx)
	defer tx.Close()
	if err := tx.SQL(pendingInvitationPageSQL, page.Size, page.Offset()).Find(&rows); err != nil {
		return nil, 0, apperrors.WithContext(err, "admin.invitation.list")
	}

	// 在保持空页面的计数时，不暴露其空的连接行
	items := make([]invitationSummary, 0, len(rows))
	var total int64
	for _, row := range rows {
		total = row.Total
		if row.Invitation.ID != "" {
			items = append(items, row.Invitation)
		}
	}
	return items, total, nil
}

// RevokeInvitation 移除待处理的注册邀请所携带的权限
func RevokeInvitation(ctx context.Context, engine *xorm.Engine, source OperationAuthority, id string) error {
	if len(id) != 36 {
		return apperrors.ErrResourceNotFound
	}
	err := writeOperation(ctx, engine, source, auditevent.AdminInvitationRevoked, id, func(tx *xorm.Session, _ *model.User) error {
		count, err := tx.Where("purpose='invite' AND invitation_id=? AND used_at IS NULL AND expires_at>clock_timestamp()", id).
			Delete(new(auth.OneTimeLink))
		if err != nil {
			return apperrors.WithContext(err, "admin.invitation.revoke")
		}
		if count != 1 {
			return apperrors.ErrResourceNotFound
		}
		return nil
	})
	return resourceFailure(err, "admin.invitation.revoke", id)
}

// IssueInvitation 为新账号排队邀请
func IssueInvitation(ctx context.Context, engine *xorm.Engine, source OperationAuthority, address, displayName string) error {
	displayName = strings.TrimSpace(displayName)
	if !validate.DisplayName(displayName, true) {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.invite")
	}

	email, e := auth.NormaliseIdentifier(address)

	if e != nil || !strings.Contains(email, "@") {
		return apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.invite")
	}

	if allowed, err := cache.Allow(ctx, "invite-email", email, 5, time.Hour); err != nil {
		return err
	} else if !allowed {
		return apperrors.ErrRequestRateLimited
	}

	// 应用电子邮件策略并排队链接，除非该地址已拥有账号
	p, e := policy.GetWithEngine(ctx, engine)

	if e != nil {
		return e
	}

	if e = policy.CheckEmail(p, email); e != nil {
		return e
	}

	e = writeAudited(ctx, engine, source.mutation(ctx), auditevent.AdminInvitationSent, data.StrConcat("email:", email),
		func(tx *xorm.Session, _ *model.User, record *model.Audit) error {
			u, e := repository.NewUserRepository(tx).ByIdentifier(email)

			if e != nil && !errors.Is(e, apperrors.ErrRecordNotFound) {
				return e
			}

			if u != nil {
				return apperrors.ErrInvitationEmailExists
			}

			id := security.UUID()
			record.Details = map[string]any{"invitation_id": id}
			return auth.IssueInvitation(ctx, tx, email, displayName, p.DefaultLocale, id, record.Actor)
		})

	return apperrors.WithContext(e, "admin.invitation.issue")
}

// IssuePasswordLink 为现有账号排队重置密码链接
func IssuePasswordLink(ctx context.Context, engine *xorm.Engine, source OperationAuthority, uid string) error {
	p, e := policy.GetWithEngine(ctx, engine)

	if e != nil {
		return e
	}

	// 在账号变更事务中取得当前目标，后面的修改都针对锁定的账号记录
	return mutateAccount(ctx, engine, source.account(ctx, uid), auditevent.AdminUserPasswordLinkSent, ordinaryMutation,
		func(tx *xorm.Session, u, actor *model.User) error {
			if actor != nil && u.ID == actor.ID {
				return apperrors.ErrPersonalPasswordRecoveryRequired
			}

			if u.Disabled || u.Email == nil {
				return apperrors.ErrVerifiedEmailAccountRequired
			}

			// 按目标账号限制重置链接的签发频率
			if allowed, err := cache.Allow(ctx, "reset-link-user", u.UID, 5, time.Hour); err != nil {
				return err
			} else if !allowed {
				return apperrors.ErrRequestRateLimited
			}

			preferred, _ := u.Profile["locale"].(string)
			locale := i18n.Normalise(preferred)

			if locale == "" {
				locale = p.DefaultLocale
			}

			return auth.IssueLink(ctx, tx, u, *u.Email, "reset", "", "", "", locale, auth.SourceApplication{})
		})

}
