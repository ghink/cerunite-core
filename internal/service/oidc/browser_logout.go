package oidc

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	logoutsvc "git.ghink.net/ghink/cerunite-core/internal/service/logout"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// TerminateSession 终止注销请求所选择的账号和依赖方会话
func (s *Storage) TerminateSession(ctx context.Context, uid, clientID string) error {
	return s.terminateBrowserSession(ctx, uid, clientID, data.StrConcat(config.Get().URLs.Account, "/login"), "")
}

// terminateBrowserSession 撤销浏览器会话并排队处理依赖方注销通知
func (s *Storage) terminateBrowserSession(ctx context.Context, uid, clientID, next, sid string) error {
	b := browser(ctx)
	if b.User == nil || b.User.UID != uid || b.Session == nil {
		return protocol.ErrInvalidRequest().WithDescription("active matching browser session required")
	}
	state := protocolState(ctx).logout
	var matched bool
	var receiptURL string
	err := database.WithSQLTransaction(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) (bool, error) {
		var err error
		matched, err = lockBrowserLogout(ctx, tx, uid, clientID, next, sid)
		if err != nil || !matched {
			return false, err
		}
		receiptURL, err = revokeBrowserLogout(ctx, tx, b, state, uid, clientID, next)
		return true, err
	})

	// 事务成功且确实命中当前会话后，才更新这次退出请求的响应状态
	if err == nil && matched && state != nil {
		state.redirectURL = receiptURL
		state.committed = true
	}
	return err
}

// revokeBrowserLogout 同时保留撤销和注销的记录
func revokeBrowserLogout(
	ctx context.Context, tx database.Transaction, b browserContext, state *logoutBrowserState, uid, clientID, next string,
) (string, error) {
	if _, err := database.ExecBuilder(ctx, tx, builder.Postgres().Delete(builder.Eq{"id": b.Session.ID}).From("sessions")); err != nil {
		return "", err
	}
	scope := repository.TokenGrantScope{Subject: &uid, SessionID: &b.Session.ID, IncludeRevoked: true}
	if _, err := repository.RevokeTokenGrants(ctx, tx, scope); err != nil {
		return "", err
	}
	if err := repository.EndRPSessions(ctx, tx, repository.RPSessionScope{Subject: uid, SessionID: b.Session.ID}); err != nil {
		return "", err
	}

	if state == nil {
		return "", nil
	}
	if state.adminHash != "" {
		if _, err := database.ExecBuilder(ctx, tx, builder.Postgres().
			Delete(builder.Eq{
				"token_hash": state.adminHash,
				"user_id":    b.User.ID,
				"audience":   "admin",
			}).From("sessions")); err != nil {
			return "", err
		}
	}
	return logoutsvc.Queue(ctx, tx, uid, b.Session.ID, b.Binding, i18n.Locale(ctx, "zh-CN"), next, clientID)
}

// TerminateSessionFromRequest 验证并完成 OIDC 会话结束请求
func (s *Storage) TerminateSessionFromRequest(ctx context.Context, r *op.EndSessionRequest) (string, error) {
	if r == nil || r.ClientID == "" {
		return "", protocol.ErrInvalidRequest()
	}
	b := browser(ctx)

	// 先从身份令牌提示中核对会话标识，再处理浏览器退出及返回地址
	if r.IDTokenHintClaims == nil || r.IDTokenHintClaims.SessionID == "" ||
		b.Session == nil || b.User == nil || b.User.UID != r.UserID {
		return checkedLogoutReturn(ctx, r.ClientID, r.RedirectURI)
	}

	locales := make([]string, 0, len(r.UILocales))
	for _, tag := range r.UILocales {
		locales = append(locales, tag.String())
	}
	if preferred := i18n.PreferredLocales(strings.Join(locales, " ")); preferred != "" {
		ctx = i18n.WithLocale(ctx, preferred)
	}
	if err := s.terminateBrowserSession(ctx, r.UserID, r.ClientID, r.RedirectURI, r.IDTokenHintClaims.SessionID); err != nil {
		return "", err
	}
	if state := protocolState(ctx).logout; state != nil && state.redirectURL != "" {
		return state.redirectURL, nil
	}
	return r.RedirectURI, nil
}

// lockLogoutCallback 在客户端锁定下重新检查已注册的返回地址
func lockLogoutCallback(ctx context.Context, tx database.Transaction, clientID, next string) error {
	var redirects string
	var disabled bool
	if e := tx.QueryRowContext(ctx, "SELECT logout_redirects::text,disabled FROM oidc_clients WHERE id=$1 FOR SHARE", clientID).
		Scan(&redirects, &disabled); e != nil {
		return grantReadFailure(e, protocol.ErrInvalidClient(), "oidc.logout.callback")
	}
	if disabled {
		return protocol.ErrInvalidClient()
	}

	var registered []string
	if len(next) > 8192 || json.Unmarshal([]byte(redirects), &registered) != nil ||
		!logoutsvc.CallbackMatches(next, append(registered, data.StrConcat(config.Get().URLs.Account, "/login"))) {
		return protocol.ErrInvalidRequest().WithDescription("post logout redirect is no longer registered")
	}
	return nil
}

// checkedLogoutReturn 验证一个无害的返回结果，同时不删除 Cookie 或更改浏览器的权限
func checkedLogoutReturn(ctx context.Context, clientID, next string) (string, error) {
	validated := false

	// 回调中的数据库步骤共用同一事务，返回错误时整笔操作回滚
	err := database.TransactSQL(ctx, database.ForContext(ctx).DB().DB, nil, func(tx database.Transaction) error {
		if err := lockLogoutCallback(ctx, tx, clientID, next); err != nil {
			return err
		}
		validated = true
		return nil
	})
	if !validated {
		return "", err
	}
	return next, err
}

// lockBrowserLogout 将回调和实时 RP 绑定验证与浏览器撤销功能进行序列化处理
func lockBrowserLogout(ctx context.Context, tx database.Transaction, uid, clientID, next, sid string) (bool, error) {
	var userID string
	err := tx.QueryRowContext(ctx, "SELECT id FROM users WHERE uid=$1 FOR UPDATE", uid).Scan(&userID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, storageFailure(err, "oidc.logout.account")
	}

	// 在结束会话前锁定并核对应用的退出回调以及本次请求指向的会话
	if err := lockLogoutCallback(ctx, tx, clientID, next); err != nil {
		return false, err
	}
	if userID == "" {
		return false, nil
	}
	if sid == "" {
		return true, nil
	}

	const query = `SELECT EXISTS(SELECT 1 FROM oidc_rp_sessions r
		JOIN sessions s ON s.id=r.session_id JOIN oidc_clients c ON c.id=r.client_id
		WHERE r.sid=$1 AND r.subject=$2 AND r.session_id=$3 AND r.client_id=$4
		AND r.ended_at IS NULL AND r.expires_at>now() AND r.logout_version=c.logout_version
		AND s.user_id=$5 AND s.audience='account' AND s.expires_at>now())`
	var matching bool
	err = tx.QueryRowContext(ctx, query, sid, uid, browser(ctx).Session.ID, clientID, userID).Scan(&matching)
	return matching, storageFailure(err, "oidc.logout.binding")
}
