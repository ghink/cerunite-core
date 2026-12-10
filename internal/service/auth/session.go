package auth

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// CookieName 返回浏览器身份验证受众的 cookie 名称
func CookieName(audience string) string {
	prefix := "__Host-"
	if config.Get().Development {
		prefix = ""
	}
	return data.StrConcat(prefix, "cerunite-", audience)
}

// Recent 验证会话身份验证是否在允许的间隔内
func Recent(s *model.Session) bool {
	if s == nil {
		return false
	}
	return RecentAt(s, s.AuthorityTime())
}

// RecentAt 在指定的授权时间检查凭证的时效性
func RecentAt(s *model.Session, now time.Time) bool {
	if s == nil {
		return false
	}
	elapsed := now.Sub(s.AuthTime)
	return elapsed >= -30*time.Second && elapsed < 10*time.Minute
}

var browserSessionSQL = data.StrConcat(
	`SELECT "sessions".*,`, database.WallClockMicros, ` AS database_time FROM "sessions" `,
	"WHERE token_hash=? AND audience=? AND expires_at>clock_timestamp()",
)

// SessionFromRequest 解决一个实时会话及其当前账号
func SessionFromRequest(ctx context.Context, token, audience string) (*model.Session, *model.User, error) {
	if len(token) < 32 || len(token) > 128 {
		return nil, nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.session_from_request")
	}

	var observed struct {
		model.Session  `xorm:"extends"`
		DatabaseMicros int64 `xorm:"'database_time'"`
	}
	found, err := database.ForContext(ctx).Context(ctx).SQL(browserSessionSQL, security.Digest(token), audience).Get(&observed)

	if err != nil {
		return nil, nil, err
	}

	if !found {
		return nil, nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.session_from_request")
	}

	s := &observed.Session

	// 使用读取会话时返回的数据库时间判断时效，使时间基准与存储记录一致
	if observed.DatabaseMicros != 0 {
		s.ObserveDatabaseTime(time.UnixMicro(observed.DatabaseMicros).UTC())
	}
	u, err := repository.ByID(ctx, s.UserID)

	if err != nil {
		return nil, nil, err
	}

	// 单独处理带有临时支持权限的会话，使用这份认证证明对应的限制
	if !s.Proof.Valid() || s.Proof.HasSupport() && s.SupportStamp == "" || u == nil || u.Disabled || (s.SupportStamp != "" && s.SupportStamp != SupportStamp(
		u,
	)) || (audience == "admin" && (!u.Admin || !s.Proof.HasMFA())) {
		return nil, nil, apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.session_from_request")
	}

	return s, u, nil
}

// ReplaceBrowserSession 提交经过验证的账号变更及其替代的浏览器会话
func ReplaceBrowserSession(
	ctx context.Context, request BrowserAuthentication, u *model.User, evidence AuthenticationEvidence, change func(*xorm.Session) error,
) (*model.User, *model.Session, string, error) {
	return newSessionAfterChange(ctx, u, evidence, request, sessionAccountChange{update: change}, false)
}

// sessionAccountChange 在发放过程中创建账号或更新已锁定的现有账号
type sessionAccountChange struct {
	create func(*xorm.Session) error
	update func(*xorm.Session) error
}

// newSessionAfterChange 确认账号变更、会话发放以及请求的登录事件
func newSessionAfterChange(
	ctx context.Context, u *model.User, evidence AuthenticationEvidence, request BrowserAuthentication,
	change sessionAccountChange, login bool,
) (*model.User, *model.Session, string, error) {
	audience := string(browserRequestFor(ctx).audience)

	if !evidence.valid() || u.Disabled || (audience == "admin" && (!u.Admin || !evidence.Proof.HasMFA())) {
		return nil, nil, "", apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.new_session_after_change")
	}

	raw := security.Token()
	s := &model.Session{
		ID: security.Token(), UserID: u.ID, TokenHash: security.Digest(raw), CSRF: security.Token(),
		Audience: audience, Proof: evidence.Proof, Method: evidence.Proof.Method(), MFA: evidence.Proof.HasMFA(),
		IP: request.Address, UserAgent: request.UserAgent,
	}

	// 在轮换之前，先解决之前的所有者问题，以解锁账号进行轮换操作
	oldToken := request.PreviousToken
	oldUserID := u.ID

	if oldToken != "" {
		oldSession := new(model.Session)
		found, err := database.ForContext(ctx).Context(ctx).Where("token_hash = ? AND audience = ?", security.Digest(oldToken), audience).Get(oldSession)

		if err != nil {
			return nil, nil, "", apperrors.WithContext(err, "auth.session.previous")
		}

		if found {
			oldUserID = oldSession.UserID
		}
	}

	if evidence.Source == RecentAuthentication {
		if source, _ := CurrentBrowserAuthority(ctx); source != nil {
			s.AuthTime = source.AuthTime
		}
	}

	updated, err := commitSessionChange(ctx, u, s, evidence, oldToken, oldUserID, change, login)

	if err != nil {
		return nil, nil, "", err
	}

	return updated, s, raw, nil
}

// commitSessionChange 原子性应用凭据更改、会话轮换和登录审计
func commitSessionChange(
	ctx context.Context, u *model.User, s *model.Session, evidence AuthenticationEvidence, oldToken, oldUserID string,
	change sessionAccountChange, login bool,
) (*model.User, error) {
	operation := "auth.session.begin"
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		operation = ""
		if change.create != nil {
			if err := change.create(tx); err != nil {
				return err
			}
		}
		// 在验证和应用更改之前，先锁定两个账号所有者
		var locked []model.User

		if err := tx.In("id", u.ID, oldUserID).Asc("id").ForUpdate().Find(&locked); err != nil {
			return apperrors.WithContext(err, "auth.session.account.lock")
		}

		if err := validateSessionIssuance(ctx, tx, u, s, evidence, locked); err != nil {
			return err
		}

		if change.update != nil {
			if err := change.update(tx); err != nil {
				return apperrors.WithContext(err, "auth.session.account.change")
			}

			stored, err := repository.NewUserRepository(tx).ByID(u.ID)

			if err != nil {
				return apperrors.WithContext(err, "auth.session.account.reload")
			}

			u = stored
		}

		if err := setSessionTimes(ctx, tx, s, evidence.Source); err != nil {
			return err
		}
		if err := storeIssuedSession(ctx, tx, u, s, evidence.Source, oldToken, locked, login); err != nil {
			return apperrors.WithContext(err, "auth.session.write")
		}
		operation = "auth.session.commit"
		return nil
	})
	if err != nil {
		if operation != "" {
			err = apperrors.WithContext(err, operation)
		}
		return nil, err
	}
	return u, nil
}

// setSessionTimes 在颁发过程中应用当前的受众生命周期和数据库时钟
func setSessionTimes(ctx context.Context, tx *xorm.Session, session *model.Session, source VerificationSource) error {
	settings, err := policy.GetIn(ctx, tx)
	if err != nil {
		return apperrors.WithContext(err, "auth.session.settings")
	}
	lifetime, err := settings.BrowserSessionLifetime(session.Audience == "admin")
	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrPolicyUnavailable, err), "auth.session.lifetime")
	}

	now, err := database.WallClock(tx)
	if err != nil {
		return apperrors.WithContext(err, "auth.session.clock")
	}
	session.CreatedAt, session.ExpiresAt = now, now.Add(lifetime)
	session.ObserveDatabaseTime(now)
	if source != RecentAuthentication {
		session.AuthTime = now
	}
	return nil
}

// SessionView 包含返回给已认证账号的浏览器会话元数据
type SessionView struct {
	// ID 标识已认证的会话
	ID string `json:"id"`
	// Audience 记录哪个路由组接受该会话
	Audience string `json:"audience"`
	// Method 命名会话的验证认证因素
	Method string `json:"method"`
	// MFA 报告凭证是否包含多个验证因素
	MFA bool `json:"mfa"`
	// AuthTime 记录最新的验证结果
	AuthTime time.Time `json:"auth_time"`
	// ExpiresAt 记录会话停止授权的情况
	ExpiresAt time.Time `json:"expires_at"`
}

// PublicSession 返回经过认证的会话元数据，不包括其中的机密信息
func PublicSession(session *model.Session) SessionView {
	return SessionView{
		ID: session.ID, Audience: session.Audience, Method: session.Proof.Method(), MFA: session.Proof.HasMFA(),
		AuthTime: session.AuthTime, ExpiresAt: session.ExpiresAt,
	}
}

// auditLogin 在会话生成过程中记录普通和临时身份验证信息
func auditLogin(ctx context.Context, tx *xorm.Session, user *model.User, session *model.Session) error {
	// 先记录普通登录事件，使用临时支持凭据时再追加一条专门的审计
	if err := repository.WriteAudit(ctx, database.TransactionOf(tx),
		repository.AuditRecord(ctx, user.UID, user.UID, auditevent.AuthLogin, session.IP),
	); err != nil {
		return err
	}
	if session.SupportStamp != "" {
		if err := repository.WriteAudit(ctx, database.TransactionOf(tx),
			repository.AuditRecord(ctx, user.UID, user.UID, auditevent.AuthTemporaryAccessLogin, session.IP),
		); err != nil {
			return err
		}
	}
	return nil
}

// LockUser 锁定并验证当前账号的凭据版本
func LockUser(tx *xorm.Session, u *model.User) error {
	var users []model.User
	if err := tx.Where("id = ?", u.ID).ForUpdate().Find(&users); err != nil {
		return err
	}
	if len(users) != 1 || users[0].Disabled || AuthStamp(&users[0]) != AuthStamp(u) {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_user")
	}
	return nil
}

// LockCurrent 锁定账号并验证其会话是否仍然有效
func LockCurrent(tx *xorm.Session, s *model.Session, u *model.User) error {
	if s == nil || u == nil {
		return apperrors.ErrAuthenticationRequired
	}

	// 在当前事务中锁定账号并复核凭据版本，后续写入使用同一份账号状态
	if err := LockUser(tx, u); err != nil {
		return err
	}
	// 保持当前会话版本锁定，直到账号变更被提交
	const query = `WITH locked AS (SELECT expires_at FROM sessions
		WHERE id=? AND user_id=? AND audience=? AND token_hash=?
		FOR SHARE) SELECT EXISTS(SELECT 1 FROM locked
		WHERE expires_at>clock_timestamp())`
	var exists bool
	_, err := tx.SQL(query, s.ID, u.ID, s.Audience, s.TokenHash).Get(&exists)
	if err != nil {
		return err
	}
	if !exists {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_current")
	}
	return nil
}

// validateSessionIssuance 验证锁定用户状态及身份验证凭证
func validateSessionIssuance(
	ctx context.Context, tx *xorm.Session, u *model.User, s *model.Session, evidence AuthenticationEvidence, locked []model.User,
) error {
	source := evidence.Source
	var lockedUser *model.User

	for i := range locked {
		if locked[i].ID == u.ID {
			lockedUser = &locked[i]
			break
		}
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if lockedUser == nil || lockedUser.Disabled || AuthStamp(lockedUser) != AuthStamp(u) || (s.Audience == "admin" && !lockedUser.Admin) {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.validate_session_issuance")
	}

	if s.Audience == "admin" || source != FreshAuthentication {
		if err := lockElevationAuthority(ctx, tx, u, s.Proof, source); err != nil {
			return err
		}
	}

	if s.Proof.Primary == model.FactorPasskey && source == FreshAuthentication {
		exists, err := tx.Where("id = ? AND user_id = ?", evidence.verifiedPasskeyID, u.ID).Exist(new(model.Credential))

		if err != nil {
			return apperrors.WithContext(err, "auth.session.passkey")
		}

		if !exists {
			return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.validate_session_issuance")
		}
	}

	return nil
}

// lockElevationAuthority 重新验证精确的账号会话以及任何继承的多因素认证凭证
func lockElevationAuthority(ctx context.Context, tx *xorm.Session, u *model.User, proof model.AuthenticationProof, source VerificationSource) error {
	accountSession, accountUser := CurrentBrowserAuthority(ctx)

	if accountSession == nil || accountUser == nil || accountSession.Audience != "account" || accountUser.ID != u.ID {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_elevation_authority")
	}

	var live model.Session
	found, err := tx.Where("id=?", accountSession.ID).ForUpdate().Get(&live)

	if err != nil {
		return err
	}

	if !found || live.UserID != u.ID || live.Audience != "account" || live.TokenHash != accountSession.TokenHash ||
		live.SupportStamp != accountSession.SupportStamp ||
		!live.Proof.Valid() || live.Proof.HasSupport() && live.SupportStamp == "" {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_elevation_authority")
	}

	// 在获取实时源行锁后，重新检查其有效期和新鲜度
	now, err := database.WallClock(tx)
	if err != nil {
		return apperrors.WithContext(err, "auth.session.clock")
	}
	if !live.ExpiresAt.After(now) {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_elevation_authority")
	}

	if source == RecentAuthentication && (!live.Proof.HasMFA() || !RecentAt(&live, now) || proof != live.Proof || !live.AuthTime.Equal(accountSession.AuthTime)) {
		return apperrors.ErrSecondFactorRequired
	}

	if live.Proof != accountSession.Proof || !live.AuthTime.Equal(accountSession.AuthTime) {
		return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_elevation_authority")
	}

	if source == AddedSecondFactor {
		expected := live.Proof
		expected.Second = proof.Second

		if proof.Second == "" || proof != expected {
			return apperrors.WithContext(apperrors.ErrAuthenticationDenied, "auth.lock_elevation_authority")
		}
	}

	return nil
}

// rotatePreviousSession 轮换凭据并保留活跃账号会话的归属关系
func rotatePreviousSession(ctx context.Context, tx *xorm.Session, s *model.Session, oldToken string, locked []model.User) error {
	if oldToken != "" {
		var previous model.Session

		// 先按原令牌摘要和受众查找旧会话，再决定如何关联本次签发
		found, err := tx.Where("token_hash = ? AND audience = ?", security.Digest(oldToken), s.Audience).Get(&previous)
		if err != nil {
			return err
		}

		if found && s.Audience == "account" {
			if previous.UserID == s.UserID && previous.ExpiresAt.After(s.CreatedAt) {
				// 重新验证后轮换 Bearer 凭据和 CSRF 凭证
				// 保留当前逻辑 SSO 会话与依赖方及令牌的归属关系
				s.ID = previous.ID
			} else {
				for i := range locked {
					if locked[i].ID == previous.UserID {
						if _, err := repository.RevokeSession(ctx, tx, &locked[i], previous.ID); err != nil {
							return err
						}
						break
					}
				}
			}
		}

		if _, err := tx.Where("token_hash = ? AND audience = ?", security.Digest(oldToken), s.Audience).Delete(new(model.Session)); err != nil {
			return err
		}
	}
	return nil
}

// storeIssuedSession 持续维护有界会话权限、轮换机制以及请求的登录审计功能
func storeIssuedSession(
	ctx context.Context, tx *xorm.Session, u *model.User, s *model.Session, source VerificationSource,
	oldToken string, locked []model.User, login bool,
) error {
	// 使用最终的凭据和支持的极限来发出替换会话
	if err := supportSession(ctx, u, s, s.CreatedAt, source); err != nil {
		return err
	}

	if err := rotatePreviousSession(ctx, tx, s, oldToken, locked); err != nil {
		return err
	}

	// 保留数据库发布时间以及由此产生的到期时间
	if _, err := tx.NoAutoTime().Insert(s); err != nil {
		return err
	}

	if s.Audience == "account" {
		if _, err := tx.Table(new(model.User)).Where("id = ?", u.ID).Update(map[string]any{"last_sign_in_at": s.CreatedAt}); err != nil {
			return err
		}
	}

	if login {
		if err := auditLogin(ctx, tx, u, s); err != nil {
			return err
		}
	}

	return nil
}
