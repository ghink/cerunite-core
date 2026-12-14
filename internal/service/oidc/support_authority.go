package oidc

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"

	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"xorm.io/builder"
)

// SupportAuthority 记录授权的不可更改的版本号和最终截止日期
type SupportAuthority struct {
	// SupportRequired 即使缺少另一个字段，也能保持有界支持权威的存在
	SupportRequired bool `json:"support_required"`
	// SupportStamp 将权限绑定到捕获的临时支持版本
	SupportStamp string `json:"support_stamp"`
	// SupportExpiresAt 保留临时支持权限的原始最后期限
	SupportExpiresAt time.Time `json:"support_expires_at"`
}

// grantLifetime 在一个请求中，同时处理协议客户端和发行操作的共享截止时间
type grantLifetime struct {
	deadline time.Time
}

// supportIDTokenLifetime 在支持截止日期前验证身份断言
func supportIDTokenLifetime(lifetime time.Duration, deadline time.Time) time.Duration {
	if deadline.IsZero() {
		return lifetime
	}

	remaining := max(time.Until(deadline)-time.Second, 0)
	return min(lifetime, remaining)
}

// minTime 在两个授权截止日期中，取较早的一个
func minTime(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}

	return second
}

// supportAuthority 捕获经过身份验证的源会话的临时权限
func supportAuthority(session *model.Session) SupportAuthority {
	if session.SupportStamp == "" && !session.Proof.HasSupport() {
		return SupportAuthority{}
	}

	return SupportAuthority{SupportRequired: true, SupportStamp: session.SupportStamp, SupportExpiresAt: session.ExpiresAt}
}

// checkSupportAuthority 根据当前的支持版本及其原始截止日期来验证授权
func checkSupportAuthority(ctx context.Context, db database.RowQuerier, data *TokenData) error {
	if !data.Proof.Valid() {
		return protocol.ErrInvalidGrant()
	}

	// 单独处理带有临时支持权限的会话，使用这份认证证明对应的限制
	if !data.SupportRequired && data.SupportStamp == "" && data.SupportExpiresAt.IsZero() && !data.Proof.HasSupport() {
		return nil
	}

	if data.SupportStamp == "" || !data.SupportExpiresAt.After(time.Now()) {
		return protocol.ErrInvalidGrant()
	}

	var user model.User
	query := builder.Postgres().Select("temporary_password_hash", "temporary_password_expires_at", "totp_paused_until").From("users").
		Where(builder.Eq{"uid": data.Subject})
	err := database.ScanBuilder(ctx, db, query, &user.TemporaryPasswordHash, &user.TemporaryPasswordExpiresAt, &user.TOTPPausedUntil)

	if err != nil {
		return grantReadFailure(err, protocol.ErrInvalidGrant(), "oidc.grant.support")
	}

	return validateSupportAuthority(data, &user)
}

// validateSupportAuthority 验证支持证据是否与存储的账号快照一致
func validateSupportAuthority(data *TokenData, user *model.User) error {
	if !data.Proof.Valid() || data.SupportStamp == "" || !data.SupportExpiresAt.After(time.Now()) || !security.Equal(data.SupportStamp, auth.SupportStamp(user)) {
		return protocol.ErrInvalidGrant()
	}

	return nil
}

// checkIDSupportAuthority 根据记录的授权证据重新验证临时身份声明
func checkIDSupportAuthority(ctx context.Context, request op.IDTokenRequest) error {
	var data *TokenData

	switch source := request.(type) {
	case *Request:
		data = &TokenData{SupportAuthority: source.SupportAuthority, Subject: source.Subject, Proof: source.Proof, AMR: source.Proof.AMR()}
	case *TokenData:
		data = source
	}

	if data == nil {
		return nil
	}

	if user, _ := ctx.Value(deviceUserSnapshotKey{}).(*model.User); user != nil && user.UID == data.Subject && data.SupportStamp != "" {
		return validateSupportAuthority(data, user)
	}

	if issuance := currentTokenIssuance(ctx); issuance != nil {
		return checkSupportAuthority(ctx, database.TransactionOf(issuance.session), data)
	}
	return checkSupportAuthority(ctx, database.ForContext(ctx).DB().DB, data)
}
