package auth

import (
	"context"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"go.gh.ink/json"
	"xorm.io/builder"
)

// AuthStamp 获取当前身份验证版本
func AuthStamp(u *model.User) string {
	return security.Digest(strings.Join([]string{CredentialStamp(u), SupportStamp(u)}, ":"))
}

// CredentialStamp 获取原始账号凭据版本
func CredentialStamp(u *model.User) string {
	value, _ := json.Marshal([]any{u.PasswordHash, u.TOTPSecret, u.Email, u.Phone, u.Admin, u.Disabled, u.Username, u.MustChangePassword})
	return security.Digest(string(value))
}

// ReadAuthStamp 读取调用者事务的完整身份验证版本
func ReadAuthStamp(ctx context.Context, tx database.Transaction, uid string) (string, error) {
	var u model.User
	query := builder.Postgres().Select(
		"password_hash", "totp_secret", "email", "phone", "admin", "disabled", "username", "must_change_password",
		"temporary_password_hash", "temporary_password_expires_at", "totp_paused_until",
	).From("users").Where(builder.Eq{"uid": uid})
	err := database.ScanBuilder(ctx, tx, query,
		&u.PasswordHash, &u.TOTPSecret, &u.Email, &u.Phone, &u.Admin, &u.Disabled, &u.Username, &u.MustChangePassword,
		&u.TemporaryPasswordHash, &u.TemporaryPasswordExpiresAt, &u.TOTPPausedUntil)
	if err != nil {
		return "", err
	}
	return AuthStamp(&u), nil
}
