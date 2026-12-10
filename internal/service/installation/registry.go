package installation

import (
	"context"
	"database/sql"
	"encoding/base32"
	"errors"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
	"xorm.io/xorm"
)

// owner 保存经部署者确认的首位管理员账号及其验证因素
type owner struct {
	email, password, secret string
	step                    int64
}

// instance 保存实例的公开身份和用于校验部署密钥的值
type instance struct {
	id, api, account, rp, verifier string
}

// findInstance 读取数据库中唯一的安装身份记录
func findInstance(ctx context.Context, db database.Transaction) (*instance, error) {
	var row instance
	query := builder.Postgres().Select("id", "api_origin", "account_origin", "rp_id", "key_check").From("instance_installation").Where(builder.Expr("singleton"))
	err := database.ScanBuilder(ctx, db, query, &row.id, &row.api, &row.account, &row.rp, &row.verifier)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, apperrors.WithCause(apperrors.ErrDatabaseFailure, err)
	}
	return &row, nil
}

// apply 核对本地安装回执和密钥，再启用 PostgreSQL 中保存的实例身份
func (i *instance) apply(cfg *config.Config, local snapshot) error {
	if local.ID != "" && i.id != local.ID {
		return apperrors.ErrInstallationConflict
	}
	cfg.URLs.API, cfg.URLs.Account, cfg.Security.RPID = i.api, i.account, i.rp
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := security.Init(cfg.Security.EncryptionKey, cfg.Security.PasswordConcurrency); err != nil {
		return err
	}
	check, err := security.MAC(data.StrConcat("installation/", i.id))
	if err != nil {
		return err
	}
	if !security.Equal(check, i.verifier) {
		return apperrors.ErrInstallationConflict
	}
	return nil
}

// prepare 校验管理员的联系方式，并解码验证器密钥
func (o *owner) prepare() (*model.User, error) {
	email, err := auth.NormaliseIdentifier(o.email)
	if err != nil || !strings.Contains(email, "@") {
		return nil, apperrors.WithField(apperrors.ErrRequestInvalid, "admin_email")
	}
	o.secret = strings.ToUpper(strings.TrimSpace(o.secret))
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(o.secret)
	if err != nil || len(raw) < 20 || len(raw) > 64 {
		return nil, apperrors.WithField(apperrors.ErrRequestInvalid, "admin_totp")
	}
	user := repository.NewVerifiedContactUser(email, "", "", "")
	user.Admin = true
	user.TOTPSecret, err = security.Seal(o.secret)
	user.TOTPLastStep = o.step
	return user, err
}

// create 在同一事务中创建首位管理员、写入审计记录并生成安装回执
func (s *startup) create(ctx context.Context, db *xorm.Engine, cfg *config.Config, o owner) error {
	user, err := o.prepare()
	if err != nil {
		return err
	}
	ctx = database.WithEngine(ctx, db)
	id := s.local.ID
	if id == "" {
		id = security.UUID()
	}
	staged := snapshot{ID: id, Values: deploymentValues(cfg)}
	check, err := security.MAC(data.StrConcat("installation/", id))
	if err != nil {
		return err
	}

	// 密码策略校验通过后，一并提交管理员账号、审计记录和安装回执
	return policy.WithPassword(ctx, o.password, user, nil, func(accepted policy.PasswordWrite) error {
		return database.Transact(ctx, db, func(tx *xorm.Session) error {
			conn := database.TransactionOf(tx)
			if err := reserveEmptyInstance(ctx, conn); err != nil {
				return err
			}

			// 在写入事务内再次核对密码策略和联系方式，防止沿用过期的校验结果
			if err := accepted.HoldForContact(tx, *user.Email, false); err != nil {
				return err
			}
			user.PasswordHash = accepted.Hash
			user.PasswordChangedAt = time.Now().UTC()
			if err := repository.NewUserRepository(tx).Create(user); err != nil {
				return err
			}
			record := repository.AuditRecord(ctx, user.UID, user.UID, auditevent.AdminGrant, "")
			if err := repository.WriteAudit(ctx, conn, record); err != nil {
				return err
			}

			if _, err := tx.Table("instance_installation").
				Insert(map[string]any{
					"singleton":      true,
					"id":             id,
					"api_origin":     cfg.URLs.API,
					"account_origin": cfg.URLs.Account,
					"rp_id":          cfg.Security.RPID,
					"key_check":      check,
				}); err != nil {
				return err
			}
			return staged.stage(s.options.Directory)
		})
	})
}

// reserveEmptyInstance 串行处理首次安装、并发安装请求和账号创建
func reserveEmptyInstance(ctx context.Context, db database.Transaction) error {
	if _, err := db.ExecContext(ctx, "LOCK TABLE instance_installation, users IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return err
	}
	var occupied bool
	const query = "SELECT EXISTS (SELECT FROM instance_installation) OR EXISTS (SELECT FROM users)"
	if err := db.QueryRowContext(ctx, query).Scan(&occupied); err != nil {
		return err
	}
	if occupied {
		return apperrors.ErrInstallationConflict
	}
	return nil
}
