package auth

import (
	"context"
	"errors"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/service/policy"

	"xorm.io/xorm"
)

// registrationProof 将一名经过验证的联系人质询与其注册事务绑定在一起
type registrationProof struct {
	id        string
	challenge *CodeChallenge
}

// insertRegisteredAccount 声明持有已验证的凭证，并在会话事务中记录账号和审计信息
func insertRegisteredAccount(
	ctx context.Context, tx *xorm.Session, proof registrationProof, user *model.User, accepted policy.PasswordWrite, address string,
) error {
	// 在写入事务内再次核对密码策略和联系方式，防止沿用过期的校验结果
	if err := accepted.HoldForContact(tx.Context(ctx), proof.challenge.Identifier, true); err != nil {
		return err
	}
	if err := ClaimContactCode(ctx, tx, proof.id, proof.challenge); err != nil {
		return err
	}
	if err := repository.NewUserRepository(tx).Create(user); err != nil {
		return err
	}
	record := repository.AuditRecord(ctx, user.UID, user.UID, auditevent.AuthRegister, address)

	// 注册审计与账号一起入库，任一步失败都不会留下成功注册的记录
	return repository.WriteAudit(ctx, database.TransactionOf(tx), record)
}

// registrationCandidate 为经过验证的联系人准备特定于账号的密码检查
func registrationCandidate(ctx context.Context, challenge *CodeChallenge, displayName string) (*model.User, error) {
	existing, err := repository.ByIdentifier(ctx, challenge.Identifier)

	if err != nil && !errors.Is(err, apperrors.ErrRecordNotFound) {
		return nil, SessionFailure(err, apperrors.ErrAuthenticationVerification, "auth.registration_password")
	}

	if existing != nil {
		return nil, apperrors.WithContext(apperrors.ErrAccountAlreadyExists, "authentication.registration.contact")
	}

	candidate := &model.User{DisplayName: displayName}

	if strings.Contains(challenge.Identifier, "@") {
		candidate.Email = &challenge.Identifier
	} else {
		candidate.Phone = &challenge.Identifier
	}

	return candidate, nil
}

// createRegisteredAccount 发起带有有限公共标识符冲突重试的首次会话
func createRegisteredAccount(
	ctx context.Context, proof registrationProof, displayName string, accepted policy.PasswordWrite, request BrowserAuthentication,
) (AuthenticationResult, error) {
	challenge := proof.challenge
	ctx = WithSourceApplication(ctx, SourceApplication{ID: challenge.ClientID})
	var err error
	for range 3 {
		user := repository.NewVerifiedContactUser(challenge.Identifier, displayName, accepted.Hash, challenge.ClientID)
		write := func(tx *xorm.Session) error {
			return insertRegisteredAccount(ctx, tx, proof, user, accepted, request.Address)
		}
		var result AuthenticationResult
		result, err = issueLoginSession(ctx, user, PrimaryEvidence(model.FactorPassword), request, sessionAccountChange{create: write})
		if err == nil {
			return result, nil
		}

		// 重试生成的标识符冲突，并报告已注册的联系人
		constraint, conflict := database.UniqueViolation(err)
		if conflict && (constraint == "users_email_key" || constraint == "users_phone_key") {
			return AuthenticationResult{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrAccountAlreadyExists, err), "authentication.registration.contact")
		}
		if !conflict || constraint != "users_uid_key" {
			return AuthenticationResult{}, err
		}
	}
	return AuthenticationResult{}, apperrors.WithContext(apperrors.WithCause(apperrors.ErrInternal, err), "registration.create")
}
