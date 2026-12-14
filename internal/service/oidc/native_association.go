package oidc

import (
	"context"
	"errors"
	"time"

	"go.gh.ink/json"
	"xorm.io/xorm"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/service/authrequest"
	"git.ghink.net/ghink/cerunite-core/internal/service/identity"
	"git.ghink.net/ghink/cerunite-core/internal/service/nativeflow"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
)

// nativeAssociation 存储已验证的联系信息和明确的账号确认状态
type nativeAssociation struct {
	VerifiedAt   time.Time                 `json:"verified_at"`
	RequestID    string                    `json:"request_id"`
	Stage        string                    `json:"stage"`
	Identifier   string                    `json:"identifier"`
	CodeID       string                    `json:"code_id"`
	UserID       string                    `json:"user_id"`
	Stamp        string                    `json:"stamp"`
	Confirmation string                    `json:"confirmation"`
	Proof        model.AuthenticationProof `json:"proof"`
}

// openNativeAssociation 解密并验证一个待处理的原生账号关联
func openNativeAssociation(n *nativeRequest) (*nativeAssociation, error) {
	a := &nativeAssociation{RequestID: n.RequestID, Stage: "contact_required"}

	if n.Association == "" {
		return a, nil
	}

	raw, err := security.Open(n.Association)

	if err != nil || model.DecodeStoredJSON([]byte(raw), a) != nil || a.RequestID != n.RequestID {
		return nil, nativeFailure()
	}

	return a, nil
}

// nativeSendCode 通过共享身份验证代码服务传递联系凭证
var nativeSendCode = auth.SendNativeCode

// nativeAssociationUser 加载与已验证的本地关联绑定的账号
func nativeAssociationUser(ctx context.Context, a *nativeAssociation) (*model.User, error) {
	if a.UserID == "" {
		return nil, nil
	}

	u, err := repository.ByID(ctx, a.UserID)

	if err != nil {
		return nil, authrequest.LookupFailure(err, apperrors.ErrNativeLoginExpired, "oidc.native.association.user")
	}
	if u.Disabled || auth.AuthStamp(u) != a.Stamp {
		return nil, nativeFailure()
	}

	return u, nil
}

// nativeAssociationFlow 维持已验证的状态，用于一次本地关联操作
type nativeAssociationFlow struct {
	input       nativeflow.AssociationInput
	peer        nativeflow.Peer
	native      *nativeRequest
	request     *Request
	association *nativeAssociation
	challenge   *auth.CodeChallenge
	user        *model.User
	previous    string
	connection  *identity.Connection
	client      *model.Client
}

// AssociateNativeLogin 验证账号关联操作并将其下一个状态进行提交
func AssociateNativeLogin(ctx context.Context, in nativeflow.AssociationInput, peer nativeflow.Peer) (nativeflow.Association, error) {
	if len(in.Handle) != 43 || len(in.Identifier) > 254 || len(in.Code) > 32 ||
		len(in.CodeID) > 43 || len(in.Confirmation) > 43 {
		return nativeflow.Association{}, nativeFailure()
	}
	if err := validateAssociationInput(&in); err != nil {
		return nativeflow.Association{}, err
	}

	flow := &nativeAssociationFlow{input: in, peer: peer}

	// 加载登录事务及其绑定的应用后，再处理当前账号的关联操作
	if err := flow.load(ctx); err != nil {
		return nativeflow.Association{}, err
	}

	ctx = repository.WithAuditClient(ctx, flow.request.Auth.ClientID)
	if err := flow.prepare(ctx); err != nil {
		return nativeflow.Association{}, err
	}
	if err := flow.commit(ctx); err != nil {
		return nativeflow.Association{}, err
	}
	if flow.native.Status == "ready" {
		return nativeflow.Association{Status: "ready"}, nil
	}
	return flow.pendingView(), nil
}

// validateAssociationInput 验证所选原生交互动作所需的载荷
func validateAssociationInput(in *nativeflow.AssociationInput) error {
	// 每种绑定动作只接受该步骤需要的字段，避免沿用上一步残留的验证码或凭据
	switch in.Action {
	case "inspect", "restart":
		if in.Identifier != "" || in.CodeID != "" || in.Code != "" || in.Confirmation != "" {
			return nativeFailure()
		}

	case "send_code":
		if in.Identifier == "" || in.CodeID != "" || in.Code != "" || in.Confirmation != "" {
			return nativeFailure()
		}

	case "verify_code":
		if in.Identifier != "" || len(in.CodeID) != 43 || len(in.Code) != 6 || in.Confirmation != "" {
			return nativeFailure()
		}

	case "verify_mfa":
		if in.Identifier != "" || in.CodeID != "" || in.Code == "" || in.Confirmation != "" {
			return nativeFailure()
		}

	case "confirm_link", "confirm_create":
		if in.Identifier != "" || in.CodeID != "" || in.Code != "" || len(in.Confirmation) != 43 {
			return nativeFailure()
		}

	default:
		return nativeFailure()
	}

	return nil
}

// load 加载待处理的请求，并验证其事务和账号凭证
func (f *nativeAssociationFlow) load(ctx context.Context) error {
	proof := nativeflow.Proof{Handle: f.input.Handle, ClientID: f.input.ClientID, Verifier: f.input.Verifier}
	var err error
	f.native, f.request, err = readNativeProof(ctx, proof, "pending")
	if err != nil {
		return err
	}

	f.association, err = openNativeAssociation(f.native)

	if err != nil {
		return err
	}

	f.previous = f.native.Association
	f.user, err = nativeAssociationUser(ctx, f.association)

	if err != nil && f.input.Action != "restart" {
		return err
	}

	return nil
}

// prepare 验证联系证据并准备下一个关联状态
func (f *nativeAssociationFlow) prepare(ctx context.Context) error {
	switch f.input.Action {
	case "restart":
		f.association = &nativeAssociation{RequestID: f.native.RequestID, Stage: "contact_required"}
		f.user = nil
	case "send_code":
		return f.sendCode(ctx)
	case "verify_code":
		return f.verifyCode(ctx)
	}

	return nil
}

// sendCode 开始新的联系验证挑战
func (f *nativeAssociationFlow) sendCode(ctx context.Context) error {
	// 启动一个新的质询挑战，并丢弃之前的任何确认信息
	identifier, e := auth.NormaliseIdentifier(f.input.Identifier)

	if e != nil {
		return apperrors.ErrContactIdentifierInvalid
	}

	candidate, e := repository.ByIdentifier(ctx, identifier)

	if e != nil && !errors.Is(e, apperrors.ErrRecordNotFound) {
		return e
	}

	id := ""

	if candidate != nil {
		id = candidate.ID
	}

	codeID, e := nativeSendCode(
		ctx,
		identifier,
		f.native.RequestID,
		id,
		f.peer.Address,
		auth.CodePrincipal{ClientID: f.request.Auth.ClientID, SubjectHash: f.native.SubjectHash},
	)

	if e != nil {
		if apperrors.ServerFailure(e) {
			return e
		}

		return apperrors.WithRetryAfter(apperrors.ErrVerificationDeliveryLimited, time.Minute)
	}

	f.association = &nativeAssociation{RequestID: f.native.RequestID, Stage: "code_required", Identifier: identifier, CodeID: codeID}
	// 在接触凭证成功之前，将账号身份保留在交互之外
	f.user = nil

	return nil
}

// verifyCode 验证联系人所有权，并选择明确的链接或创建确认
func (f *nativeAssociationFlow) verifyCode(ctx context.Context) error {
	if f.association.Stage != "code_required" || !security.Equal(f.association.CodeID, f.input.CodeID) {
		return nativeFailure()
	}

	challenge, e := auth.VerifyCode(ctx, f.input.CodeID, f.input.Code, "mini_link", f.native.RequestID, "native", false)

	if e != nil {
		return auth.SessionFailure(e, apperrors.ErrAuthenticationVerification, "oidc.native.association.code")
	}

	if challenge.Identifier != f.association.Identifier || challenge.ClientID != f.request.Auth.ClientID {
		return nativeFailure()
	}
	f.challenge = challenge

	f.user, e = repository.ByIdentifier(ctx, f.association.Identifier)

	if e != nil && !errors.Is(e, apperrors.ErrRecordNotFound) {
		return e
	}

	// 对照账号当前的认证状态，判断先前取得的身份凭据是否仍然有效
	if f.user != nil && (f.user.Disabled || challenge.UserID != f.user.ID || challenge.Stamp != auth.AuthStamp(
		f.user,
	)) || f.user == nil && challenge.UserID != "" {
		return nativeFailure()
	}

	// 准备明确的确认以及任何所需的第二个验证因素
	now, e := database.WallClock(database.ForContext(ctx).Context(ctx))
	if e != nil {
		return apperrors.WithContext(e, "oidc.native.association.clock")
	}
	f.association.CodeID = ""
	f.association.VerifiedAt = now
	f.association.Proof = auth.ContactProof(challenge.Identifier)
	f.association.Confirmation = security.Token()

	if f.user == nil {
		f.association.Stage = "confirm_create"
	} else {
		f.association.UserID, f.association.Stamp = f.user.ID, auth.AuthStamp(f.user)
		f.association.Stage = "confirm_link"

		if f.user.TOTPSecret != "" {
			f.association.Stage = "mfa_required"
			f.association.Confirmation = ""
		}
	}

	return nil
}

// verifyMFA 在链接确认之前，验证现有的账号验证因素
func (f *nativeAssociationFlow) verifyMFA(ctx context.Context) error {
	if f.association.Stage != "mfa_required" || f.user == nil {
		return nativeFailure()
	}

	if allowed, err := cache.Allow(ctx, "native-mfa", f.native.RequestID, 5, 10*time.Minute); err != nil {
		return err
	} else if !allowed {
		return apperrors.WithRetryAfter(apperrors.ErrRequestRateLimited, 10*time.Minute)
	}

	factor, err := auth.VerifySecondFactorWithAction(ctx, f.user, f.input.Code, nil, func(tx *xorm.Session, verified model.AuthenticationFactor) error {
		f.association.Proof.Second = verified
		f.association.Stage = "confirm_link"
		f.association.Confirmation = security.Token()
		return f.applyAssociation(ctx, tx)
	})

	if err != nil {
		return err
	} else if factor == "" {
		return apperrors.ErrAuthenticationVerification
	}

	return nil
}

// commit 在确认或保存下一个关联步骤之前，锁定账号和事务
func (f *nativeAssociationFlow) commit(ctx context.Context) error {
	if f.input.Action == "verify_mfa" {
		return f.verifyMFA(ctx)
	}
	err := database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		return f.applyAssociation(ctx, tx)
	})
	if err == nil && f.challenge != nil {
		// 数据库操作已提交，此时才清理与这次操作对应的验证码挑战
		auth.ClearCommittedCode(ctx, f.input.CodeID, f.challenge, "oidc.native.association.cleanup")
	}
	return err
}

// applyAssociation 在确认或保存下一个关联步骤时保持当前权限
func (f *nativeAssociationFlow) applyAssociation(ctx context.Context, tx *xorm.Session) error {
	var err error
	// 按照授权、客户端、连接和请求的顺序锁定用户、客户端和连接
	if f.user != nil {
		// 在当前事务中锁定账号并复核凭据版本，后续写入使用同一份账号状态
		if err = auth.LockUser(tx, f.user); err != nil {
			return auth.SessionFailure(err, apperrors.ErrNativeLoginExpired, "oidc.native.association.user")
		}
	}

	creating := f.association.Stage == "confirm_create" && (f.input.Action == "verify_code" || f.input.Action == "confirm_create")
	var registration policy.Settings
	if creating {
		registration, _, err = policy.LockedRevision(tx.Context(ctx))
		if err != nil {
			return err
		}
	}

	confirming := f.input.Action == "confirm_link" || f.input.Action == "confirm_create"
	inspecting := f.input.Action == "inspect"
	f.connection, f.client, err = lockNativeConnection(tx, f.native.ConnectionID, f.request.Auth.ClientID, f.native.AuthorityEpoch, confirming)

	if err != nil {
		return err
	}

	if err = lockNativeRequest(tx, f.native, f.request, inspecting); err != nil {
		return err
	}

	if f.native.Association != f.previous {
		return apperrors.ErrNativeInteractionChanged
	}

	if err = validateNativeClient(f.client, f.request); err != nil {
		return err
	}

	if f.user != nil && (f.user.MustChangePassword || (f.client.RequireMFA && f.user.TOTPSecret == "")) {
		return apperrors.ErrAccountSecuritySetupRequired
	}

	if confirming {
		return f.confirm(ctx, tx, &registration)
	}
	if creating {
		if err := f.checkRegistration(&registration); err != nil {
			return err
		}
	}

	if !inspecting {
		if err = f.saveAssociation(ctx, tx); err != nil {
			return err
		}
	}

	return nil
}

// saveAssociation 存储平台账号关联的下一个有效步骤
func (f *nativeAssociationFlow) saveAssociation(ctx context.Context, tx *xorm.Session) error {
	if f.challenge != nil {
		if err := auth.ClaimContactCode(ctx, tx, f.input.CodeID, f.challenge); err != nil {
			return auth.SessionFailure(err, apperrors.ErrAuthenticationVerification, "oidc.native.association.claim")
		}
	}
	raw, err := json.Marshal(f.association)
	if err != nil {
		return err
	}

	// 在写入存储前封装敏感值，后续使用时再打开
	sealed, err := security.Seal(string(raw))

	if err != nil {
		return err
	}

	_, err = tx.Table("native_requests").Where("request_id=?", f.native.RequestID).
		Update(map[string]any{"association": sealed})
	return err
}

// confirm 确认所选的账号操作，并输出原生登录结果
func (f *nativeAssociationFlow) confirm(ctx context.Context, tx *xorm.Session, registration *policy.Settings) error {
	if !f.association.Proof.Valid() || f.association.VerifiedAt.IsZero() {
		return nativeFailure()
	}
	now, err := database.WallClock(tx)
	if err != nil {
		return apperrors.WithContext(err, "oidc.native.association.clock")
	}
	age := now.Sub(f.association.VerifiedAt)
	if age > 5*time.Minute || f.client.MaxSessionAgeSeconds > 0 && age > time.Duration(f.client.MaxSessionAgeSeconds)*time.Second {
		return nativeFailure()
	}

	want := "confirm_link"

	if f.input.Action == "confirm_create" {
		want = "confirm_create"
	}

	if f.association.Stage != want || !security.Equal(f.association.Confirmation, f.input.Confirmation) || f.association.Confirmation == "" {
		return nativeFailure()
	}

	if f.input.Action == "confirm_create" {
		if err := f.checkRegistration(registration); err != nil {
			return err
		}
		if err := f.createUser(ctx, tx); err != nil {
			return err
		}

	} else if f.user == nil || (f.user.TOTPSecret != "" || f.client.RequireMFA) && !f.association.Proof.HasMFA() {
		return nativeFailure()
	}

	// 将验证后的身份与原生权限关联，然后清除确认状态
	linked, err := f.linkIdentity(ctx, tx)

	if err != nil {
		return err
	}

	f.native.IdentityID = linked.ID

	if err := f.readyAssociation(ctx, tx, linked); err != nil {
		return err
	}

	var e error

	if _, e = tx.Table("native_requests").Where("request_id=?", f.native.RequestID).
		Update(map[string]any{"association": ""}); e != nil {
		return e
	}

	return nil
}

// createUser 在检查是否存在并发账号创建后，创建已验证的联系人账号
func (f *nativeAssociationFlow) createUser(ctx context.Context, tx *xorm.Session) error {
	if f.user != nil || f.association.UserID != "" {
		return nativeFailure()
	}

	// 在创建明确确认的账号之前，拒绝并发注册
	existing, e := repository.NewUserRepository(tx).ByIdentifier(f.association.Identifier)

	if e != nil && !errors.Is(e, apperrors.ErrRecordNotFound) {
		return e
	}

	if existing != nil {
		return apperrors.ErrAssociationAccountExists
	}

	f.user = repository.NewVerifiedContactUser(f.association.Identifier, "", "", f.client.ID)

	if e = repository.NewUserRepository(tx).Create(f.user); e != nil {
		if _, duplicate := database.UniqueViolation(e); duplicate {
			return apperrors.ErrAssociationAccountChanged
		}

		return e
	}

	if e = repository.WriteAudit(ctx, database.TransactionOf(tx),
		repository.AuditRecord(ctx, f.user.UID, f.user.UID, auditevent.AuthRegister, f.peer.Address),
	); e != nil {
		return e
	}

	return nil
}

// checkRegistration 根据当前的注册策略验证已验证的联系人信息
func (f *nativeAssociationFlow) checkRegistration(settings *policy.Settings) error {
	if !settings.Registration || f.client.RequireMFA {
		return apperrors.ErrApplicationRegistrationUnavailable
	}
	return apperrors.Rejected(apperrors.ErrContactRegistrationUnavailable, policy.CheckEmail(*settings, f.association.Identifier))
}

// linkIdentity 将验证过的平台身份与选定的账号关联起来
func (f *nativeAssociationFlow) linkIdentity(ctx context.Context, tx *xorm.Session) (*miniIdentity, error) {
	linked := new(miniIdentity)
	found, e := tx.Where(
		"platform=? AND app_id=? AND subject_kind=? AND subject_hash=?",
		f.connection.Platform,
		f.connection.AppID,
		f.native.SubjectKind,
		f.native.SubjectHash,
	).Get(
		linked,
	)

	if e != nil {
		return nil, e
	}

	if found && (linked.UserID != f.user.ID || f.native.IdentityID != "" && linked.ID != f.native.IdentityID) {
		return nil, apperrors.ErrPlatformIdentityLinked
	}

	if !found {
		if f.native.IdentityID != "" {
			return nil, nativeFailure()
		}

		// 将验证后的主体及其关联的审计信息插入到现有的账号事务数据中
		linked = &miniIdentity{
			ID:          security.Token(),
			UserID:      f.user.ID,
			Platform:    f.connection.Platform,
			AppID:       f.connection.AppID,
			SubjectKind: f.native.SubjectKind,
			SubjectHash: f.native.SubjectHash,
			CreatedAt:   time.Now().UTC(),
		}

		if _, e = tx.Insert(linked); e != nil {
			return nil, e
		}

		if e = repository.WriteAudit(ctx, database.TransactionOf(tx),
			repository.AuditRecord(ctx, f.user.UID, linked.ID, auditevent.IdentityMiniLinked, f.peer.Address),
		); e != nil {
			return nil, e
		}
	}

	return linked, nil
}

// pendingView 返回当前关联步骤中建立的账号和确认信息
func (f *nativeAssociationFlow) pendingView() nativeflow.Association {
	view := nativeflow.Association{
		Status: "pending", Step: f.association.Stage, Platform: f.connection.Platform, Scopes: f.request.Auth.Scopes,
		Client:     nativeflow.AssociationClient{ID: f.client.ID, Name: f.client.Name, NameI18n: f.client.NameI18n, Branding: f.client.Branding},
		Identifier: f.association.Identifier, CodeID: f.association.CodeID, Confirmation: f.association.Confirmation,
	}
	if f.user != nil {
		view.Account = &nativeflow.AssociationAccount{UID: f.user.UID, DisplayName: f.user.DisplayName}
	}
	return view
}

// readyAssociation 存储选定的授权同意，并在账号锁定状态下验证本机会话凭证
func (f *nativeAssociationFlow) readyAssociation(ctx context.Context, tx *xorm.Session, linked *miniIdentity) error {
	var e error

	if e = repository.MergeConsent(ctx, database.TransactionOf(tx), f.user.ID, f.client.ID, f.request.Auth.Scopes); e != nil {
		return e
	}

	// 构建用户锁下的最终验证所需的本地会话凭证
	proof := &model.Session{
		UserID:    f.user.ID,
		Proof:     f.association.Proof,
		AuthTime:  f.association.VerifiedAt,
		IP:        f.peer.Address,
		UserAgent: f.peer.UserAgent,
	}

	grant := nativeCompletion{
		native: f.native, request: f.request, connection: f.connection, client: f.client, user: f.user, identity: linked,
	}
	return nativeReady(ctx, tx, grant, proof, f.peer)
}
