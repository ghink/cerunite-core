package oidc

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n/content"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/authrequest"
	"git.ghink.net/ghink/cerunite-core/internal/service/connector"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"xorm.io/xorm"
)

// LoadBrowserConsent 加载与提供的浏览器凭证相关联的存储 OIDC 请求
func LoadBrowserConsent(ctx context.Context, id, browser string) (*Request, error) {
	request, err := S.Request(ctx, id)
	if err != nil {
		return nil, authrequest.LookupFailure(err, apperrors.ErrAuthorisationRequestExpired, "oidc.interaction.request")
	}
	if browser == "" || !security.Equal(request.Binding, security.Digest(browser)) {
		return nil, apperrors.ErrAuthorisationRequestExpired
	}
	return request, nil
}

// browserConsentApplication 在授权提示中标识依赖方
type browserConsentApplication struct {
	ClientID string                    `json:"client_id"`
	Name     string                    `json:"name"`
	NameI18n content.Text              `json:"name_i18n"`
	Branding model.ApplicationBranding `json:"branding"`
}

// browserConsentPrompt 满足浏览器要求，同时不暴露存储的请求
type browserConsentPrompt struct {
	LoginHint       string                     `json:"login_hint,omitempty"`
	MessageDelivery map[string]map[string]bool `json:"message_delivery"`
	Dynamic         bool                       `json:"dynamic"`
	MetadataHost    string                     `json:"metadata_host"`
	Client          browserConsentApplication  `json:"client"`
	Scopes          []string                   `json:"scopes"`
	Authenticated   bool                       `json:"authenticated"`
	Reauthenticate  bool                       `json:"reauthenticate"`
	MFARequired     bool                       `json:"mfa_required"`
}

// DescribeBrowserConsent 验证已认证应用的授权同意和身份验证要求
func DescribeBrowserConsent(ctx context.Context, request *Request, accountToken string) (*browserConsentPrompt, error) {
	if request.Complete || request.Denied {
		return nil, apperrors.WithContext(apperrors.ErrInteractionConsumed, "oidc.interaction.state")
	}
	client, err := browserConsentClient(ctx, request)
	if err != nil {
		return nil, err
	}
	session, user, err := optionalBrowserSession(ctx, accountToken)
	if err != nil {
		return nil, err
	}
	host, err := interactionMetadataHost(request)
	if err != nil {
		return nil, err
	}

	// 将应用可用的投递渠道和登录要求合并进同意页面需要展示的信息
	delivery, err := connector.DeliveryAvailability(ctx, request.Auth.ClientID)
	if err != nil {
		return nil, err
	}

	application := client.Model
	effective := request.withClientAuthentication(application.RequireMFA, application.MaxSessionAgeSeconds)
	return &browserConsentPrompt{
		LoginHint:       browserLoginHint(request.Auth.LoginHint),
		MessageDelivery: delivery,
		Dynamic:         request.MetadataVersion > 0,
		MetadataHost:    host,
		Client: browserConsentApplication{
			ClientID: client.GetID(),
			Name:     application.Name,
			NameI18n: application.NameI18n,
			Branding: application.Branding,
		},
		Scopes:         []string(request.Auth.Scopes),
		Authenticated:  user != nil,
		Reauthenticate: effective.requiresAuthentication(session, user),
		MFARequired:    effective.RequireMFA && (session == nil || !session.Proof.HasMFA()),
	}, nil
}

// browserLoginHint 选择有界单行文本作为可编辑的登录标识符
func browserLoginHint(hint string) string {
	if !utf8.ValidString(hint) || utf8.RuneCountInString(hint) > 320 || strings.IndexFunc(hint, unicode.IsControl) >= 0 {
		return ""
	}
	return strings.TrimSpace(hint)
}

// browserConsentClient 验证当前应用是否仍允许该待处理的浏览器请求
func browserConsentClient(ctx context.Context, request *Request) (*Client, error) {
	registered, err := S.GetClientByClientID(ctx, request.Auth.ClientID)
	if err != nil {
		failure := browserConsentFailure(err)
		if !errors.Is(failure, apperrors.ErrAuthorisationRequestExpired) {
			failure = apperrors.Rejected(apperrors.ErrApplicationUnavailable, err)
		}
		return nil, apperrors.WithContext(failure, "oidc.interaction.application")
	}
	client := registered.(*Client)
	if !registeredRedirect(client, request.Auth.RedirectURI) || client.Model.Dynamic != (request.MetadataVersion > 0) {
		return nil, apperrors.ErrAuthorisationRequestExpired
	}
	if snapshot := client.Metadata; snapshot != nil && (snapshot.Version != request.MetadataVersion || snapshot.PolicyVersion != request.MetadataPolicyVersion) {
		return nil, apperrors.ErrAuthorisationRequestExpired
	}
	if err := validateGrantedScopes(client.Model.AllowedScopes, request.Auth.Scopes); err != nil {
		return nil, browserConsentFailure(err)
	}
	return client, nil
}

// interactionMetadataHost 返回已验证的动态应用程序的域
func interactionMetadataHost(request *Request) (string, error) {
	if request.MetadataVersion <= 0 {
		return "", nil
	}
	application, err := url.Parse(request.Auth.ClientID)
	if err != nil {
		return "", apperrors.WithContext(apperrors.WithCause(apperrors.ErrClientMetadataUnavailable, err), "oidc.interaction.metadata")
	}
	return application.Hostname(), nil
}

// AcceptBrowserConsent 验证当前的凭证，并记录选定的浏览器授权信息
func AcceptBrowserConsent(ctx context.Context, request *Request, session *model.Session, user *model.User, address string) error {
	return browserConsentFailure(S.accept(ctx, request, session, user, address))
}

// browserConsentFailure 在授权同意验证后，选择可供浏览器使用的恢复选项
func browserConsentFailure(err error) error {
	if failure, ok := errors.AsType[*protocol.Error](err); ok {
		switch failure.ErrorType {
		case protocol.LoginRequired:
			return apperrors.WithCause(apperrors.ErrAuthorisationAuthenticationRequired, err)
		case protocol.InvalidClient, protocol.InvalidScope, protocol.InvalidGrant:
			return apperrors.WithCause(apperrors.ErrAuthorisationRequestExpired, err)
		}
	}
	return err
}

// RecordBrowserConsentDenial 原子性地记录浏览器的决策及其审计事件
func RecordBrowserConsentDenial(ctx context.Context, request *Request, user *model.User, address string) error {
	if request.Complete || request.Denied {
		return apperrors.ErrInteractionConsumed
	}
	denied := *request
	denied.Denied = true

	return database.Transact(ctx, database.ForContext(ctx), func(tx *xorm.Session) error {
		work := database.TransactionOf(tx)
		if err := authrequest.Update(ctx, work, request.ID, request.revision, &denied); err != nil {
			return err
		}
		record := repository.AuditRecord(ctx, user.UID, request.Auth.ClientID, auditevent.OIDCDenied, address)
		record.Outcome = "failure"
		record.Details = map[string]any{"error": "access_denied", "response_mode": string(request.Auth.ResponseMode)}
		return repository.WriteAudit(ctx, work, record)
	})
}

// ConsumeBrowserDenial 在消耗被拒绝的权限之前，重新检查依赖方的回调
func ConsumeBrowserDenial(ctx context.Context, request *Request) error {
	if request.NativeConnectionID != "" || request.Complete {
		return apperrors.ErrInteractionConsumed
	}
	client, err := S.GetClientByClientID(ctx, request.Auth.ClientID)
	if err != nil {
		return apperrors.WithContext(apperrors.Rejected(apperrors.ErrApplicationCallbackRemoved, err), "oidc.deny.application")
	}

	// 即使用户拒绝授权，也要在处理回调前确认此地址仍登记在应用上
	if !registeredRedirect(client.(*Client), request.Auth.RedirectURI) {
		return apperrors.ErrApplicationCallbackRemoved
	}
	return authrequest.Delete(ctx, database.ForContext(ctx).DB().DB, request.ID, request.revision)
}

// ListBrowserApplicationGrants 加载当前账号已连接的应用程序
func ListBrowserApplicationGrants(ctx context.Context, engine *xorm.Engine, userID string, size, offset int) ([]repository.ApplicationGrant, int64, error) {
	session := engine.NewSession().Context(ctx)
	defer session.Close()
	items, total, err := repository.ApplicationGrantPage(session, userID, size, offset)
	return items, total, apperrors.WithContext(err, "account.application.list")
}
