package auth

import (
	"context"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/service/authrequest"
	"git.ghink.net/ghink/cerunite-core/internal/service/dynamic"
)

// SourceApplication 根据浏览器绑定的授权请求验证的应用程序
type SourceApplication struct {
	// ID 标识发起身份验证的应用
	ID string
}

// CurrentSourceApplication 当请求包含一个可信的发起应用时，识别该可信的发起应用
func CurrentSourceApplication(ctx context.Context) SourceApplication {
	return browserRequestFor(ctx).source
}

// WithSourceApplication 附加经过验证的应用权限及其审计归属
func WithSourceApplication(ctx context.Context, source SourceApplication) context.Context {
	state := browserRequestFor(ctx)
	state.source = source
	return repository.WithAuditClient(context.WithValue(ctx, browserRequestKey{}, state), source.ID)
}

// ResolveLoginSource 验证当前浏览器授权请求的应用来源
func ResolveLoginSource(ctx context.Context, id, browser string) (SourceApplication, error) {
	if id == "" || len(id) > 128 {
		return SourceApplication{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.source")
	}
	if strings.HasPrefix(id, "device.") {
		return resolveDeviceSource(ctx, id, browser)
	}
	return resolveApplicationSource(ctx, id, browser)
}

// resolveDeviceSource 验证实时浏览器绑定设备交互的应用
func resolveDeviceSource(ctx context.Context, id, browser string) (SourceApplication, error) {
	source, err := authrequest.DeviceSource(ctx, database.ForContext(ctx).DB().DB, id)
	if err != nil {
		return SourceApplication{}, authrequest.LookupFailure(err, apperrors.ErrDeviceAuthorisationExpired, "authentication.source")
	}
	if browser == "" || !security.Equal(source.Binding, security.Digest(browser)) {
		return SourceApplication{}, apperrors.ErrDeviceAuthorisationExpired
	}
	return SourceApplication{ID: source.ClientID}, nil
}

// resolveApplicationSource 验证实时浏览器绑定授权请求的适用性
func resolveApplicationSource(ctx context.Context, id, browser string) (SourceApplication, error) {
	pending, err := authrequest.ApplicationSource(ctx, database.ForContext(ctx).DB().DB, id)
	if err != nil {
		return SourceApplication{}, authrequest.LookupFailure(err, apperrors.ErrApplicationLoginExpired, "authentication.source")
	}
	if !security.Equal(pending.Binding, security.Digest(browser)) {
		return SourceApplication{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "auth.bind_application_source")
	}
	if pending.MetadataVersion > 0 {
		if err := dynamic.Check(ctx, pending.ClientID, pending.MetadataVersion, pending.MetadataPolicyVersion); err != nil {
			return SourceApplication{}, authrequest.LookupFailure(err, apperrors.ErrApplicationLoginExpired, "authentication.source")
		}
	}
	return SourceApplication{ID: pending.ClientID}, nil
}
