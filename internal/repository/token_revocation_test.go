package repository_test

import (
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// TestRevokeTokenGrantsScopes 验证撤销操作仅改变了与指定权限绑定的凭据
func TestRevokeTokenGrantsScopes(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	ctx := t.Context()
	email, otherEmail := "one@example.com", "two@example.com"
	user := model.User{ID: security.UUID(), UID: security.UID(), Email: &email}
	otherUser := model.User{ID: security.UUID(), UID: security.UID(), Email: &otherEmail}
	client := model.Client{ID: "test-client", Name: "Test", Kind: "public", Redirects: []string{"https://app.example.com/callback"}}
	otherClient := client
	otherClient.ID = "other-client"
	if _, err := engine.Insert(&user, &otherUser); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Insert(&client, &otherClient); err != nil {
		t.Fatal(err)
	}

	// 提供不同的凭据，这些凭据在家庭、来源身份、会话或支持权限上有所不同
	session, otherSession := security.Token(), security.Token()
	family, otherFamily := "test-family", "other-family"
	identity := "test-identity"
	support := []byte(`{"SupportStamp":"test-stamp","NativeIdentityID":"test-identity"}`)
	credentials := []repository.IssuedToken{
		{Key: "matched", Family: family, SessionID: session, Data: support},
		{Key: "other-user", Subject: otherUser.UID, Family: family, SessionID: session, Data: support},
		{Key: "other-client", ClientID: otherClient.ID, Family: family, SessionID: session, Data: support},
		{Key: "other-family", Family: otherFamily, SessionID: session, Data: support},
		{Key: "other-session", Family: family, SessionID: otherSession, Data: support},
		{Key: "other-identity", Family: family, SessionID: session, Data: []byte(`{"SupportStamp":"test-stamp"}`)},
		{Key: "ordinary", Family: family, SessionID: session, Data: []byte(`{"NativeIdentityID":"test-identity"}`)},
	}

	// 使用相同的存储来源权限发出两种类型的凭据
	if err := database.TransactSQL(ctx, engine.DB().DB, nil, func(tx database.Transaction) error {

		// 针对隔离的数据库执行每个撤销作用域的操作
		for _, entry := range credentials {
			if entry.Subject == "" {
				entry.Subject = user.UID
			}
			if entry.ClientID == "" {
				entry.ClientID = client.ID
			}

			entry.ExpiresAt = time.Now().Add(time.Hour)
			if err := repository.InsertAccessToken(ctx, tx, entry); err != nil {
				return err
			}
			if err := repository.InsertRefreshToken(ctx, tx, entry); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// 没有选择器的作用域永远不能更改任何凭据
	apply := func(scope repository.TokenGrantScope, wantChanged bool, wantErr error) {
		t.Helper()
		var changed bool
		err := database.TransactSQL(ctx, engine.DB().DB, nil, func(tx database.Transaction) error {
			var err error
			changed, err = repository.RevokeTokenGrants(ctx, tx, scope)
			return err
		})
		if changed != wantChanged || !errors.Is(err, wantErr) {
			t.Fatalf("revocation changed=%t, error=%v, want changed=%t, error=%v", changed, err, wantChanged, wantErr)
		}
	}

	assertRevoked := func(query string, want int) {
		t.Helper()
		var count int
		if err := engine.DB().QueryRowContext(ctx, query).Scan(&count); err != nil || count != want {
			t.Fatalf("revoked %d tokens, want %d: %v", count, want, err)
		}
	}

	const revokedAccess = "SELECT count(*) FROM oidc_tokens WHERE revoked"
	const revokedRefresh = "SELECT count(*) FROM oidc_refresh WHERE revoked"
	apply(repository.TokenGrantScope{}, false, apperrors.ErrInternal)
	assertRevoked(revokedAccess, 0)
	assertRevoked(revokedRefresh, 0)

	// 仅限访问的撤销操作会让权威撤销家族的刷新凭据仍然可用
	scope := repository.TokenGrantScope{
		Subject: &user.UID, ClientID: &client.ID, SessionID: &session,
		Family: &family, NativeIdentityID: &identity, SupportOnly: true, AccessOnly: true,
	}
	apply(scope, true, nil)
	apply(scope, false, nil)
	assertRevoked(revokedAccess, 1)
	assertRevoked(revokedRefresh, 0)
	assertRevoked(data.StrConcat(revokedAccess, " AND id='matched'"), 1)

	scope.AccessOnly = false
	apply(scope, true, nil)
	apply(scope, false, nil)
	assertRevoked(revokedAccess, 1)
	assertRevoked(revokedRefresh, 1)
	assertRevoked(data.StrConcat(revokedRefresh, " AND hash='matched'"), 1)
}
