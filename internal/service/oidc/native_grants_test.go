package oidc

import (
	"context"
	"fmt"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// TestRevokeNativeIdentityGrantsMatchesStoredTokenData 验证与持久化身份密钥相关的解绑目标
func TestRevokeNativeIdentityGrantsMatchesStoredTokenData(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	fixture := newGrantFixture(t, engine)
	const identityID = "linked-platform-identity"
	for _, table := range []struct{ name, key string }{{"oidc_tokens", "id"}, {"oidc_refresh", "hash"}} {
		for _, nativeID := range []string{identityID, "other-platform-identity", ""} {
			data, err := json.Marshal(&TokenData{NativeIdentityID: nativeID})
			if err != nil {
				t.Fatal(err)
			}
			_, err = engine.Exec(fmt.Sprint(
				"INSERT INTO ", table.name, "(", table.key, ",subject,client_id,family,data,expires_at,session_id) ",
				"VALUES(?,?,?,?,?,clock_timestamp()+interval '1 hour',?)",
			),
				security.Token(), fixture.user.UID, fixture.client.ID, security.Token(), string(data), fixture.session.ID)
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := database.Transact(context.Background(), engine, func(tx *xorm.Session) error {
		return repository.RevokeNativeIdentityGrants(context.Background(), tx, fixture.user.UID, identityID)
	}); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"oidc_tokens", "oidc_refresh"} {
		var id string
		var count int
		err := engine.DB().QueryRow(data.StrConcat(
			"SELECT coalesce(min(data::jsonb->>'native_identity_id'),''),count(*) FROM ",
			table,
			" WHERE revoked",
		)).Scan(&id, &count)
		if err != nil || count != 1 || id != identityID {
			t.Fatalf("%s revoked %d grants for identity %q: %v", table, count, id, err)
		}
	}
}
