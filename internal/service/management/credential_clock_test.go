package management

import (
	"context"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"xorm.io/xorm"
)

// TestCredentialRecheckUsesDatabaseExpiry 在拥有凭据的活载体到期后拒绝该活载体
func TestCredentialRecheckUsesDatabaseExpiry(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	const id = "credential-clock-fixture"
	hash := security.Digest("test bearer")
	ctx := context.WithValue(t.Context(), principalKey{}, &Principal{ID: id, hash: hash, revision: 1})
	const credential = `INSERT INTO management_credentials(id,name,secret_hash,revision,created_by,created_at,expires_at) VALUES(?,?,?,1,?,
		clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour')`
	if _, err := engine.Exec(credential, id, "Test clock", security.Digest("test client secret"), "test actor"); err != nil {
		t.Fatal(err)
	}
	const bearer = "INSERT INTO management_tokens(hash,credential_id,revision,expires_at) VALUES(?,?,1,clock_timestamp()+interval '5 minutes')"
	if _, err := engine.Exec(bearer, hash, id); err != nil {
		t.Fatal(err)
	}

	// 在拥有凭据的数据库时钟过期时，保持持有者存活
	check := func(tx *xorm.Session) error { return lockCredentialContext(ctx, tx) }
	if err := database.Transact(ctx, engine, check); err != nil {
		t.Fatal("current credential rejected", err)
	}
	if _, err := engine.Exec("UPDATE management_credentials SET expires_at=clock_timestamp()-interval '1 minute' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	if err := database.Transact(ctx, engine, check); !errors.Is(err, apperrors.ErrAuthenticationRequired) {
		t.Fatal("expired credential passed its transaction recheck", err)
	}
}
