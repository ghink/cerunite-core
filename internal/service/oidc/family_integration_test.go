package oidc

import (
	"context"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/repository"
	"github.com/lib/pq"
	protocol "github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// testCodeFamilyRevocation 验证已兑换的代码权限是否仍与同一令牌族相关联
func testCodeFamilyRevocation(t *testing.T, fixture *issuanceFixture, competing bool) {
	t.Helper()
	ctx := context.Background()
	f := newGrantFixture(t, fixture.engine)
	raw, err := json.Marshal(&f.request)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fixture.engine.Exec("INSERT INTO oidc_requests(id,data,expires_at) VALUES(?,?,?)",
		f.request.ID, string(raw), time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	code := security.Token()

	// 在颁发令牌系列之前，将授权代码与其存储的请求绑定在一起
	if err = fixture.storage.SaveAuthCode(ctx, f.request.ID, code); err != nil {
		t.Fatal(err)
	}
	request, err := fixture.storage.AuthRequestByCode(ctx, code)
	if err != nil {
		t.Fatal(err)
	}
	var contender op.AuthRequest
	if competing {
		contender, err = fixture.storage.AuthRequestByCode(ctx, code)
		if err != nil {
			t.Fatal(err)
		}
	}

	// 在第二次请求尝试发出之前，先完成第一次兑换
	access, refresh, _, err := fixture.storage.CreateAccessAndRefreshTokens(ctx, request, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = fixture.storage.DeleteAuthRequest(ctx, f.request.ID); err != nil {
		t.Fatal(err)
	}
	if !competing {
		contender, err = fixture.storage.AuthRequestByCode(ctx, code)
	}

	if err != nil || contender.GetClientID() != f.client.ID || contender.GetRedirectURI() != f.client.Redirects[0] {
		t.Fatal("redemption lost its client binding", err)
	}
	_, _, err = fixture.storage.CreateAccessToken(ctx, contender)
	var rejected *protocol.Error
	if !errors.As(err, &rejected) || rejected.ErrorType != protocol.InvalidGrant {
		t.Fatal("redeemed code was accepted", err)
	}
	if _, err = fixture.storage.TokenRequestByRefreshToken(ctx, refresh); err == nil {
		t.Fatal("code revocation retained the refresh credential")
	}
	if _, _, err = fixture.storage.loadAccess(ctx, access, f.user.UID); err == nil {
		t.Fatal("code revocation retained the access credential")
	}
}

// TestDrainFamilyBatchContinuesAfterFailure 验证每个家族都有独立的撤销机会
func TestDrainFamilyBatchContinuesAfterFailure(t *testing.T) {
	failed := apperrors.ErrServiceUnavailable
	visited := []string{}
	err := drainFamilyBatch(context.Background(), []string{"first", "second"}, func(ctx context.Context, id string) error {
		if _, exists := ctx.Deadline(); !exists {
			t.Error("family revocation had no deadline")
		}
		visited = append(visited, id)
		if id == "first" {
			return failed
		}
		return nil
	})
	if len(visited) != 2 || !errors.Is(err, failed) {
		t.Fatalf("family failure blocked the batch: %v, %v", visited, err)
	}
}

// testFamilyClaimDefersPendingWork 验证一个声明的批次是否还有空间容纳下一个家族
func testFamilyClaimDefersPendingWork(t *testing.T, engine *xorm.Engine) {
	t.Helper()
	ctx := context.Background()
	for index := 1; index <= 11; index++ {
		_, err := engine.DB().DB.ExecContext(ctx, `INSERT INTO oidc_family_revocations(family, next_attempt_at)
 VALUES('test-pending-' || $1::text, clock_timestamp() - (12-$1::integer)*interval '1 minute')`, index)
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if _, err := engine.Exec("DELETE FROM oidc_family_revocations WHERE family LIKE 'test-pending-%'"); err != nil {
			t.Error(err)
		}
	})

	first, err := claimFamilyRevocations(ctx)
	if err != nil || len(first) != 10 {
		t.Fatalf("claim first batch: %v, %v", first, err)
	}
	second, err := claimFamilyRevocations(ctx)
	if err != nil || len(second) != 1 || second[0] != "test-pending-11" {
		t.Fatalf("claim next batch: %v, %v", second, err)
	}
}

// replayFixture 该代码用于测试刷新功能，支持两代同款产品
type replayFixture struct {
	grant                       grantFixture
	access, oldRefresh, refresh string
	stale                       op.RefreshTokenRequest
	family                      string
}

// newReplayFixture 创建一个新的已使用刷新凭据及其活跃的后续版本
func newReplayFixture(t *testing.T, engine *xorm.Engine, storage *Storage) replayFixture {
	t.Helper()
	f := replayFixture{grant: newGrantFixture(t, engine)}
	ctx := context.Background()
	var err error
	_, f.oldRefresh, _, err = storage.CreateAccessAndRefreshTokens(ctx, &f.grant.request, "")
	if err != nil {
		t.Fatal(err)
	}
	f.stale, err = storage.TokenRequestByRefreshToken(ctx, f.oldRefresh)
	if err != nil {
		t.Fatal(err)
	}
	f.access, f.refresh, _, err = storage.CreateAccessAndRefreshTokens(ctx, f.stale, f.oldRefresh)
	if err != nil {
		t.Fatal(err)
	}
	f.family = f.stale.(*TokenData).Family
	return f
}

// testUnavailableRefreshKeepsFamily 检查对之前验证过的未使用凭据的更改
func testUnavailableRefreshKeepsFamily(t *testing.T, engine *xorm.Engine, storage *Storage) {
	for name, query := range map[string]string{
		"expired": "UPDATE oidc_refresh SET expires_at=clock_timestamp() WHERE hash=$1",
		"revoked": "UPDATE oidc_refresh SET revoked=true WHERE hash=$1",
		"missing": "DELETE FROM oidc_refresh WHERE hash=$1",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newGrantFixture(t, engine)
			access, refresh, _, err := storage.CreateAccessAndRefreshTokens(ctx, &f.request, "")
			if err != nil {
				t.Fatal(err)
			}
			request, err := storage.TokenRequestByRefreshToken(ctx, refresh)
			if err != nil {
				t.Fatal(err)
			}

			db := engine.DB().DB
			if _, err := db.ExecContext(ctx, query, security.Digest(refresh)); err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := storage.CreateAccessAndRefreshTokens(ctx, request, refresh); !errors.Is(err, op.ErrInvalidRefreshToken) {
				t.Fatal("unavailable refresh credential was not rejected", err)
			}

			family := request.(*TokenData).Family
			if blocked, err := repository.TokenFamilyBlocked(ctx, db, family); err != nil || blocked {
				t.Fatal("unavailable refresh credential blocked the family", blocked, err)
			}
			if _, _, err := storage.loadAccess(ctx, access, f.user.UID); err != nil {
				t.Fatal("access credential was revoked", err)
			}
		})
	}
}

// testDurableReplayRevocation 验证两条重放路径，通过失败的更新和工作协程重启来阻止令牌的使用
func testDurableReplayRevocation(t *testing.T, engine *xorm.Engine, storage *Storage) {
	for _, mode := range []string{"used refresh lookup", "rotation conflict", "lookup commit failure", "rotation commit failure"} {
		t.Run(mode, func(t *testing.T) {
			f := newReplayFixture(t, engine, storage)
			installReplayFailure(t, engine, mode == "lookup commit failure" || mode == "rotation commit failure")
			ctx := context.Background()
			var err error

			// 在轮换之前，验证所消耗的家族或声明授权
			if mode == "used refresh lookup" || mode == "lookup commit failure" {
				var grant op.RefreshTokenRequest
				grant, err = storage.TokenRequestByRefreshToken(ctx, f.oldRefresh)
				if err == nil {
					err = storage.validateRefreshGrant(ctx, grant, f.stale.GetClientID(), nil)
				}
			} else {
				_, _, _, err = storage.CreateAccessAndRefreshTokens(ctx, f.stale, f.oldRefresh)
			}
			var original *pq.Error

			if !errors.Is(err, apperrors.ErrOIDCFamilyRevocationUnavailable) || !errors.As(err, &original) || original.Code != "P0001" ||
				errors.Is(err, op.ErrInvalidRefreshToken) {
				t.Fatal("replay lost the update failure", err)
			}
			assertPendingFamilyBlocked(t, engine, storage, f)
			removeReplayFailure(t, engine)
			previous := S
			S = &Storage{}
			t.Cleanup(func() { S = previous })
			if err = DrainFamilyRevocations(ctx); err != nil {
				t.Fatal("new worker did not recover persisted intent", err)
			}
			var completed, revoked bool

			if err = engine.DB().DB.QueryRow("SELECT completed_at IS NOT NULL FROM oidc_family_revocations WHERE family=$1",
				f.family).Scan(&completed); err != nil || !completed {
				t.Fatal("revocation intent was not completed", completed, err)
			}
			if err = engine.DB().DB.QueryRow(
				"SELECT bool_and(revoked) FROM (SELECT revoked FROM oidc_tokens WHERE family=$1 UNION ALL SELECT revoked FROM oidc_refresh WHERE family=$1) credentials",
				f.family).Scan(&revoked); err != nil || !revoked {
				t.Fatal("worker did not revoke all family credentials", revoked, err)
			}
		})
	}
}

// installReplayFailure 为待处理的家族注入凭据更新或延迟提交失败信息
func installReplayFailure(t *testing.T, engine *xorm.Engine, deferred bool) {
	t.Helper()
	trigger := "CREATE TRIGGER fail_replay_update BEFORE UPDATE ON oidc_tokens FOR EACH ROW EXECUTE FUNCTION fail_replay_update()"
	if deferred {
		trigger =
			"CREATE CONSTRAINT TRIGGER fail_replay_update AFTER UPDATE ON oidc_tokens DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_replay_update()"
	}

	_, err := engine.Exec(data.StrConcat(`CREATE FUNCTION fail_replay_update() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
  IF EXISTS(SELECT 1 FROM oidc_family_revocations WHERE family=NEW.family) THEN
   RAISE EXCEPTION 'revocation fixture unavailable';
  END IF;
  RETURN NEW;
 END $$;`, trigger))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := engine.Exec("DROP TRIGGER IF EXISTS fail_replay_update ON oidc_tokens; DROP FUNCTION IF EXISTS fail_replay_update()"); err != nil {
			t.Error(err)
		}
	})
}

// removeReplayFailure 在重放恢复前恢复凭据更新
func removeReplayFailure(t *testing.T, engine *xorm.Engine) {
	t.Helper()
	if _, err := engine.Exec("DROP TRIGGER fail_replay_update ON oidc_tokens; DROP FUNCTION fail_replay_update()"); err != nil {
		t.Fatal(err)
	}
}

// assertPendingFamilyBlocked 验证持久意图，在令牌标志变更前阻止访问并进行轮换
func assertPendingFamilyBlocked(t *testing.T, engine *xorm.Engine, storage *Storage, f replayFixture) {
	t.Helper()
	ctx := context.Background()
	var pending, unchanged bool
	if err := engine.DB().DB.QueryRow("SELECT completed_at IS NULL FROM oidc_family_revocations WHERE family=$1",
		f.family).Scan(&pending); err != nil || !pending {
		t.Fatal("replay intent was not retained", pending, err)
	}
	if err := engine.DB().DB.QueryRow("SELECT NOT revoked FROM oidc_tokens WHERE id=$1", f.access).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("failure fixture did not roll back token changes", unchanged, err)
	}
	if _, _, err := storage.loadAccess(ctx, f.access, f.grant.user.UID); !errors.Is(err, op.ErrInvalidRefreshToken) {
		t.Fatal("pending family allowed access", err)
	}
	if _, err := storage.TokenRequestByRefreshToken(ctx, f.refresh); !errors.Is(err, op.ErrInvalidRefreshToken) {
		t.Fatal("pending family allowed refresh lookup", err)
	}
	if _, _, _, err := storage.CreateAccessAndRefreshTokens(ctx, f.stale, f.refresh); !errors.Is(err, op.ErrInvalidRefreshToken) {
		t.Fatal("pending family allowed a stale rotation request", err)
	}
}

// testReplayIntentSerialisation 验证一个已排队的重放行为，以防止在家族锁等待时发生轮换
func testReplayIntentSerialisation(t *testing.T, engine *xorm.Engine, storage *Storage, schema string) {
	f := newReplayFixture(t, engine, storage)
	ctx := context.Background()
	intent, err := engine.DB().DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer intent.Rollback()
	if err = lockFamily(ctx, intent, f.family); err != nil {
		t.Fatal(err)
	}
	if _, err = intent.ExecContext(ctx, "INSERT INTO oidc_family_revocations(family) VALUES($1)", f.family); err != nil {
		t.Fatal(err)
	}

	rotated := make(chan error, 1)
	go func() {
		_, _, _, err := storage.CreateAccessAndRefreshTokens(ctx, f.stale, f.refresh)
		rotated <- err
	}()
	waitBlocked(t, engine.DB().DB, schema, "pg_advisory_xact_lock")
	if err = intent.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = awaitError(t, rotated); !errors.Is(err, op.ErrInvalidRefreshToken) {
		t.Fatal("rotation bypassed a serialised replay intent", err)
	}
	if err = storage.revokeFamily(ctx, f.family); err != nil {
		t.Fatal(err)
	}
}
