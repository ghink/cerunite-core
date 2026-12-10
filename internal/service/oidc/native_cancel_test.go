package oidc

import (
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
)

// verifyCancellationAtExpiry 验证在拒绝请求后请求是否确实会过期，以确保会话不会被隐藏
func (fixture *nativeFixture) verifyCancellationAtExpiry(t *testing.T) {
	user, client, connection, _, _ := fixture.seed(t)
	start := fixture.begin(t, client, connection, "expiry-at-denial")
	fixture.approve(t, start, client, user)
	expire := `CREATE FUNCTION expire_denied_request() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN UPDATE oidc_requests SET expires_at=clock_timestamp() WHERE id=NEW.request_id; RETURN NEW; END $$;
CREATE TRIGGER expire_denied_request AFTER UPDATE OF status ON native_requests
FOR EACH ROW WHEN (NEW.status='denied') EXECUTE FUNCTION expire_denied_request()`
	if _, err := fixture.engine.Exec(expire); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := fixture.engine.Exec("DROP FUNCTION expire_denied_request() CASCADE"); err != nil {
			t.Error(err)
		}
	})
	status, result := fixture.call(t, "/native/v1/cancel", nativeProof(start, client), false)
	expectNativeStatus(t, status, 200, result)
	fixture.assertCancelledSession(t, start, connection.ID)
}

// verifyCancellationRetry 验证失败的删除操作在请求被拒绝后可以重试
func (fixture *nativeFixture) verifyCancellationRetry(t *testing.T) {
	user, client, connection, _, _ := fixture.seed(t)
	start := fixture.begin(t, client, connection, "retry-cleanup")
	fixture.approve(t, start, client, user)
	if _, err := fixture.engine.Exec("CREATE TABLE held_native_session (id text REFERENCES sessions(id))"); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.engine.Exec("INSERT INTO held_native_session SELECT session_id FROM native_sessions WHERE connection_id=?", connection.ID); err != nil {
		t.Fatal(err)
	}

	proof := nativeProof(start, client)
	status, result := fixture.call(t, "/native/v1/cancel", proof, false)
	expectNativeStatus(t, status, 500, result)
	if _, err := fixture.engine.Exec("DROP TABLE held_native_session"); err != nil {
		t.Fatal(err)
	}
	status, result = fixture.call(t, "/native/v1/cancel", proof, false)
	expectNativeStatus(t, status, 200, result)
	fixture.assertCancelledSession(t, start, connection.ID)
}

// assertCancelledSession 验证被拒绝的请求是否有一个审计事件且没有原生会话
func (fixture *nativeFixture) assertCancelledSession(t *testing.T, start nativeStart, connectionID string) {
	t.Helper()
	var sessions, audits int
	query := `SELECT (SELECT count(*) FROM native_sessions WHERE connection_id=$1),
 (SELECT count(*) FROM audits WHERE target=n.request_id AND event=$2)
 FROM native_requests n WHERE handle_hash=$3 AND status='denied'`
	err := fixture.engine.DB().DB.QueryRow(query, connectionID, auditevent.IdentityMiniCancelled, security.Digest(start.handle)).Scan(&sessions, &audits)
	if err != nil || sessions != 0 || audits != 1 {
		t.Fatalf("cancelled request has %d sessions and %d audits: %v", sessions, audits, err)
	}
}
