// cspell:ignore recordset
package dynamic

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"go.gh.ink/toolbox/xfmt"
)

// fillRegistrationCapacity 为实际注册表容量边界创建有效的过期快照
func fillRegistrationCapacity(t *testing.T, db *sql.DB) {
	t.Helper()
	entries := make([]map[string]any, 10000)

	for index := range entries {
		id := xfmt.Sprintf("https://capacity.example/metadata/%d", index)
		metadata := document(id, "Expired registration").Metadata
		entries[index] = map[string]any{
			"client_id": id, "id": xfmt.Sprintf("dc_capacity_%d", index),
			"metadata": metadata, "fingerprint": metadata.Fingerprint(),
		}
	}

	encoded, err := json.Marshal(entries)

	if err != nil {
		t.Fatal(err)
	}

	const clients = `INSERT INTO oidc_clients(id,name,kind,secret_hash,redirects,logout_redirects,allowed_scopes,dynamic)
		SELECT client_id,'Expired registration','public','',metadata->'redirect_uris','[]',metadata->'scopes',true
		FROM jsonb_to_recordset($1) AS entry(client_id text,metadata jsonb)`
	mustExec(t, db, clients, string(encoded))
	const snapshots = `INSERT INTO oidc_client_metadata(client_id,id,version,revision,policy_version,
		fingerprint,metadata,fetched_at,expires_at)
		SELECT client_id,id,1,1,2,fingerprint,metadata,now()-interval '3 days',now()-interval '2 days'
		FROM jsonb_to_recordset($1) AS entry(client_id text,id text,metadata jsonb,fingerprint text)`
	mustExec(t, db, snapshots, string(encoded))
}

// TestRegistrationCapacityRecovery 通过一次有界维护批次重新打开整个注册表
func TestRegistrationCapacityRecovery(t *testing.T) {
	db := registryFixture(t)
	enabled(t, db, true)
	fillRegistrationCapacity(t, db)
	const id = "https://new.example/metadata"
	ctx := context.Background()

	if _, err := commitSnapshot(ctx, id, 2, nil, document(id, "New registration")); !errors.Is(err, apperrors.ErrClientMetadataUnavailable) {
		t.Fatal("full registry accepted an additional application", err)
	}

	if removed, err := PruneUnused(ctx); err != nil || removed != 500 {
		t.Fatal("maintenance did not reclaim exactly one bounded batch", removed, err)
	}

	if _, err := commitSnapshot(ctx, id, 2, nil, document(id, "New registration")); err != nil {
		t.Fatal("reclaimed capacity could not accept a new application", err)
	}

	var count int

	if err := db.QueryRow("SELECT count(*) FROM oidc_client_metadata").Scan(&count); err != nil || count != 9501 {
		t.Fatal("registry capacity accounting changed after reclamation", count, err)
	}
}
