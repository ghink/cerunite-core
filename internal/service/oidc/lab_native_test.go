//go:build locallab

package oidc

import (
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestLocalLabRejectsOrdinaryConfiguration 在访问数据库之前检查标记的适配器
func TestLocalLabRejectsOrdinaryConfiguration(t *testing.T) {
	if err := InitLocalLab(t.Context(), nil); !errors.Is(err, apperrors.ErrLocalLabConfiguration) {
		t.Fatalf("lab initialisation returned %v", err)
	}
}

// TestLocalWebRegistration 验证并发登记只写一次审计和投递任务，任一写入失败时整笔回滚
func TestLocalWebRegistration(t *testing.T) {
	ctx := t.Context()
	if err := RegisterLocalWebClient(ctx, nil, "wrong"); !errors.Is(err, apperrors.ErrLocalLabConfiguration) {
		t.Fatalf("invalid lab identifier returned %v", err)
	}
	engine := testutil.PostgreSQL(t)
	db := engine.DB().DB
	const endpoint = `INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets,enabled)
		VALUES('fixture00001','webhook','webhook','demo','{"events":["client.create"]}','',true)`
	if _, err := db.ExecContext(ctx, endpoint); err != nil {
		t.Fatal(err)
	}

	// 并发重试必须看到同一条已提交的应用和对应审计
	const id = "cu_fixture00001"
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- RegisterLocalWebClient(ctx, engine, id) }()
	}
	if err := errors.Join(<-results, <-results); err != nil {
		t.Fatal(err)
	}

	const totals = `SELECT (SELECT count(*) FROM oidc_clients WHERE id=$1 AND kind='public' AND redirects->>0='http://localhost:4010/callback'),
		(SELECT count(*) FROM audits WHERE target=$1 AND event='client.create' AND details->>'source'='local-integration-fixture'),
		(SELECT count(*) FROM delivery_jobs WHERE kind='webhook' AND payload->'data'->>'client_id'=$1)`
	counts := func(id string) [3]int {
		t.Helper()
		var n [3]int
		if err := db.QueryRowContext(ctx, totals, id).Scan(&n[0], &n[1], &n[2]); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if got := counts(id); got != [3]int{1, 1, 1} {
		t.Fatalf("registered client, audit and delivery counts %v", got)
	}

	// 拒绝占用已有标识的其他应用，并检查队列故障能否回滚登记
	if _, err := db.ExecContext(ctx, "UPDATE oidc_clients SET name='another app' WHERE id=$1", id); err != nil {
		t.Fatal(err)
	}
	if err := RegisterLocalWebClient(ctx, engine, id); !errors.Is(err, apperrors.ErrLocalLabConfiguration) {
		t.Fatalf("conflicting application returned %v", err)
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE delivery_jobs ADD CHECK (kind<>'webhook') NOT VALID"); err != nil {
		t.Fatal(err)
	}
	const other = "cu_fixture00002"
	if err := RegisterLocalWebClient(ctx, engine, other); err == nil {
		t.Fatal("registration succeeded while the webhook queue rejected writes")
	}
	if got := counts(other); got != [3]int{} {
		t.Fatalf("rolled-back client, audit and delivery counts %v", got)
	}
}
