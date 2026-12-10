package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestReconciliationLeaseFencesExpiredOwners 验证接管功能，拒绝陈旧写入和陈旧释放操作
func TestReconciliationLeaseFencesExpiredOwners(t *testing.T) {
	identityTestDatabase(t)
	database.E.SetMaxOpenConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, err := acquireReconciliationLease(ctx)
	if err != nil || first == "" {
		t.Fatal("initial lease unavailable", err)
	}
	if second, err := acquireReconciliationLease(ctx); err != nil || second != "" {
		t.Fatal("concurrent lease was not excluded", err)
	}
	if _, err := database.E.Exec("UPDATE platform_reconciliation_lease SET expires_at=clock_timestamp()-interval '1 second' WHERE id=1"); err != nil {
		t.Fatal(err)
	}

	// 在获得新的租约之前，拒绝来自过期所有者的检查点
	if err := storeAlipayCheck(ctx, first, &Connection{}, "invalid", time.Now()); !errors.Is(err, apperrors.ErrPlatformUnavailable) {
		t.Fatal("expired owner retained write authority", err)
	}
	second, err := acquireReconciliationLease(ctx)
	if err != nil || second == "" || second == first {
		t.Fatal("expired lease was not replaced", err)
	}
	if err := storeAlipayCheck(ctx, first, &Connection{}, "invalid", time.Now()); !errors.Is(err, apperrors.ErrPlatformUnavailable) {
		t.Fatal("replaced owner retained write authority", err)
	}
	if err := releaseReconciliationLease(ctx, first); err != nil {
		t.Fatal(err)
	}

	if third, err := acquireReconciliationLease(ctx); err != nil || third != "" {
		t.Fatal("stale release removed the replacement lease", err)
	}
	if err := releaseReconciliationLease(ctx, second); err != nil {
		t.Fatal(err)
	}
	third, err := acquireReconciliationLease(ctx)
	if err != nil || third == "" {
		t.Fatal("released lease could not be acquired", err)
	}
	if err := releaseReconciliationLease(ctx, third); err != nil {
		t.Fatal(err)
	}
}
