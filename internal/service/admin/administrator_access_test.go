package admin

import (
	"context"
	"errors"
	"testing"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestLocalAdministratorMembership 在没有 HTTP 请求的情况下执行本地使用场景
func TestLocalAdministratorMembership(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	ctx := context.Background()
	ownerEmail, candidateEmail := "owner@example.test", "candidate@example.test"
	owner := model.User{ID: security.UUID(), UID: security.UID(), Email: &ownerEmail, Admin: true}
	candidate := model.User{ID: security.UUID(), UID: security.UID(), Email: &candidateEmail}
	if _, err := engine.Insert(&owner, &candidate); err != nil {
		t.Fatal(err)
	}

	// 拒绝失去最后一位管理员，以及不通过验证因素进行的晋升
	if _, err := SetAdministratorAccess(ctx, engine, owner.UID, false); !errors.Is(err, apperrors.ErrLastAdministratorRequired) {
		t.Fatalf("revocation returned %v", err)
	}
	if _, err := SetAdministratorAccess(ctx, engine, candidate.UID, true); !errors.Is(err, apperrors.ErrAdministratorEnrolmentRequired) {
		t.Fatalf("promotion returned %v", err)
	}

	// 通过审计记录为每位变更成员注册并转移会员资格
	if _, err := engine.Exec("UPDATE users SET totp_secret=? WHERE id=?", "test-factor", candidate.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := SetAdministratorAccess(ctx, engine, candidate.UID, true); err != nil {
		t.Fatal(err)
	}
	if changed, err := SetAdministratorAccess(ctx, engine, owner.UID, false); err != nil || !changed {
		t.Fatal(err)
	}

	if changed, err := SetAdministratorAccess(ctx, engine, owner.UID, false); err != nil || changed {
		t.Fatalf("repeated revocation changed membership: %v", err)
	}
	if changed, err := SetAdministratorAccess(ctx, engine, candidate.UID, true); err != nil || changed {
		t.Fatalf("repeated grant changed membership: %v", err)
	}

	var members []model.User
	if err := engine.Where("admin AND NOT disabled").Find(&members); err != nil {
		t.Fatal(err)
	}
	if len(members) != 1 || members[0].UID != candidate.UID {
		t.Fatal("unexpected administrator membership")
	}
	count, err := engine.Where("actor = ? AND event IN (?, ?)", "cli", "admin.grant", "admin.revoke").Count(new(model.Audit))
	if err != nil || count != 2 {
		t.Fatalf("expected two local membership records, got %d, %v", count, err)
	}
}
