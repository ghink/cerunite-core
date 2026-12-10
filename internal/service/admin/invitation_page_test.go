package admin

import (
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/service/auth"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
)

// TestPendingInvitationPages 保持完整页面和空页面的相同资格和计数
func TestPendingInvitationPages(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	now := time.Now().UTC()
	first, second := security.UUID(), security.UUID()
	for i, id := range []string{first, second, security.UUID(), security.UUID()} {
		link := auth.OneTimeLink{
			Hash: security.Digest(id), Purpose: "invite", InvitationID: id, Email: "invited@example.test",
			CreatedAt: now.Add(time.Duration(i) * time.Second), ExpiresAt: now.Add(time.Hour),
		}
		switch i {
		case 2:
			link.ExpiresAt = now.Add(-time.Minute)
		case 3:
			link.UsedAt = &now
		}
		if _, err := engine.Insert(&link); err != nil {
			t.Fatal(err)
		}
	}

	for page, expected := range []string{second, first, ""} {
		items, total, err := ListPendingInvitations(t.Context(), engine, model.Page{Number: page + 1, Size: 1})
		if err != nil || total != 2 || items == nil {
			t.Fatal("incorrect invitation tally", total, err)
		}
		if expected == "" && len(items) != 0 || expected != "" && (len(items) != 1 || items[0].ID != expected) {
			t.Fatal("incorrect invitation page", page+1)
		}
	}
}
