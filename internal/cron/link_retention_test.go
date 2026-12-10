package cron

import (
	"context"
	"testing"
)

// TestLinkRequestRetention 在保留实时队列条目的同时，移除过期的加密请求
func TestLinkRequestRetention(t *testing.T) {
	engine := retentionEngine(t)
	if _, err := engine.Exec(`INSERT INTO auth_link_requests(payload,expires_at) VALUES
  ('expired',now()-interval '1 minute'),('live',now()+interval '1 minute')`); err != nil {
		t.Fatal(err)
	}
	if err := cleanRecords(context.Background()); err != nil {
		t.Fatal(err)
	}
	var count int
	var payload string
	if err := engine.DB().QueryRow("SELECT count(*),min(payload) FROM auth_link_requests").Scan(&count, &payload); err != nil || count != 1 || payload != "live" {
		t.Fatal("email-link retention removed live work or retained expired input", count, err)
	}
}
