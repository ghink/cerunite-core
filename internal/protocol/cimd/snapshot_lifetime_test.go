package cimd

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// TestVerifiedSnapshotMinimumLifetime 检查具有限制性 HTTP 缓存指令的有效文档，避免重复获取
func TestVerifiedSnapshotMinimumLifetime(t *testing.T) {
	for _, kind := range []string{"max-age=0", "no-cache", "no-store", "private", "origin variation"} {
		t.Run(kind, func(t *testing.T) {
			fetcher, id, _ := tlsFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", kind)

				if kind == "origin variation" {
					w.Header().Set("Vary", "Origin")
					w.Header().Set("Cache-Control", "max-age=600")
				}

				_, _ = w.Write([]byte(`{"client_id":"https://example.com/oauth/client-metadata","redirect_uris":["https://example.com/callback"]}`))
			})
			document, err := fetcher.Fetch(context.Background(), id)

			if err != nil {
				t.Fatal(err)
			}

			lifetime := document.ExpiresAt.Sub(document.FetchedAt)

			if lifetime < time.Minute || lifetime > 24*time.Hour {
				t.Fatal("verified snapshot lifetime escaped its policy bounds", lifetime)
			}

			if kind == "origin variation" && lifetime < 9*time.Minute {
				t.Fatal("absent origin header unnecessarily discarded explicit freshness")
			}
		})
	}
}
