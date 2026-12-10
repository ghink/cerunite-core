package events

import (
	"context"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
)

// deliveryClassFixture 通过 Webhook 创建隔离的消息和 Webhook 作业
func deliveryClassFixture(t *testing.T) {
	t.Helper()
	previous := database.E
	engine := testutil.PostgreSQL(t)
	database.E = engine
	t.Cleanup(func() { database.E = previous })
	for _, statement := range []string{
		data.StrConcat(
			"INSERT INTO connectors(id,kind,capability,name,configuration,sealed_secrets,enabled) ",
			"VALUES('webhook00001','webhook','webhook','Queue fixture','{}','',true)",
		),
		"INSERT INTO delivery_jobs(kind,endpoint_id,event_id,payload) VALUES('webhook','webhook00001','slow-event','{}')",
		"INSERT INTO delivery_jobs(kind,event_id,payload) VALUES('email','mail-first','{}'),('email','mail-second','{}')",
	} {
		if _, err := engine.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
}

// TestMessageQueueProgressesWhileWebhookWaits 验证先前被阻塞的 Webhook 不占用消息投递工作协程
func TestMessageQueueProgressesWhileWebhookWaits(t *testing.T) {
	deliveryClassFixture(t)
	started, release := make(chan struct{}), make(chan struct{})

	// 在检查消息队列的进度时，保持 webhook 投递开启状态
	webhookDone := make(chan error, 1)
	go func() {
		webhookDone <- drainJobs(context.Background(), true, func(ctx context.Context, j *job) (int, error) {
			if j.Kind != "webhook" {
				t.Error("webhook worker claimed a message")
			}
			close(started)
			select {
			case <-release:

			case <-ctx.Done():
			}
			return 0, context.DeadlineExceeded
		})
	}()
	defer func() {
		close(release)
		if err := <-webhookDone; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("webhook worker did not start")
	}

	messageDone := make(chan error, 1)
	var previous context.Context
	go func() {
		messageDone <- drainJobs(context.Background(), false, func(ctx context.Context, j *job) (int, error) {
			if j.Kind != "email" {
				t.Error("message worker claimed a webhook")
			}
			if _, ok := ctx.Deadline(); !ok {
				t.Error("job has no deadline")
			}
			if previous != nil && (previous == ctx || previous.Err() == nil || ctx.Err() != nil) {
				t.Error("jobs shared their attempt context")
			}
			previous = ctx
			return 0, nil
		})
	}()

	select {
	case err := <-messageDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked webhook delayed messages")
	}
	var delivered int
	if err := database.E.DB().QueryRow("SELECT count(*) FROM delivery_jobs WHERE kind='email' AND state='delivered'").Scan(&delivered); err != nil ||
		delivered != 2 {
		t.Fatal("messages were not committed independently", delivered, err)
	}
}
