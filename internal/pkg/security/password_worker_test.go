package security

import (
	"context"
	"errors"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// TestPasswordWorkerBoundsAdmission 验证插槽的取消、队列到期以及成功重用情况
func TestPasswordWorkerBoundsAdmission(t *testing.T) {
	slots := make(chan struct{}, 1)
	slots <- struct{}{}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := acquirePasswordWorker(ctx, slots, time.Second); !errors.Is(err, context.Canceled) ||
		!errors.Is(err, apperrors.ErrServiceUnavailable) {
		t.Fatal("cancelled derivation did not preserve its cause", err)
	}
	if err := acquirePasswordWorker(context.Background(), slots, time.Millisecond); !errors.Is(err, context.DeadlineExceeded) ||
		!errors.Is(err, apperrors.ErrServiceUnavailable) {
		t.Fatal("saturated password workers did not bound admission", err)
	}

	<-slots
	if err := acquirePasswordWorker(context.Background(), slots, time.Second); err != nil || len(slots) != 1 {
		t.Fatal("worker slot was unavailable after release", err)
	}
}
