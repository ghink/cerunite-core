package media

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/cache"
	"git.ghink.net/ghink/cerunite-core/internal/infra/config"
	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"

	"github.com/gofiber/fiber/v3"
	"xorm.io/xorm"
)

// uploadAttempt 通过独立应用发送一个头像上传，并返回其状态
func (f *lifecycleFixture) uploadAttempt(lock func(*xorm.Session) error) int {
	f.t.Helper()
	previous := cache.R
	cache.R = testutil.RateLimitRedis(f.t, 1, nil)
	defer func() { cache.R = previous }()
	app := testutil.App()
	app.Post("/avatar", func(c fiber.Ctx) error {
		result, err := CreateAvatar(c.Context(), database.E, AvatarUpload{
			User: f.user, Actor: f.user.UID, Address: c.IP(), Event: "account.avatar_uploaded",
			Origin: config.Get().URLs.API, Body: c.Body(), Lock: lock,
		})
		if err != nil {
			return err
		}
		return c.JSON(result)
	})

	request := httptest.NewRequest("POST", "/avatar", bytes.NewReader(imageFixture(f.t)))
	response, err := app.Test(request, fiber.TestConfig{Timeout: 20 * time.Second})
	if err != nil {
		f.t.Fatal(err)
	}
	return response.StatusCode
}

// unlocked 接受所有上传操作的权限验证
func unlocked(*xorm.Session) error { return nil }

// TestFailedUploadsReleaseTheirReservations 检查存储失败，不会耗尽待上传的限制
func TestFailedUploadsReleaseTheirReservations(t *testing.T) {
	fixture := newLifecycleFixture(t)
	record := fixture.localConnector()
	if err := os.Chmod(fixture.directory, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fixture.directory, 0700) })

	// 允许失败的转移次数超过当前限制
	for attempt := range pendingUploadLimit + 2 {
		if status := fixture.uploadAttempt(unlocked); status != 502 {
			t.Fatalf("attempt %d against failing storage returned %d", attempt, status)
		}
	}
	if fixture.count("user_id=? AND state='pending'", fixture.user.ID) != 0 {
		t.Fatal("failed uploads kept their pending reservations")
	}
	if fixture.count("connector_id=? AND state='retired' AND retired_at IS NOT NULL", record.ID) != pendingUploadLimit+2 {
		t.Fatal("failed uploads were not left to clean-up as retired assets")
	}

	// 在存储功能恢复后立即接受上传请求
	if err := os.Chmod(fixture.directory, 0700); err != nil {
		t.Fatal(err)
	}
	if status := fixture.uploadAttempt(unlocked); status != 200 {
		t.Fatal("upload after the storage recovered was refused", status)
	}
	if fixture.count("user_id=? AND state='active'", fixture.user.ID) != 1 {
		t.Fatal("recovered upload was not activated")
	}
}

// TestFailedActivationReleasesItsReservation 在不激活状态下检查存储的对象，以便进行清理
func TestFailedActivationReleasesItsReservation(t *testing.T) {
	fixture := newLifecycleFixture(t)
	record := fixture.localConnector()
	calls := 0
	expiring := func(*xorm.Session) error {
		calls++
		if calls%2 == 0 {
			return apperrors.ErrVerificationExpired
		}
		return nil
	}

	for range pendingUploadLimit + 1 {
		if status := fixture.uploadAttempt(expiring); status == 200 || status == 429 {
			t.Fatal("upload with a failing activation returned", status)
		}
	}
	if fixture.count("user_id=? AND state='pending'", fixture.user.ID) != 0 {
		t.Fatal("failed activations kept their pending reservations")
	}

	// 在书面对象的有效期结束后进行清理
	var retired []Asset
	if err := fixture.engine.Where("connector_id=? AND state='retired'", record.ID).Find(&retired); err != nil || len(retired) != pendingUploadLimit+1 {
		t.Fatal("released reservations are missing", len(retired), err)
	}
	if !fixture.stored(retired[0]) {
		t.Fatal("transferred object is missing before clean-up")
	}
	if _, err := fixture.engine.Exec("UPDATE media_assets SET retired_at=now()-interval '11 minutes' WHERE connector_id=?", record.ID); err != nil {
		t.Fatal(err)
	}
	if err := Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fixture.stored(retired[0]) || fixture.count("connector_id=?", record.ID) != 0 {
		t.Fatal("released reservations were not reclaimed with their objects")
	}
}

// TestUploadHoldsNoDecodingSlotBeyondNormalisation 检查预留和激活操作是否两个槽位都空闲
func TestUploadHoldsNoDecodingSlotBeyondNormalisation(t *testing.T) {
	fixture := newLifecycleFixture(t)
	fixture.localConnector()
	observed := 0
	observing := func(*xorm.Session) error {
		observed++
		if len(imageSlots) != 0 {
			t.Error("a decoding slot was held during a database stage of the upload")
		}
		return nil
	}

	if status := fixture.uploadAttempt(observing); status != 200 || observed != 2 {
		t.Fatal("upload did not pass both authority checks", status, observed)
	}
}

// TestDecodingSlotWaitIsBoundedAndCancellable 检查一个繁忙的时段是否暂时等待，并在使用后释放
func TestDecodingSlotWaitIsBoundedAndCancellable(t *testing.T) {
	previous := imageSlotWait
	t.Cleanup(func() { imageSlotWait = previous })
	raw := imageFixture(t)
	occupy := func() {
		for range cap(imageSlots) {
			imageSlots <- struct{}{}
		}
	}
	vacate := func() {
		for len(imageSlots) > 0 {
			<-imageSlots
		}
	}
	defer vacate()

	// 等待一个在限制内变为空闲的插槽
	occupy()
	imageSlotWait = 5 * time.Second
	started := time.Now()
	time.AfterFunc(100*time.Millisecond, func() { <-imageSlots })
	if _, err := normaliseBounded(context.Background(), raw); err != nil || time.Since(started) < 80*time.Millisecond {
		t.Fatal("upload did not wait for a decoding slot", err)
	}
	if len(imageSlots) != cap(imageSlots)-1 {
		t.Fatal("decoding slot was not released after normalisation")
	}

	// 当在指定时间内没有空闲时段时，报告服务繁忙状态
	vacate()
	occupy()
	imageSlotWait = 60 * time.Millisecond
	started = time.Now()
	_, err := normaliseBounded(context.Background(), raw)
	if !errors.Is(err, apperrors.ErrImageProcessingBusy) || time.Since(started) < 50*time.Millisecond || time.Since(started) > 2*time.Second {
		t.Fatal("busy decoding was not reported after the bounded wait", err)
	}

	// 停止等待，请求结束后即可执行
	imageSlotWait = 5 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	started = time.Now()
	_, err = normaliseBounded(ctx, raw)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, apperrors.ErrImageProcessingBusy) || time.Since(started) > 2*time.Second {
		t.Fatal("cancelled request kept waiting for a decoding slot", err)
	}
}
