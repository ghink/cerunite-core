package httpfault

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
)

// RetryAfter 返回临时 HTTP 失败时的有限重试延迟时间，单位为秒
func RetryAfter(err error, status int) string {
	if status == http.StatusServiceUnavailable {
		return "3"
	}
	var retry *apperrors.RetryError

	if status != http.StatusTooManyRequests || !errors.As(err, &retry) {
		return ""
	}

	delay := min(max(retry.After, 0), 24*time.Hour)
	seconds := (delay + time.Second - 1) / time.Second

	if seconds > 0 {
		return strconv.FormatInt(int64(seconds), 10)
	}
	return ""
}
