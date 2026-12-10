package notify

import (
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"go.gh.ink/toolbox/data"
)

// SecurityEventLabel 用接收方的语言描述安全通知
func SecurityEventLabel(locale, event string) string {
	return auditevent.SecurityNoticeLabel(locale, event)
}

// instanceZone 为没有偏好设置的接收方返回实例的时区
var instanceZone = func() *time.Location { return time.Local }

// NoticeZone 解析接收方的时间区名称，并在无法解析时回退到实例区
func NoticeZone(zoneinfo string) *time.Location {
	if zoneinfo != "" {
		if zone, err := time.LoadLocation(zoneinfo); err == nil {
			return zone
		}
	}
	if zone := instanceZone(); zone != nil {
		return zone
	}
	return time.UTC
}

// zoneOffset 该语句描述了一种表示时刻与 UTC 之间偏移量的方式，这种表达方式不需要使用时区缩写
func zoneOffset(at time.Time) string {
	if _, seconds := at.Zone(); seconds == 0 {
		return "UTC"
	}
	return data.StrConcat("UTC", at.Format("-07:00"))
}

// noticeTime 将指定区域内的某个事件发生的时刻以接收方的语言呈现给电子邮件
func noticeTime(locale string, at time.Time, zone *time.Location) string {
	if zone == nil {
		zone = NoticeZone("")
	}
	local := at.In(zone)
	if i18n.Normalise(locale) == i18n.English {
		return data.StrConcat(local.Format("2 January 2006 at 15:04"), " (", zoneOffset(local), ")")
	}
	return data.StrConcat(local.Format("2006年1月2日 15:04"), "（", zoneOffset(local), "）")
}

// compactNoticeTime 在给定区域内，根据短信参数调整长度，记录事件发生的那一刻
func compactNoticeTime(at time.Time, zone *time.Location) string {
	if zone == nil {
		zone = NoticeZone("")
	}
	local := at.In(zone)
	return data.StrConcat(local.Format("2006-01-02 15:04"), " ", zoneOffset(local))
}
