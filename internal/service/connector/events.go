package connector

import (
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
)

// AllEvents 是选择每个已编录事件的订阅条目
const AllEvents = "*"

// EventCatalogue 列出 Webhook 连接器可以订阅的审计事件
func EventCatalogue() []string {
	return auditevent.Deliverable()
}

// ValidEvent 报告订阅条目是通配符还是已编录的事件名称
func ValidEvent(name string) bool {
	return name == AllEvents || slices.Contains(EventCatalogue(), name)
}

// eventOptions 列出驱动模式下的所有已编录事件的通用词
func eventOptions() []string {
	return append([]string{AllEvents}, EventCatalogue()...)
}
