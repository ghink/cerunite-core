// Package auditevent 对实例记录的审计事件进行编目，并为管理员命名
package auditevent

import (
	"slices"

	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
)

// Target 指定事件记录的资源类型作为其对象
type Target string

const (
	// TargetNone 标记一个未记录任何对象的事件
	TargetNone Target = "none"
	// TargetUser 标记一个事件，该事件的客体是一个账号，通过其 UID 进行识别
	TargetUser Target = "user"
	// TargetApplication 标记一个事件，其对象为已注册的应用
	TargetApplication Target = "application"
	// TargetDynamicApplication 标记一个事件，其对象是通过元数据发现的应用
	TargetDynamicApplication Target = "dynamic_application"
	// TargetConnector 标记一个事件，其对象为连接器
	TargetConnector Target = "connector"
	// TargetDelivery 标记一个事件，其对象为排队中的投递内容
	TargetDelivery Target = "delivery"
	// TargetInvitation 标记一个事件，该事件的客体是一个被邀请的联系人
	TargetInvitation Target = "invitation"
	// TargetManagementCredential 标记一个事件，其对象为管理凭据
	TargetManagementCredential Target = "management_credential"
	// TargetPlatformConnection 标记一个事件，其对象为小程序连接
	TargetPlatformConnection Target = "platform_connection"
	// TargetPlatformIdentity 标记一个事件，其对象是一个链接的平台身份
	TargetPlatformIdentity Target = "platform_identity"
	// TargetRequest 标记一个事件，该事件的客体是一个待处理的登录请求
	TargetRequest Target = "request"
	// TargetInstance 标记一个事件，其对象为该实例本身
	TargetInstance Target = "instance"
)

// Definition 描述一个审计事件
type Definition struct {
	// Name 在审计记录和订阅中识别事件
	Name string
	// Target 指定事件记录的对象是哪种资源
	Target Target
	// FailureOnly 仅针对被拒绝的请求记录事件，且从未被传递
	FailureOnly bool
	// activeUser 报告称，该事件属于不同的已认证账号活动
	activeUser bool
	// chinese 为管理员保留事件的中文名称
	chinese string
	// english 为管理员保留事件的英文名称
	english string
}

// Label 为给定接口语言中的管理员事件命名
func (d Definition) Label(locale string) string {
	return i18n.Text(locale, d.chinese, d.english)
}

// Group 将相关事件汇总在一个标题下
type Group struct {
	// ID 标识该组
	ID string
	// Events 按管理员阅读的顺序列出该组的事件
	Events []Definition
	// chinese 该组持有的信息
	chinese string
	// english 该组的中文标题为“该组”
	english string
}

// Label 在指定的接口语言中命名该组
func (g Group) Label(locale string) string {
	return i18n.Text(locale, g.chinese, g.english)
}

// recorded 描述当某个动作成功时会被记录的事件
func recorded(name string, target Target, chinese, english string) Definition {
	return Definition{Name: name, Target: target, chinese: chinese, english: english}
}

// signIn 描述在用户活动中计数的成功身份验证
func signIn(name string, target Target, chinese, english string) Definition {
	event := recorded(name, target, chinese, english)
	event.activeUser = true
	return event
}

// refused 仅当请求被拒绝时才会记录的事件
func refused(name string, target Target, chinese, english string) Definition {
	return Definition{Name: name, Target: target, FailureOnly: true, chinese: chinese, english: english}
}

// Groups 列出其标题下的所有记录审计事件
func Groups() []Group {
	listed := make([]Group, 0, len(groups))

	for _, group := range groups {
		group.Events = slices.Clone(group.Events)
		listed = append(listed, group)
	}

	return listed
}

// Find 返回记录的审计事件定义
func Find(name string) (Definition, bool) {
	for _, group := range groups {
		for _, event := range group.Events {
			if event.Name == name {
				return event, true
			}
		}
	}

	return Definition{}, false
}

// Deliverable 按名称顺序列出可以传递给订阅者的事件
func Deliverable() []string {
	names := []string{}

	for _, group := range groups {
		for _, event := range group.Events {
			if !event.FailureOnly {
				names = append(names, event.Name)
			}
		}
	}

	slices.Sort(names)
	return names
}

// UserActivity 返回属于不同认证用户的事件
func UserActivity() []string {
	names := []string{}
	for _, group := range groups {
		for _, event := range group.Events {
			if event.activeUser {
				names = append(names, event.Name)
			}
		}
	}
	return names
}
