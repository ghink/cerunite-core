package repository

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"strings"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"go.gh.ink/json"
	"go.gh.ink/toolbox/data"
	"xorm.io/builder"
)

// noticeSettings 只读取发出安全通知所需的实例设置
type noticeSettings struct {
	Email         bool                                    `json:"security_notifications"`
	SMS           bool                                    `json:"security_notifications_sms"`
	Routes        model.MessageRoutes                     `json:"message_routes"`
	DefaultLocale string                                  `json:"default_locale"`
	Brand         string                                  `json:"brand_name"`
	Templates     map[string]map[string]model.SMSTemplate `json:"sms_templates"`
}

// noticeRecipient 保存本次事件的联系方式、首选语言和时区
type noticeRecipient struct {
	email, phone *string
	locale, zone string
}

// queueAuditDeliveries 在审计事务中为每个订阅方入队，并按事件目录判断是否通知账号本人
func queueAuditDeliveries(ctx context.Context, tx database.Transaction, event model.DeliveryEvent, target string) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	const enqueue = `INSERT INTO delivery_jobs(kind,endpoint_id,event_id,payload)
		SELECT 'webhook',id,$1,$2::jsonb FROM connectors WHERE enabled AND kind='webhook'
		AND (configuration->'events' ? $3 OR configuration->'events' ? '*')`
	if _, err := tx.ExecContext(ctx, enqueue, event.ID, string(raw), event.Type); err != nil {
		return err
	}

	// 从同一快照读取事件是否启用、收件账号和投递设置，缺少任一项时只保留审计和 Webhook
	const lookup = `SELECT s.value,u.email,u.phone,COALESCE(u.profile->>'locale',''),COALESCE(u.profile->>'zoneinfo','')
		FROM security_notice_events e, instance_settings s, users u WHERE e.event=$1 AND s.key='identity' AND u.uid=$2`
	var settings []byte
	var recipient noticeRecipient
	err = tx.QueryRowContext(ctx, lookup, event.Type, target).Scan(&settings, &recipient.email, &recipient.phone, &recipient.locale, &recipient.zone)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return queueSecurityNotices(ctx, tx, settings, recipient, event)
}

// queuePreviousContacts 将联系方式变更通知寄往原地址，保留原首选语言和变更后的时区
func queuePreviousContacts(ctx context.Context, tx database.Transaction, before, after *model.User) error {
	recipient := noticeRecipient{email: previousContact(before.Email, after.Email), phone: previousContact(before.Phone, after.Phone)}
	if recipient.email == nil && recipient.phone == nil {
		return nil
	}
	recipient.locale, _ = before.Profile["locale"].(string)
	recipient.zone, _ = after.Profile["zoneinfo"].(string)
	var settings []byte
	event := model.DeliveryEvent{Type: auditevent.AccountContactChange, Data: map[string]string{"target_uid": after.UID}}
	query := builder.Postgres().Select("value", "now()").From("instance_settings").Where(builder.Eq{"key": "identity"})
	err := database.ScanBuilder(ctx, tx, query, &settings, &event.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return queueSecurityNotices(ctx, tx, settings, recipient, event)
}

// previousContact 仅在原联系方式被替换或移除时返回旧地址
func previousContact(before, after *string) *string {
	if before != nil && (after == nil || *before != *after) {
		return before
	}
	return nil
}

// queueSecurityNotices 根据渠道开关和联系方式构建独立的通知快照
func queueSecurityNotices(ctx context.Context, tx database.Transaction, raw []byte, to noticeRecipient, event model.DeliveryEvent) error {
	settings := noticeSettings{Brand: "Cerunite", DefaultLocale: i18n.Chinese}
	if err := json.Unmarshal(raw, &settings); err != nil {
		return err
	}

	base := model.SecurityNotice{DeliveryEvent: event, Brand: settings.Brand, Zoneinfo: to.zone}
	if settings.Email && to.email != nil {
		notice := base
		notice.Email = *to.email
		fallback := i18n.Chinese
		if settings.DefaultLocale == i18n.English {
			fallback = i18n.English
		}
		notice.Locale = cmp.Or(i18n.Normalise(to.locale), fallback)
		notice.ConnectorID = settings.Routes.Connector(model.MessageRoutes{}, "email", "security")
		if err := insertSecurityNotice(ctx, tx, "security", notice); err != nil {
			return err
		}
	}

	if settings.SMS && to.phone != nil {
		notice := base
		notice.Phone = *to.phone
		notice.Locale = settings.smsLocale(to.locale)
		if template, found := settings.Templates[notice.Locale]["security"]; found {
			notice.Template = template
		} else {
			notice.Template.Parameters = map[string]string{}
		}
		notice.ConnectorID = settings.Routes.Connector(model.MessageRoutes{}, "sms", "security")
		return insertSecurityNotice(ctx, tx, "security_sms", notice)
	}
	return nil
}

// smsLocale 依次匹配完整标签、基础语言和同语种模板，再尝试实例默认语言
func (settings noticeSettings) smsLocale(preferred string) string {
	tags := slices.Sorted(maps.Keys(settings.Templates))
	if len(tags) == 0 {
		return i18n.Chinese
	}

	base, _, _ := strings.Cut(preferred, "-")
	var language, related, fallback string
	for _, tag := range tags {
		if strings.EqualFold(tag, preferred) {
			return tag
		}

		primary, _, _ := strings.Cut(tag, "-")
		if language == "" && strings.EqualFold(tag, base) {
			language = tag
		}
		if related == "" && strings.EqualFold(primary, base) {
			related = tag
		}
		if tag == settings.DefaultLocale {
			fallback = tag
		}
	}
	return cmp.Or(language, related, fallback, tags[0])
}

// insertSecurityNotice 为旧联系方式分配独立任务标识，并保存投递时所需的完整内容
func insertSecurityNotice(ctx context.Context, tx database.Transaction, kind string, notice model.SecurityNotice) error {
	id := notice.ID
	if id == "" {
		if kind == "security_sms" {
			id = data.StrConcat("phone-", security.UUID())
		} else {
			id = data.StrConcat("contact-", notice.Data["target_uid"], "-", security.UUID())
		}
	}
	raw, err := json.Marshal(notice)
	if err != nil {
		return err
	}
	_, err = database.ExecBuilder(ctx, tx, builder.Postgres().
		Insert(builder.Eq{
			"kind":     kind,
			"event_id": id,
			"payload":  string(raw),
		}).Into("delivery_jobs"))
	return err
}
