package admin

import (
	"bytes"
	"context"
	"encoding/csv"
	"net/url"
	"strconv"
	"strings"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/i18n"
	"git.ghink.net/ghink/cerunite-core/internal/protocol/cimd"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// auditQuery 验证过滤器并构建审计事件数据库查询
func auditQuery(ctx context.Context, engine *xorm.Engine, values url.Values) (*xorm.Session, error) {
	s := engine.Context(ctx)

	// 根据它们接受的标识符来限定精确匹配过滤器
	for _, filter := range []struct {
		key   string
		limit int
	}{{"event", 128}, {"outcome", 128}, {"client_id", cimd.MaxURLBytes}} {
		v := strings.TrimSpace(values.Get(filter.key))

		if len(v) > filter.limit {
			s.Close()
			return nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.audit_query")
		}

		if v != "" {
			s.And(data.StrConcat(filter.key, " = ?"), v)
		}
	}

	if user := strings.TrimSpace(values.Get("user")); user != "" {
		if len(user) > 128 {
			s.Close()
			return nil, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.audit_query")
		}

		s.And("(actor = ? OR target = ?)", user, user)
	}

	for _, filter := range []struct{ key, op string }{{"from", ">="}, {"to", "<="}} {
		if raw := values.Get(filter.key); raw != "" {
			v, e := time.Parse(time.RFC3339, raw)

			if e != nil {
				s.Close()
				return nil, apperrors.ErrTimestampInvalid
			}

			s.And(data.StrConcat("created_at ", filter.op, " ?"), v)
		}
	}

	return s, nil
}

// auditView 包含由控制台暴露的审计元数据
type auditView struct {
	Details   map[string]any `json:"details"`
	Outcome   string         `json:"outcome"`
	ClientID  string         `json:"client_id"`
	RequestID string         `json:"request_id"`
	UserAgent string         `json:"user_agent"`
	ID        int64          `json:"id"`
	Actor     string         `json:"actor"`
	Target    string         `json:"target"`
	Event     string         `json:"event"`
	IP        string         `json:"ip"`
	CreatedAt time.Time      `json:"created_at"`
}

// publicAudit 在响应序列化之前，对存储的审计记录进行项目化处理
func publicAudit(row model.Audit) auditView {
	return auditView{
		Details: row.Details, Outcome: row.Outcome, ClientID: row.ClientID,
		RequestID: row.RequestID, UserAgent: row.UserAgent, ID: row.ID,
		Actor: row.Actor, Target: row.Target, Event: row.Event,
		IP: row.IP, CreatedAt: row.CreatedAt,
	}
}

// publicAuditPage 检查审计项目中的行，并为空页面保留一个空数组
func publicAuditPage(rows []model.Audit) []auditView {
	items := make([]auditView, len(rows))
	for i, row := range rows {
		items[i] = publicAudit(row)
	}
	return items
}

// ListAudit 读取一页过滤后的审计事件
func ListAudit(ctx context.Context, engine *xorm.Engine, values url.Values, page model.Page) ([]auditView, int64, error) {
	tx, err := auditQuery(ctx, engine, values)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Close()
	items := []model.Audit{}
	count, err := tx.Desc("id").Limit(page.Size, page.Offset()).FindAndCount(&items)
	return publicAuditPage(items), count, apperrors.WithContext(err, "admin.audit.list")
}

// auditEventView 描述了审计控制台的一个审计事件
type auditEventView struct {
	// Event 在审计记录中识别事件
	Event string `json:"event"`
	// Label 在界面语言中命名该事件
	Label string `json:"label"`
	// Target 指定事件记录的对象是哪种资源
	Target auditevent.Target `json:"target"`
	// FailureOnly 报告称，该事件仅针对被拒绝的请求进行记录
	FailureOnly bool `json:"failure_only"`
}

// auditEventGroupView 描述审计事件目录中的一个标题
type auditEventGroupView struct {
	// ID 标识该组
	ID string `json:"id"`
	// Label 在界面语言中指定该组
	Label string `json:"label"`
	// Events 列出该组的事件
	Events []auditEventView `json:"events"`
}

// AuditEvents 按组列出记录的审计事件，并在界面中用名称进行标注
func AuditEvents(ctx context.Context) []auditEventGroupView {
	locale := i18n.Locale(ctx, i18n.Chinese)
	groups := []auditEventGroupView{}

	for _, group := range auditevent.Groups() {
		view := auditEventGroupView{ID: group.ID, Label: group.Label(locale), Events: []auditEventView{}}

		for _, event := range group.Events {
			view.Events = append(view.Events, auditEventView{
				Event: event.Name, Label: event.Label(locale), Target: event.Target, FailureOnly: event.FailureOnly,
			})
		}

		groups = append(groups, view)
	}

	return groups
}

// ReadAudit 返回一条记录的审计事件
func ReadAudit(ctx context.Context, engine *xorm.Engine, id int64) (auditView, error) {
	var item model.Audit
	if id <= 0 {
		return auditView{}, apperrors.ErrResourceNotFound
	}
	tx := engine.Context(ctx)
	defer tx.Close()
	found, err := tx.ID(id).Get(&item)
	if err != nil {
		return auditView{}, resourceFailure(err, "admin.audit.event.read", strconv.FormatInt(id, 10))
	}
	if !found {
		return auditView{}, apperrors.ErrResourceNotFound
	}
	return publicAudit(item), nil
}

// ExportAudit 导出最多一万个过滤后的事件为 CSV 格式
func ExportAudit(ctx context.Context, engine *xorm.Engine, values url.Values) ([]byte, error) {
	tx, err := auditQuery(ctx, engine, values)
	if err != nil {
		return nil, err
	}
	defer tx.Close()
	items := []model.Audit{}
	if err = tx.Desc("id").Limit(10001).Find(&items); err != nil {
		return nil, apperrors.WithContext(err, "admin.audit.export")
	}
	if len(items) > 10000 {
		return nil, apperrors.ErrAuditExportLimit
	}
	return encodeAuditCSV(items)
}

// encodeAuditCSV 将审计行序列化以便导入电子表格
func encodeAuditCSV(items []model.Audit) ([]byte, error) {
	// 使用电子表格公式前缀处理行数据
	var buf bytes.Buffer
	buf.WriteString("\ufeff")
	w := csv.NewWriter(&buf)
	w.Write([]string{"id", "created_at", "event", "outcome", "actor", "target", "client_id", "ip", "request_id", "user_agent"})

	for _, v := range items {
		w.Write(
			[]string{
				strconv.FormatInt(v.ID, 10),
				v.CreatedAt.UTC().Format(time.RFC3339),
				auditCSVValue(v.Event),
				auditCSVValue(v.Outcome),
				auditCSVValue(v.Actor),
				auditCSVValue(v.Target),
				auditCSVValue(v.ClientID),
				auditCSVValue(v.IP),
				auditCSVValue(v.RequestID),
				auditCSVValue(v.UserAgent),
			},
		)
	}

	w.Flush()

	if err := w.Error(); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}

// auditCSVValue 在保留原始值的同时，使电子表格公式前缀变得中性化
func auditCSVValue(value string) string {
	first := strings.TrimLeft(value, " \t\r\n")
	if first != "" && strings.ContainsAny(first[:1], "=+-@") {
		return data.StrConcat("'", value)
	}
	return value
}
