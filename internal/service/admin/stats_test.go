package admin

import (
	"context"
	"strings"
	"testing"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/repository"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"
	"git.ghink.net/ghink/cerunite-core/internal/testutil"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
	"xorm.io/xorm/contexts"
)

// TestUserStatisticsUseShanghaiBoundaries 验证是否有不同的活跃用户，以及注册窗口是否相邻
func TestUserStatisticsUseShanghaiBoundaries(t *testing.T) {
	engine := testutil.PostgreSQL(t)
	tx := engine.Context(context.Background())
	defer tx.Close()
	day := time.Date(2026, time.November, 15, 0, 0, 0, 0, model.ReportingZone)
	justBefore := day.Add(-time.Millisecond)

	// 包括非 UTC 日期边界的两边以及比较期的确切起始时间
	for _, at := range []time.Time{day, justBefore, day.AddDate(0, 0, -6), day.AddDate(0, 0, -13), day.AddDate(0, 0, 1)} {
		uid := security.UID()
		email := data.StrConcat(uid, "@example.test")
		if err := database.Transact(t.Context(), engine, func(tx *xorm.Session) error {
			return repository.NewUserRepository(tx).Create(&model.User{UID: uid, Email: &email, CreatedAt: at.UTC()})
		}); err != nil {
			t.Fatal(err)
		}
	}
	events := []struct {
		actor, event, outcome string
		at                    time.Time
	}{
		{"first", "auth.login", "success", justBefore},

		{"first", "auth.login", "success", day},
		{"second", "identity.mini_login", "success", day.AddDate(0, 0, -6)},
		{"third", "auth.login", "success", day.AddDate(0, 0, -13)},
		{"fourth", "auth.login", "success", day.AddDate(0, 0, -29)},
		{"fifth", "auth.login", "success", day.AddDate(0, 0, -59)},
		{"later", "auth.login", "success", day.AddDate(0, 0, 1)},
		{"denied", "auth.login", "failure", day},
		{"unrelated", "account.profile_updated", "success", day},
	}
	for _, event := range events {
		const insert = "INSERT INTO audits(actor,event,outcome,created_at) VALUES(?,?,?,?)"
		if _, err := engine.Exec(insert, event.actor, event.event, event.outcome, event.at.UTC()); err != nil {
			t.Fatal(err)
		}
	}

	registrations, err := registeredUsers(tx, day)
	wantRegistration := registrationTotals{Today: 1, Yesterday: 1, Week: 3, PreviousWeek: 1}
	if err != nil || registrations != wantRegistration {
		t.Fatalf("registration windows returned %+v, %v", registrations, err)
	}
	active, err := activeUsers(tx, day)
	wantActive := activeUserTotals{Day: 1, PreviousDay: 1, Week: 2, PreviousWeek: 1, Month: 4, PreviousMonth: 1}
	if err != nil || active != wantActive {
		t.Fatalf("activity windows returned %+v, %v", active, err)
	}

	curve, err := userActivityCurve(tx, day)
	if err != nil || len(curve) != 30 || curve[0] != (dailyUsers{Date: "2026-10-17", Count: 1}) ||
		curve[1].Count != 0 || curve[28] != (dailyUsers{Date: "2026-11-14", Count: 1}) ||
		curve[29] != (dailyUsers{Date: "2026-11-15", Count: 1}) {
		t.Fatalf("activity curve did not retain Shanghai dates and empty days, %v", err)
	}
}

// snapshotChange 在读取操作中，选定查询之后执行独立的写入操作
type snapshotChange struct {
	after string
	write func() error
}

// BeforeProcess 保留读取器的查询上下文
func (h *snapshotChange) BeforeProcess(query *contexts.ContextHook) (context.Context, error) {
	return query.Ctx, nil
}

// AfterProcess 在选定的查询成功进入数据库后，执行待定的写入操作
func (h *snapshotChange) AfterProcess(query *contexts.ContextHook) error {
	if h.write != nil && strings.Contains(query.SQL, h.after) {
		write := h.write
		h.write = nil
		return write()
	}
	return nil
}

// snapshotReader 开启一个独立的连接池，将写入操作与首次读取操作交替进行
func snapshotReader(t *testing.T, writer *xorm.Engine, after string, write func() error) *xorm.Engine {
	t.Helper()
	reader, err := database.Open(writer.DataSourceName())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	reader.AddHook(&snapshotChange{after: after, write: write})
	return reader
}

// TestDashboardSharesActivitySnapshot 验证独立提交的登录信息中的总数和曲线情况
func TestDashboardSharesActivitySnapshot(t *testing.T) {
	writer := testutil.PostgreSQL(t)
	reader := snapshotReader(t, writer, "AS previous_month", func() error {
		_, err := writer.Exec("INSERT INTO audits(actor,event,outcome) VALUES('account','auth.login','success')")
		return err
	})

	for _, want := range []int64{0, 1} {
		result, err := DashboardStatistics(t.Context(), reader, "")
		if err != nil {
			t.Fatal(err)
		}
		overview := result["overview"].(map[string]any)
		curve := overview["curve"].([]dailyUsers)
		if overview["dau"].(userMetric).Count != want || curve[len(curve)-1].Count != want {
			t.Fatal("activity totals and curve did not share the reporting snapshot")
		}
	}
}
