package admin

import (
	"context"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/model/auditevent"
	"github.com/lib/pq"
	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// userMetric 将周期计数与其与前一周期的对比联系起来
type userMetric struct {
	Count int64 `json:"count"`
	Delta int64 `json:"delta"`
}

// dailyUsers 记录报告日中已认证的不同用户
type dailyUsers struct {
	Date  string `json:"date"`
	Count int64  `json:"count"`
}

// registrationTotals 存储每日和每周期间的可比注册计数
type registrationTotals struct {
	Today        int64
	Yesterday    int64
	Week         int64
	PreviousWeek int64
}

// activeUserTotals 存储相邻报告期间的独特用户数量
type activeUserTotals struct {
	Day           int64
	PreviousDay   int64
	Week          int64
	PreviousWeek  int64
	Month         int64
	PreviousMonth int64
}

// userActivityFilter 限制报告仅针对成功的浏览器和小程序身份验证
const userActivityFilter = " FROM audits WHERE created_at>=? AND created_at<? AND outcome='success' AND actor<>'' AND event=ANY(?::text[])"

// DashboardStatistics 收集账号、应用和活跃会话的数量
func DashboardStatistics(ctx context.Context, engine *xorm.Engine, date string) (map[string]any, error) {
	var result map[string]any
	err := database.InspectSnapshot(ctx, engine, func(tx *xorm.Session) error {
		var err error
		result, err = dashboardSnapshot(tx, date)
		return err
	})
	return result, apperrors.WithContext(err, "admin.stats.read")
}

// dashboardSnapshot 读取同一报告快照中的所有指标
func dashboardSnapshot(tx *xorm.Session, date string) (map[string]any, error) {
	users, err := tx.Count(new(model.User))
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.stats.users")
	}
	clients, err := tx.Count(new(model.Client))
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.stats.clients")
	}
	sessions, err := tx.Where("expires_at > clock_timestamp()").Count(new(model.Session))
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.stats.sessions")
	}

	// 使用相同的数据库时钟来计算当前总数和报告日的数据
	now, err := database.WallClock(tx)
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.stats.clock")
	}
	overview, err := userOverview(tx, date, now)
	if err != nil {
		return nil, err
	}
	return map[string]any{"users": users, "clients": clients, "sessions": sessions, "overview": overview}, nil
}

// userOverview 计算账号总额、注册变更以及活跃用户数量
func userOverview(tx *xorm.Session, date string, now time.Time) (map[string]any, error) {
	// 先换算到报表时区的自然日，再汇总注册、活跃人数和趋势曲线
	now = now.In(model.ReportingZone)
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, model.ReportingZone)
	day, err := userReportingDay(date, today)
	if err != nil {
		return nil, err
	}
	registered, err := registeredUsers(tx, day)
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.stats.registrations")
	}
	active, err := activeUsers(tx, day)
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.stats.activity")
	}

	curve, err := userActivityCurve(tx, day)
	if err != nil {
		return nil, apperrors.WithContext(err, "admin.stats.curve")
	}
	return map[string]any{
		"date": day.Format("2006-01-02"), "min_date": today.AddDate(0, 0, -29).Format("2006-01-02"),
		"max_date": today.Format("2006-01-02"),
		"new_day":  userMetric{registered.Today, registered.Today - registered.Yesterday},
		"new_week": userMetric{registered.Week, registered.Week - registered.PreviousWeek},
		"dau":      userMetric{active.Day, active.Day - active.PreviousDay},
		"wau":      userMetric{active.Week, active.Week - active.PreviousWeek},
		"mau":      userMetric{active.Month, active.Month - active.PreviousMonth}, "curve": curve,
	}, nil
}

// userReportingDay 在可用的日历历史中选择一个报告日
func userReportingDay(value string, today time.Time) (time.Time, error) {
	if value == "" {
		return today, nil
	}
	day, err := time.ParseInLocation("2006-01-02", value, model.ReportingZone)
	if err != nil || day.After(today) || day.Before(today.AddDate(0, 0, -29)) {
		return time.Time{}, apperrors.WithContext(apperrors.ErrRequestInvalid, "admin.user_reporting_day")
	}
	return day, nil
}

// registeredUsers 统计相邻日报告和周报告期间的新账号数量
func registeredUsers(tx *xorm.Session, day time.Time) (registrationTotals, error) {
	var registered registrationTotals
	const query = `WITH reporting AS (SELECT ?::date AS day)
 SELECT count(*) FILTER(WHERE registered_on=day) AS today,
 count(*) FILTER(WHERE registered_on=day-1) AS yesterday,
 count(*) FILTER(WHERE registered_on>=day-6) AS week,
 count(*) FILTER(WHERE registered_on<day-6) AS previous_week
 FROM account_registrations, reporting WHERE registered_on BETWEEN day-13 AND day`
	_, err := tx.SQL(query, day.Format(time.DateOnly)).Get(&registered)
	return registered, err
}

var activeUserCountsSQL = data.StrConcat(`SELECT
 count(DISTINCT actor) FILTER(WHERE created_at>=?) AS day,
 count(DISTINCT actor) FILTER(WHERE created_at>=? AND created_at<?) AS previous_day,
 count(DISTINCT actor) FILTER(WHERE created_at>=?) AS week,
 count(DISTINCT actor) FILTER(WHERE created_at>=? AND created_at<?) AS previous_week,
 count(DISTINCT actor) FILTER(WHERE created_at>=?) AS month,
 count(DISTINCT actor) FILTER(WHERE created_at<?) AS previous_month`, userActivityFilter)

// activeUsers 在每日、每周和每月的时间段内，对每个已认证的账号进行计数，每次计数只进行一次
func activeUsers(tx *xorm.Session, day time.Time) (activeUserTotals, error) {
	var active activeUserTotals
	_, err := tx.SQL(activeUserCountsSQL,
		day, day.AddDate(0, 0, -1), day, day.AddDate(0, 0, -6), day.AddDate(0, 0, -13), day.AddDate(0, 0, -6),
		day.AddDate(0, 0, -29), day.AddDate(0, 0, -29), day.AddDate(0, 0, -59), day.AddDate(0, 0, 1),
		pq.Array(auditevent.UserActivity()),
	).Get(&active)
	return active, err
}

var userActivityCurveSQL = data.StrConcat(
	"SELECT to_char(created_at AT TIME ZONE 'Asia/Shanghai','YYYY-MM-DD') AS date,",
	"count(DISTINCT actor) AS count", userActivityFilter, " GROUP BY 1",
)

// userActivityCurve 用不同的用户计数和明确的零日填充三十天的日历
func userActivityCurve(tx *xorm.Session, day time.Time) ([]dailyUsers, error) {
	var rows []dailyUsers
	err := tx.SQL(userActivityCurveSQL, day.AddDate(0, 0, -29), day.AddDate(0, 0, 1), pq.Array(auditevent.UserActivity())).Find(&rows)
	if err != nil {
		return nil, err
	}
	counts := map[string]int64{}
	for _, r := range rows {
		counts[r.Date] = r.Count
	}

	curve := make([]dailyUsers, 0, 30)
	for i := -29; i <= 0; i++ {
		date := day.AddDate(0, 0, i).Format("2006-01-02")
		curve = append(curve, dailyUsers{date, counts[date]})
	}
	return curve, nil
}
