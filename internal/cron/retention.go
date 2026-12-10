package cron

import (
	"context"
	"errors"
	"time"

	"git.ghink.net/ghink/cerunite-core/internal/infra/database"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/service/policy"
	"go.gh.ink/toolbox/data"
)

// retentionRuleSlice 在维护周期中，规则不再启动新批次的计时
var retentionRuleSlice = 10 * time.Second

// retentionStatementTimeout 在维护过程中，限制所有符合某一规则的语句
var retentionStatementTimeout = 20 * time.Second

// retentionRule 定义了一个有界维护声明
type retentionRule struct {
	table     string
	key       string
	condition string
}

// retentionRules 一次性清理的记录生命周期列表
func retentionRules() []retentionRule {
	rules := []retentionRule{
		{"auth_link_requests", "id", "expires_at<now()"},
		{"oidc_device_authorisations", "id", "GREATEST(expires_at,session_expires_at)<now()-interval '5 minutes'"},
		{"impersonation_tickets", "id", "GREATEST(expires_at,session_expires_at)<now()-interval '5 minutes'"},
		{"oidc_logout_jobs", "id", "state IN ('delivered','failed','cancelled') AND updated_at<now()-interval '30 days'"},
		{"oidc_rp_sessions", "sid", `expires_at<now() AND NOT EXISTS(SELECT 1 FROM oidc_logout_jobs j
			WHERE j.sid=oidc_rp_sessions.sid AND j.state IN ('pending','processing'))`},
	}

	// 分批删除过期的授权、凭证和会话
	for _, table := range []string{
		"oidc_device_interactions",
		"oidc_logout_receipts",
		"native_requests",
		"platform_authorisations",
		"platform_event_receipts",
		"one_time_links",
		"contact_code_redemptions",
		"sessions",
		"oidc_requests",
		"oidc_codes",
		"oidc_code_redemptions",
		"oidc_tokens",
		"oidc_refresh",
	} {
		rules = append(rules, retentionRule{table, "ctid", "expires_at<now()"})
	}

	return append(rules,
		retentionRule{
			"delivery_jobs",
			"id",
			"(state IN ('delivered','cancelled') AND updated_at<now()-interval '7 days') OR (state='failed' AND updated_at<now()-interval '30 days')",
		},
		retentionRule{"audits", "id", "created_at<now()-interval '90 days'"},
		retentionRule{"account_registrations", "ctid", "registered_on<(now() AT TIME ZONE 'Asia/Shanghai')::date-90"},
		retentionRule{"oidc_family_revocations", "family", `completed_at IS NOT NULL AND NOT EXISTS(SELECT 1
			FROM oidc_tokens t WHERE t.family=oidc_family_revocations.family)
			AND NOT EXISTS(SELECT 1 FROM oidc_refresh r
			WHERE r.family=oidc_family_revocations.family)
			AND NOT EXISTS(SELECT 1 FROM oidc_code_redemptions c
			WHERE c.family=oidc_family_revocations.family
			AND c.expires_at>clock_timestamp())`},
	)
}

// cleanRecords 在每次维护过程中，读取一次共享的批次大小
func cleanRecords(ctx context.Context) error {
	settings, err := policy.Get(ctx)
	if err == nil {
		err = settings.ValidateRetentionBatch()
	}
	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrMaintenanceUnavailable, err), "maintenance.retention.settings")
	}
	return applyRetention(ctx, settings.RetentionBatch)
}

// applyRetention 依次执行每条规则，并报告失败的规则
func applyRetention(ctx context.Context, batch int) error {
	var failures []error

	for _, rule := range retentionRules() {
		if ctx.Err() != nil {
			failures = append(failures, apperrors.WithResourceID(ctx.Err(), rule.table))
			break
		}
		if err := cleanRule(ctx, rule, batch); err != nil {
			failures = append(failures, apperrors.WithResourceID(err, rule.table))
		}
	}

	if len(failures) == 0 {
		return nil
	}
	return apperrors.WithContext(apperrors.WithCause(apperrors.ErrMaintenanceUnavailable, errors.Join(failures...)), "maintenance.retention")
}

// cleanRule 移除某个规则下的批次，直到没有批次已满或其时间片被使用
func cleanRule(ctx context.Context, rule retentionRule, batch int) error {
	ruleCtx, cancel := context.WithTimeout(ctx, retentionStatementTimeout)
	defer cancel()
	query := data.StrConcat(
		"DELETE FROM ", rule.table, " WHERE ", rule.key, " IN (SELECT ", rule.key, " FROM ", rule.table,
		" WHERE ", rule.condition, " LIMIT $1 FOR UPDATE SKIP LOCKED)",
	)
	started := time.Now()

	for {
		result, err := database.ForContext(ctx).DB().DB.ExecContext(ruleCtx, query, batch)
		if err != nil {
			return err
		}

		// 只有本批删满且还有清理时间才继续，留给其他清理规则的时间不被占用
		removed, err := result.RowsAffected()
		if err != nil || removed < int64(batch) || time.Since(started) >= retentionRuleSlice {
			return err
		}
	}
}

// logRetentionFailure 记录任务边界处的一次清理维护失败
func logRetentionFailure(ctx context.Context, err error) {
	logTaskFailure(ctx, "maintenance.retention", err)
}
