package oidc

import (
	"net/netip"

	"git.ghink.net/ghink/cerunite-core/internal/model"
	"git.ghink.net/ghink/cerunite-core/internal/model/apperrors"
	"git.ghink.net/ghink/cerunite-core/internal/pkg/security"

	"go.gh.ink/toolbox/data"
	"xorm.io/xorm"
)

// deviceSourceKey 在一个应用的命名空间中，将规范来源网络分组
func deviceSourceKey(clientID, address string) (string, error) {
	source := "unknown"
	if parsed, err := netip.ParseAddr(address); err == nil {
		parsed = parsed.Unmap().WithZone("")
		source = parsed.String()
		if parsed.Is6() {
			source = netip.PrefixFrom(parsed, 64).Masked().String()
		}
	}
	return security.MAC(data.StrConcat("device-source/v1:", clientID, ":", source))
}

// checkDeviceCapacity 在插入之前，对实时待处理的应用程序和源代码进行序列化并限制数量
func checkDeviceCapacity(tx *xorm.Session, client *model.Client, policy *devicePolicy, source string) error {
	// 先取得事务锁再统计待处理的设备授权，使并发申请看到同一份容量
	if _, err := tx.Exec("SELECT pg_advisory_xact_lock(hashtextextended(?,0))", data.StrConcat("device-capacity:", client.ID)); err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "device.capacity.lock")
	}
	var counts struct {
		Total  int
		Source int
	}
	_, err := tx.SQL(`SELECT count(*) AS total, count(*) FILTER (WHERE source_hash=?) AS source
  FROM oidc_device_authorisations WHERE client_id=? AND client_version=? AND policy_version=?
  AND status='pending' AND expires_at>clock_timestamp()`, source, client.ID, client.DeviceVersion, policy.Version).Get(&counts)
	if err != nil {
		return apperrors.WithContext(apperrors.WithCause(apperrors.ErrServiceUnavailable, err), "device.capacity.read")
	}
	if counts.Total >= 100 || counts.Source >= 10 {
		return apperrors.WithContext(apperrors.ErrRequestRateLimited, "device.capacity")
	}
	return nil
}
