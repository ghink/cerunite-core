package apperrors

// ErrOIDCFamilyRevocationUnavailable 标识失败的刷新系列撤销操作
var ErrOIDCFamilyRevocationUnavailable = newFault("oidc_family_revocation_unavailable", KindUnavailable, "oidc family revocation unavailable")

// ErrMaintenanceUnavailable 标识失败的记录保留操作
var ErrMaintenanceUnavailable = newFault("maintenance_unavailable", KindUnavailable, "maintenance unavailable")
