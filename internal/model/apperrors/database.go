package apperrors

// ErrDatabaseUnavailable 标识一个当前无法执行该操作的数据库
var ErrDatabaseUnavailable = newFault("database_unavailable", KindUnavailable, "database unavailable")

// ErrDatabaseFailure 标识数据库拒绝的数据库操作
var ErrDatabaseFailure = newFault("database_failure", KindInternal, "database operation failed")
