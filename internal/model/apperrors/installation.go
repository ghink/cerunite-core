package apperrors

// ErrInstallationConflict 标识与不同安装绑定的数据库或卷
var ErrInstallationConflict = newFault("installation_conflict", KindInternal, "installation conflicts with existing instance data")

// ErrInstallationState 标识一个难以读取或不完整的私有安装卷
var ErrInstallationState = newFault("installation_state", KindInternal, "unable to read or persist private installation state")

// ErrInstallationOverride 通过部署源固定表单字段
var ErrInstallationOverride = newFault("installation_override", KindInternal, "this facility is set by the deployment configuration")
