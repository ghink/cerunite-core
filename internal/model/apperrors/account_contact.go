package apperrors

// ErrContactInUse 标识后已分配给另一个账号的已确认替代联系人
var ErrContactInUse = newFault("contact_in_use", KindConflict, "email address or phone number is already in use")
