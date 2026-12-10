package auditevent

const (
	// AccountProfileUpdated 标识事件名称为 Profile updated 的记录
	AccountProfileUpdated = "account.profile_updated"
	// AccountAvatarUploaded 标识事件名称为 Avatar uploaded 的记录
	AccountAvatarUploaded = "account.avatar_uploaded"
	// AccountAvatarRemoved 标识事件名称为 Avatar removed 的记录
	AccountAvatarRemoved = "account.avatar_removed"
	// AccountPasswordChange 标识事件名称为 Password changed 的记录
	AccountPasswordChange = "account.password_change"
	// AccountContactChange 标识事件名称为 Sign-in email address or phone number changed 的记录
	AccountContactChange = "account.contact_change"
	// AccountTOTPEnable 标识事件名称为 Two-step verification turned on 的记录
	AccountTOTPEnable = "account.totp_enable"
	// AccountTOTPDisable 标识事件名称为 Two-step verification turned off 的记录
	AccountTOTPDisable = "account.totp_disable"
	// AccountRecoveryRegenerated 标识事件名称为 Recovery codes regenerated 的记录
	AccountRecoveryRegenerated = "account.recovery_regenerated"
	// AccountPasskeyAdd 标识事件名称为 Passkey added 的记录
	AccountPasskeyAdd = "account.passkey_add"
	// AccountPasskeyDelete 标识事件名称为 Passkey removed 的记录
	AccountPasskeyDelete = "account.passkey_delete"
	// AccountSessionRevoke 标识事件名称为 Device signed out 的记录
	AccountSessionRevoke = "account.session_revoke"
	// AccountLogoutAll 标识事件名称为 All devices signed out 的记录
	AccountLogoutAll = "account.logout_all"
	// AccountPersonalTokenCreated 标识事件名称为 Personal access token created 的记录
	AccountPersonalTokenCreated = "account.personal_token_created"
	// AccountPersonalTokenRotated 标识事件名称为 Personal access token rotated 的记录
	AccountPersonalTokenRotated = "account.personal_token_rotated"
	// AccountPersonalTokenRevoked 标识事件名称为 Personal access token revoked 的记录
	AccountPersonalTokenRevoked = "account.personal_token_revoked"
	// AccountDeletionRequested 标识事件名称为 Deletion request submitted 的记录
	AccountDeletionRequested = "account.deletion_requested"
	// AccountDeletionWithdrawn 标识事件名称为 Deletion request withdrawn 的记录
	AccountDeletionWithdrawn = "account.deletion_withdrawn"
	// AccountDeleted 标识事件名称为 Account deleted 的记录
	AccountDeleted = "account.deleted"
	// AuthRegister 标识事件名称为 Account registered 的记录
	AuthRegister = "auth.register"
	// AuthLogin 标识事件名称为 Signed in 的记录
	AuthLogin = "auth.login"
	// AuthTemporaryAccessLogin 标识事件名称为 Signed in with a temporary password 的记录
	AuthTemporaryAccessLogin = "auth.temporary_access_login"
	// AuthLogout 标识事件名称为 Signed out 的记录
	AuthLogout = "auth.logout"
	// AuthLinkRequested 标识事件名称为 Email link requested 的记录
	AuthLinkRequested = "auth.link_requested"
	// AuthLinkRedeemed 标识事件名称为 Signed in with an email link 的记录
	AuthLinkRedeemed = "auth.link_redeemed"
	// AuthPasswordReset 标识事件名称为 Password reset through account recovery 的记录
	AuthPasswordReset = "auth.password_reset"
	// AuthReauthenticated 标识事件名称为 Identity verified again 的记录
	AuthReauthenticated = "auth.reauthenticated"
	// AuthRecoveryCodeUsed 标识事件名称为 Recovery code used 的记录
	AuthRecoveryCodeUsed = "auth.recovery_code_used"
	// AuthMfaLocked 标识事件名称为 Two-step verification locked after repeated failures 的记录
	AuthMfaLocked = "auth.mfa_locked"
	// AuthReauthenticationLocked 标识事件名称为 Password verification locked after repeated failures 的记录
	AuthReauthenticationLocked = "auth.reauthentication_locked"
	// PersonalProfileRead 标识事件名称为 Profile read with a token 的记录
	PersonalProfileRead = "personal.profile_read"
	// PersonalSessionsRead 标识事件名称为 Devices read with a token 的记录
	PersonalSessionsRead = "personal.sessions_read"
	// PersonalSessionRevoked 标识事件名称为 Device signed out with a token 的记录
	PersonalSessionRevoked = "personal.session_revoked"
	// PersonalAppsRead 标识事件名称为 Application access read with a token 的记录
	PersonalAppsRead = "personal.apps_read"
	// PersonalAppRevoked 标识事件名称为 Application access revoked with a token 的记录
	PersonalAppRevoked = "personal.app_revoked"
	// OIDCConsent 标识事件名称为 Application access granted 的记录
	OIDCConsent = "oidc.consent"
	// OIDCDenied 标识事件名称为 Application access refused 的记录
	OIDCDenied = "oidc.denied"
	// OIDCConsentRevoked 标识事件名称为 Application access revoked 的记录
	OIDCConsentRevoked = "oidc.consent_revoked"
	// OIDCDeviceApproved 标识事件名称为 Device sign-in approved 的记录
	OIDCDeviceApproved = "oidc.device_approved"
	// OIDCDeviceDenied 标识事件名称为 Device sign-in refused 的记录
	OIDCDeviceDenied = "oidc.device_denied"
	// OIDCDeviceRedeemed 标识事件名称为 Device sign-in completed 的记录
	OIDCDeviceRedeemed = "oidc.device_redeemed"
	// OIDCDynamicMetadataChanged 标识事件名称为 Dynamic application metadata changed 的记录
	OIDCDynamicMetadataChanged = "oidc.dynamic_metadata_changed"
	// OIDCDynamicMetadataExpired 标识事件名称为 Dynamic application metadata expired 的记录
	OIDCDynamicMetadataExpired = "oidc.dynamic_metadata_expired"
	// OIDCDynamicMetadataMismatch 标识事件名称为 Dynamic application metadata mismatch 的记录
	OIDCDynamicMetadataMismatch = "oidc.dynamic_metadata_mismatch"
	// IdentityMiniLogin 标识事件名称为 Signed in from a mini-program 的记录
	IdentityMiniLogin = "identity.mini_login"
	// IdentityMiniLinked 标识事件名称为 Mini-program identity linked 的记录
	IdentityMiniLinked = "identity.mini_linked"
	// IdentityMiniUnlinked 标识事件名称为 Mini-program identity unlinked 的记录
	IdentityMiniUnlinked = "identity.mini_unlinked"
	// IdentityMiniCancelled 标识事件名称为 Mini-program sign-in cancelled 的记录
	IdentityMiniCancelled = "identity.mini_cancelled"
	// IdentityPlatformAuthorised 标识事件名称为 Mini-program authorisation completed 的记录
	IdentityPlatformAuthorised = "identity.platform_authorized"
	// IdentityPlatformAuthorisationFailed 标识事件名称为 Mini-program authorisation failed 的记录
	IdentityPlatformAuthorisationFailed = "identity.platform_authorization_failed"
	// IdentityPlatformRevoked 标识事件名称为 Mini-program authorisation revoked by the platform 的记录
	IdentityPlatformRevoked = "identity.platform_revoked"
	// AdminUserCreated 标识事件名称为 User created 的记录
	AdminUserCreated = "admin.user_created"
	// AdminInvitationSent 标识事件名称为 Registration invitation sent 的记录
	AdminInvitationSent = "admin.invitation_sent"
	// AdminInvitationRevoked 标识事件名称为 Registration invitation revoked 的记录
	AdminInvitationRevoked = "admin.invitation_revoked"
	// AdminUserUpdated 标识事件名称为 User updated 的记录
	AdminUserUpdated = "admin.user_updated"
	// AdminUserContactUpdated 标识事件名称为 User's sign-in email address or phone number changed 的记录
	AdminUserContactUpdated = "admin.user_contact_updated"
	// AdminUserAvatarUploaded 标识事件名称为 User's avatar uploaded 的记录
	AdminUserAvatarUploaded = "admin.user_avatar_uploaded"
	// AdminUserAvatarRemoved 标识事件名称为 User's avatar removed 的记录
	AdminUserAvatarRemoved = "admin.user_avatar_removed"
	// AdminUserDisabled 标识事件名称为 User disabled 的记录
	AdminUserDisabled = "admin.user_disabled"
	// AdminUserEnabled 标识事件名称为 User enabled 的记录
	AdminUserEnabled = "admin.user_enabled"
	// AdminUserDeleted 标识事件名称为 User deleted 的记录
	AdminUserDeleted = "admin.user_deleted"
	// AdminGrant 标识事件名称为 Administrator access granted 的记录
	AdminGrant = "admin.grant"
	// AdminRevoke 标识事件名称为 Administrator access removed 的记录
	AdminRevoke = "admin.revoke"
	// AdminUserPasswordReset 标识事件名称为 User's password reset 的记录
	AdminUserPasswordReset = "admin.user_password_reset"
	// AdminUserPasswordLinkSent 标识事件名称为 Password link sent to the user 的记录
	AdminUserPasswordLinkSent = "admin.user_password_link_sent"
	// AdminUserTemporaryPasswordSet 标识事件名称为 Temporary password set 的记录
	AdminUserTemporaryPasswordSet = "admin.user_temporary_password_set"
	// AdminUserTemporaryPasswordRevoked 标识事件名称为 Temporary password revoked 的记录
	AdminUserTemporaryPasswordRevoked = "admin.user_temporary_password_revoked"
	// AdminUserTOTPPaused 标识事件名称为 User's two-step verification paused 的记录
	AdminUserTOTPPaused = "admin.user_totp_paused"
	// AdminUserTOTPResumed 标识事件名称为 User's two-step verification resumed 的记录
	AdminUserTOTPResumed = "admin.user_totp_resumed"
	// AdminUserTOTPRemoved 标识事件名称为 User's two-step verification removed 的记录
	AdminUserTOTPRemoved = "admin.user_totp_removed"
	// AdminUserPasskeyRemoved 标识事件名称为 User's passkey removed 的记录
	AdminUserPasskeyRemoved = "admin.user_passkey_removed"
	// AdminUserRecoveryRemoved 标识事件名称为 User's recovery codes cleared 的记录
	AdminUserRecoveryRemoved = "admin.user_recovery_removed"
	// AdminUserSessionRevoked 标识事件名称为 User's device signed out 的记录
	AdminUserSessionRevoked = "admin.user_session_revoked"
	// AdminUserSessionsRevoked 标识事件名称为 All of the user's devices signed out 的记录
	AdminUserSessionsRevoked = "admin.user_sessions_revoked"
	// AdminUserConsentRevoked 标识事件名称为 User's application access revoked 的记录
	AdminUserConsentRevoked = "admin.user_consent_revoked"
	// AdminUserIdentityUnlinked 标识事件名称为 User's platform identity unlinked 的记录
	AdminUserIdentityUnlinked = "admin.user_identity_unlinked"
	// AdminIdentifierUnlocked 标识事件名称为 Sign-in identifier unlocked 的记录
	AdminIdentifierUnlocked = "admin.identifier_unlocked"
	// AdminAccountDeletionApproved 标识事件名称为 Deletion request approved 的记录
	AdminAccountDeletionApproved = "admin.account_deletion_approved"
	// AdminAccountDeletionRejected 标识事件名称为 Deletion request rejected 的记录
	AdminAccountDeletionRejected = "admin.account_deletion_rejected"
	// AdminImpersonationCreated 标识事件名称为 Impersonation ticket issued 的记录
	AdminImpersonationCreated = "admin.impersonation_created"
	// AdminImpersonationRedeemed 标识事件名称为 Impersonation ticket used 的记录
	AdminImpersonationRedeemed = "admin.impersonation_redeemed"
	// AdminImpersonationRevoked 标识事件名称为 Impersonation access revoked 的记录
	AdminImpersonationRevoked = "admin.impersonation_revoked"
	// AdminClientCreated 标识事件名称为 Application created 的记录
	AdminClientCreated = "admin.client_created"
	// AdminClientUpdated 标识事件名称为 Application updated 的记录
	AdminClientUpdated = "admin.client_updated"
	// AdminClientSecretRotated 标识事件名称为 Application secret rotated 的记录
	AdminClientSecretRotated = "admin.client_secret_rotated"
	// AdminClientDeleted 标识事件名称为 Application deleted 的记录
	AdminClientDeleted = "admin.client_deleted"
	// AdminDynamicClientBlocked 标识事件名称为 Dynamic application blocked 的记录
	AdminDynamicClientBlocked = "admin.dynamic_client_blocked"
	// AdminDynamicClientUnblocked 标识事件名称为 Dynamic application unblocked 的记录
	AdminDynamicClientUnblocked = "admin.dynamic_client_unblocked"
	// AdminDynamicClientDeleted 标识事件名称为 Dynamic application registration deleted 的记录
	AdminDynamicClientDeleted = "admin.dynamic_client_deleted"
	// AdminMiniDirectSaved 标识事件名称为 Mini-program credentials saved 的记录
	AdminMiniDirectSaved = "admin.mini_direct_saved"
	// AdminPlatformConnectionCreated 标识事件名称为 Mini-program connection created 的记录
	AdminPlatformConnectionCreated = "admin.platform_connection_created"
	// AdminPlatformAuthorisationStarted 标识事件名称为 Mini-program authorisation started 的记录
	AdminPlatformAuthorisationStarted = "admin.platform_authorization_started"
	// AdminPlatformConnectionActivated 标识事件名称为 Mini-program connection activated 的记录
	AdminPlatformConnectionActivated = "admin.platform_connection_activated"
	// AdminPlatformConnectionDisconnected 标识事件名称为 Mini-program connection disconnected 的记录
	AdminPlatformConnectionDisconnected = "admin.platform_connection_disconnected"
	// AdminPlatformConnectionDeleted 标识事件名称为 Mini-program connection deleted 的记录
	AdminPlatformConnectionDeleted = "admin.platform_connection_deleted"
	// AdminSettingsUpdated 标识事件名称为 Instance settings updated 的记录
	AdminSettingsUpdated = "admin.settings_updated"
	// AdminSigningKeysReloadAuthorised 标识事件名称为 Sign-in keys reloaded 的记录
	AdminSigningKeysReloadAuthorised = "admin.signing_keys_reload_authorised"
	// AdminConnectorSaved 标识事件名称为 Connector saved 的记录
	AdminConnectorSaved = "admin.connector_saved"
	// AdminConnectorDeleted 标识事件名称为 Connector deleted 的记录
	AdminConnectorDeleted = "admin.connector_deleted"
	// AdminWebhookTest 标识事件名称为 Event notification tested 的记录
	AdminWebhookTest = "admin.webhook_test"
	// AdminNotificationTest 标识事件名称为 Email delivery tested 的记录
	AdminNotificationTest = "admin.notification_test"
	// AdminSMSNotificationTest 标识事件名称为 SMS delivery tested 的记录
	AdminSMSNotificationTest = "admin.sms_notification_test"
	// AdminDeliveryRetried 标识事件名称为 Delivery retried 的记录
	AdminDeliveryRetried = "admin.delivery_retried"
	// AdminManagementCredentialCreated 标识事件名称为 Management credential created 的记录
	AdminManagementCredentialCreated = "admin.management_credential_created"
	// AdminManagementCredentialRotated 标识事件名称为 Management credential rotated 的记录
	AdminManagementCredentialRotated = "admin.management_credential_rotated"
	// AdminManagementCredentialRevoked 标识事件名称为 Management credential revoked 的记录
	AdminManagementCredentialRevoked = "admin.management_credential_revoked"
	// ManagementTokenIssued 标识事件名称为 Management API token issued 的记录
	ManagementTokenIssued = "management.token_issued"
	// ManagementTokenRevoked 标识事件名称为 Management API token revoked 的记录
	ManagementTokenRevoked = "management.token_revoked"
	// ManagementRead 标识事件名称为 Data read through the management API 的记录
	ManagementRead = "management.read"
	// AuthRejected 标识事件名称为 Sign-in or verification refused 的记录
	AuthRejected = "auth.rejected"
	// OIDCRejected 标识事件名称为 Authorisation protocol request refused 的记录
	OIDCRejected = "oidc.rejected"
	// PersonalRejected 标识事件名称为 Personal access token request refused 的记录
	PersonalRejected = "personal.rejected"
	// ManagementRejected 标识事件名称为 Management API request refused 的记录
	ManagementRejected = "management.rejected"
	// APIRejected 标识事件名称为 API request refused 的记录
	APIRejected = "api.rejected"
	// SecurityRateLimited 标识事件名称为 Request rate limited 的记录
	SecurityRateLimited = "security.rate_limited"
)
