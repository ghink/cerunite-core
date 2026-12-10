-- 在空数据库中创建表、约束和索引，并写入初始配置
-- 先创建业务表，待所有目标表就绪后再添加跨表外键
CREATE TABLE account_deletion_requests (
    id text NOT NULL,
    user_id uuid,
    user_uid character varying(12) NOT NULL,
    status text NOT NULL,
    rejection_reason text DEFAULT ''::text NOT NULL,
    reviewer_uid text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    reviewed_at timestamp with time zone,
    withdrawn_at timestamp with time zone,
    CONSTRAINT account_deletion_requests_check CHECK (((status <> 'pending'::text) OR (user_id IS NOT NULL))),
    CONSTRAINT account_deletion_requests_check1 CHECK (((status = ANY (ARRAY['approved'::text, 'rejected'::text])) = (reviewed_at IS NOT NULL))),
    CONSTRAINT account_deletion_requests_check2 CHECK (((status = 'withdrawn'::text) = (withdrawn_at IS NOT NULL))),
    CONSTRAINT account_deletion_requests_check3 CHECK (((status = ANY (ARRAY['approved'::text, 'rejected'::text])) = (reviewer_uid <> ''::text))),
    CONSTRAINT account_deletion_requests_check4 CHECK (((status = 'rejected'::text) = (btrim(rejection_reason) <> ''::text))),
    CONSTRAINT account_deletion_requests_rejection_reason_check CHECK ((char_length(rejection_reason) <= 1000)),
    CONSTRAINT account_deletion_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'rejected'::text,
        'withdrawn'::text])))
);

-- 按注册日统计已提交的账号创建操作，注销账号后保留匿名计数
CREATE TABLE account_registrations (registered_on date NOT NULL);

CREATE TABLE audits (
    id bigint NOT NULL,
    actor text DEFAULT ''::text NOT NULL,
    target text DEFAULT ''::text NOT NULL,
    event text NOT NULL,
    ip text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    outcome text DEFAULT 'success'::text NOT NULL,
    client_id text DEFAULT ''::text NOT NULL,
    request_id text DEFAULT ''::text NOT NULL,
    user_agent text DEFAULT ''::text NOT NULL,
    details jsonb DEFAULT '{}'::jsonb NOT NULL
);

CREATE SEQUENCE audits_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE audits_id_seq OWNED BY audits.id;

-- 按账号和用途跟踪最近一次签发链接的请求，避免较早的排队任务覆盖它
CREATE TABLE auth_link_orders (
    user_id uuid NOT NULL,
    purpose text NOT NULL CHECK (purpose IN ('login','reset')),
    request_order bigint NOT NULL,
    PRIMARY KEY (user_id, purpose)
);

CREATE TABLE auth_link_requests (
    id bigint NOT NULL,
    payload text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT auth_link_requests_attempts_check CHECK (attempts >= 0)
);

ALTER TABLE auth_link_requests ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME auth_link_requests_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE TABLE auth_verification_attempts (
    user_id uuid NOT NULL,
    purpose text NOT NULL,
    credential_stamp text NOT NULL,
    failures integer DEFAULT 0 NOT NULL,
    epoch bigint DEFAULT 0 NOT NULL,
    locked_until timestamp with time zone,
    CONSTRAINT auth_verification_attempts_epoch_check CHECK ((epoch >= 0)),
    CONSTRAINT auth_verification_attempts_failures_check CHECK (failures >= 0),
    CONSTRAINT auth_verification_attempts_purpose_check CHECK ((purpose = ANY (ARRAY['mfa'::text, 'reauthentication'::text])))
);

CREATE TABLE connectors (
    id text NOT NULL,
    kind text NOT NULL,
    capability text NOT NULL,
    name character varying(80) NOT NULL,
    configuration jsonb NOT NULL,
    sealed_secrets text NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT connectors_capability_check CHECK ((capability = ANY (ARRAY['email'::text, 'sms'::text, 'captcha'::text, 'wechat'::text,
        'alipay'::text, 'avatar'::text, 'webhook'::text, 'breach'::text]))),
    CONSTRAINT connectors_configuration_check CHECK ((jsonb_typeof(configuration) = 'object'::text)),
    CONSTRAINT connectors_id_check CHECK ((id ~ '^[a-z0-9]{12}$'::text)),
    CONSTRAINT connectors_revision_check CHECK ((revision > 0))
);

CREATE TABLE consents (
    user_id uuid NOT NULL,
    client_id text NOT NULL,
    scopes jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

-- 登记已兑换的验证码挑战，同一挑战只能提交一次
CREATE TABLE contact_code_redemptions (
    hash text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);

CREATE TABLE credentials (
    id text NOT NULL,
    user_id uuid NOT NULL,
    name character varying(80) NOT NULL,
    data text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE delivery_jobs (
    id bigint NOT NULL,
    kind text NOT NULL,
    endpoint_id text,
    event_id text NOT NULL,
    payload jsonb NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    lease_until timestamp with time zone,
    lease_token text,
    last_status integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    last_result text DEFAULT ''::text NOT NULL,
    CONSTRAINT delivery_jobs_kind_check CHECK ((kind = ANY (ARRAY['webhook'::text, 'email'::text, 'security'::text, 'sms'::text, 'security_sms'::text]))),
    CONSTRAINT delivery_jobs_last_result_allowed CHECK ((last_result = ANY (ARRAY[''::text, 'accepted'::text, 'cancelled'::text, 'timeout'::text,
        'address_blocked'::text, 'dns'::text, 'tls'::text, 'connect'::text, 'smtp_rejected'::text, 'provider_rejected'::text, 'invalid_payload'::text,
        'rejected'::text, 'rate_limited'::text, 'http_3xx'::text, 'http_4xx'::text, 'http_5xx'::text, 'internal'::text]))),
    CONSTRAINT delivery_jobs_state_check CHECK (state IN ('pending', 'processing', 'delivered', 'failed', 'cancelled'))
);

CREATE SEQUENCE delivery_jobs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE delivery_jobs_id_seq OWNED BY delivery_jobs.id;

CREATE TABLE external_identities (
    user_id uuid NOT NULL,
    provider text NOT NULL,
    subject text NOT NULL
);

CREATE TABLE impersonation_tickets (
    id text NOT NULL,
    token_hash text NOT NULL,
    subject text NOT NULL,
    actor text NOT NULL,
    client_id text NOT NULL,
    actor_stamp text NOT NULL,
    subject_stamp text NOT NULL,
    client_stamp text NOT NULL,
    account_session_id text NOT NULL,
    admin_session_id text NOT NULL,
    scopes jsonb NOT NULL,
    challenge text NOT NULL,
    reason text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    revoked_at timestamp with time zone,
    session_id text DEFAULT ''::text NOT NULL,
    session_expires_at timestamp with time zone,
    CONSTRAINT impersonation_tickets_check CHECK ((actor <> subject))
);

-- 让创建首位管理员的事务绑定持久保存的唯一实例标识
CREATE TABLE instance_installation (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    id uuid NOT NULL UNIQUE,
    api_origin text NOT NULL,
    account_origin text NOT NULL,
    rp_id text NOT NULL,
    key_check text NOT NULL,
    installed_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE instance_settings (
    key text NOT NULL,
    value jsonb NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT instance_settings_revision_check CHECK ((revision >= 0))
);

CREATE TABLE management_credentials (
    id text NOT NULL,
    name text NOT NULL,
    secret_hash text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    created_by text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    last_used_at timestamp with time zone,
    rotated_at timestamp with time zone,
    revoked_at timestamp with time zone,
    CONSTRAINT management_credentials_check CHECK (expires_at > created_at),
    CONSTRAINT management_credentials_name_check CHECK (((char_length(name) >= 1) AND (char_length(name) <= 80))),
    CONSTRAINT management_credentials_revision_check CHECK ((revision > 0)),
    CONSTRAINT management_credentials_secret_hash_check CHECK ((length(secret_hash) = 64))
);

CREATE TABLE management_tokens (
    hash text NOT NULL,
    credential_id text NOT NULL,
    revision bigint NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT management_tokens_hash_check CHECK ((length(hash) = 64))
);

CREATE TABLE media_assets (
    id text NOT NULL,
    user_id uuid,
    connector_id text NOT NULL,
    object_key text NOT NULL,
    url text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_at timestamp with time zone,
    cleanup_attempts integer DEFAULT 0 NOT NULL,
    next_cleanup_at timestamp with time zone DEFAULT '1970-01-01 00:00:00+00'::timestamp with time zone NOT NULL,
    CONSTRAINT media_assets_cleanup_attempts_check CHECK ((cleanup_attempts >= 0)),
    CONSTRAINT media_assets_id_check CHECK ((id ~ '^[a-z0-9]{12}$'::text)),
    CONSTRAINT media_assets_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'active'::text, 'retired'::text])))
);

CREATE TABLE mini_identities (
    id text NOT NULL,
    user_id uuid NOT NULL,
    platform text NOT NULL,
    app_id text NOT NULL,
    subject_kind text NOT NULL,
    subject_hash text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT mini_identities_platform_check CHECK ((platform = ANY (ARRAY['wechat'::text, 'alipay'::text]))),
    CONSTRAINT mini_identities_subject_kind_check CHECK ((subject_kind = ANY (ARRAY['openid'::text, 'user_id'::text])))
);

CREATE TABLE native_requests (
    request_id text NOT NULL,
    handle_hash text NOT NULL,
    connection_id text NOT NULL,
    authority_epoch bigint NOT NULL,
    subject_kind text NOT NULL,
    subject_hash text NOT NULL,
    identity_id text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    association text DEFAULT ''::text NOT NULL,
    CONSTRAINT native_requests_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'ready'::text, 'denied'::text, 'consumed'::text]))),
    CONSTRAINT native_requests_subject_kind_check CHECK ((subject_kind = ANY (ARRAY['openid'::text, 'user_id'::text])))
);

CREATE TABLE native_sessions (
    session_id text NOT NULL,
    connection_id text NOT NULL,
    authority_epoch bigint NOT NULL,
    identity_id text NOT NULL
);

CREATE TABLE oidc_client_metadata (
    client_id text NOT NULL,
    id text NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    policy_version bigint NOT NULL,
    blocked boolean DEFAULT false NOT NULL,
    invalid boolean DEFAULT false NOT NULL,
    fingerprint text NOT NULL,
    metadata jsonb NOT NULL,
    fetched_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT oidc_client_metadata_check CHECK (((jsonb_typeof(metadata) = 'object'::text) AND ((metadata ->> 'client_id'::text) = client_id))),
    CONSTRAINT oidc_client_metadata_client_id_check CHECK (((lower("left"(client_id, 8)) = 'https://'::text) AND (length(client_id) <= 2048))),
    CONSTRAINT oidc_client_metadata_fingerprint_check CHECK ((length(fingerprint) = 64)),
    CONSTRAINT oidc_client_metadata_policy_version_check CHECK ((policy_version > 0)),
    CONSTRAINT oidc_client_metadata_revision_check CHECK ((revision > 0)),
    CONSTRAINT oidc_client_metadata_version_check CHECK ((version > 0))
);

CREATE TABLE oidc_clients (
    id text NOT NULL,
    name character varying(120) NOT NULL,
    kind character varying(16) NOT NULL,
    secret_hash text DEFAULT ''::text NOT NULL,
    redirects jsonb DEFAULT '[]'::jsonb NOT NULL,
    logout_redirects jsonb DEFAULT '[]'::jsonb NOT NULL,
    disabled boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    access_token_seconds integer DEFAULT 600 NOT NULL,
    id_token_seconds integer DEFAULT 600 NOT NULL,
    refresh_token_days integer DEFAULT 30 NOT NULL,
    max_session_age_seconds integer DEFAULT 0 NOT NULL,
    require_mfa boolean DEFAULT false NOT NULL,
    allowed_scopes jsonb DEFAULT '["openid", "profile", "email", "phone", "address", "offline_access"]'::jsonb NOT NULL,
    backchannel_logout_uri text DEFAULT ''::text NOT NULL,
    backchannel_logout_session_required boolean DEFAULT false NOT NULL,
    logout_version bigint DEFAULT 1 NOT NULL,
    frontchannel_logout_uri text DEFAULT ''::text NOT NULL,
    frontchannel_logout_session_required boolean DEFAULT false NOT NULL,
    frontchannel_logout_version bigint DEFAULT 1 NOT NULL,
    allow_impersonation boolean DEFAULT false NOT NULL,
    allow_device_authorisation boolean DEFAULT false NOT NULL,
    device_version bigint DEFAULT 1 NOT NULL,
    dynamic boolean DEFAULT false NOT NULL,
    description text DEFAULT ''::text NOT NULL,
    branding jsonb DEFAULT '{}'::jsonb NOT NULL,
    name_i18n jsonb DEFAULT '{}'::jsonb NOT NULL,
    description_i18n jsonb DEFAULT '{}'::jsonb NOT NULL,
    application_type text DEFAULT 'spa'::text NOT NULL,
    allow_without_pkce boolean DEFAULT false NOT NULL,
    messaging jsonb DEFAULT '{}'::jsonb NOT NULL,
    previous_secret_hash text DEFAULT ''::text NOT NULL,
    previous_secret_expires_at timestamp with time zone,
    revision bigint DEFAULT 0 NOT NULL,
    CONSTRAINT client_previous_secret CHECK ((((previous_secret_hash = ''::text) AND (previous_secret_expires_at IS NULL)) OR (((kind)::text =
        'confidential'::text) AND (previous_secret_hash <> ''::text) AND (previous_secret_hash <> secret_hash) AND (previous_secret_expires_at IS NOT
        NULL)))),
    CONSTRAINT oidc_clients_access_token_seconds_check CHECK (access_token_seconds > 0),
    CONSTRAINT oidc_clients_allowed_scopes_check CHECK ((jsonb_typeof(allowed_scopes) = 'array'::text)),
    CONSTRAINT oidc_clients_application_type_check CHECK ((application_type = ANY (ARRAY['traditional_web'::text, 'spa'::text, 'native'::text,
        'wechat_mini'::text, 'alipay_mini'::text]))),
    CONSTRAINT oidc_clients_device_version_check CHECK ((device_version > 0)),
    CONSTRAINT oidc_clients_id_token_seconds_check CHECK (id_token_seconds > 0),
    CONSTRAINT oidc_clients_kind_check CHECK (kind IN ('public', 'confidential')),
    CONSTRAINT oidc_clients_max_session_age_seconds_check CHECK (max_session_age_seconds >= 0),
    CONSTRAINT oidc_clients_refresh_token_days_check CHECK (refresh_token_days > 0)
);

CREATE TABLE oidc_code_redemptions (
    hash text NOT NULL,
    family text NOT NULL,
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    code_challenge text NOT NULL,
    code_challenge_method text NOT NULL,
    expires_at timestamp with time zone NOT NULL
);

CREATE TABLE oidc_codes (
    hash text NOT NULL,
    request_id text NOT NULL,
    expires_at timestamp with time zone NOT NULL
);

CREATE TABLE oidc_device_authorisations (
    id text NOT NULL,
    code_hash text NOT NULL,
    user_code_hash text NOT NULL,
    user_code_sealed text NOT NULL,
    client_id text NOT NULL,
    client_version bigint NOT NULL,
    policy_version bigint NOT NULL,
    scopes jsonb NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    subject text DEFAULT ''::text NOT NULL,
    subject_stamp text DEFAULT ''::text NOT NULL,
    source_session_id text DEFAULT ''::text NOT NULL,
    auth_time timestamp with time zone,
    amr jsonb DEFAULT '[]'::jsonb NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    interval_seconds integer DEFAULT 5 NOT NULL,
    next_poll_at timestamp with time zone DEFAULT now() NOT NULL,
    session_id text DEFAULT ''::text NOT NULL,
    session_expires_at timestamp with time zone,
    source_hash text DEFAULT ''::text NOT NULL,
    approved_at timestamp with time zone,
    authentication jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT device_approval_time_shape CHECK (((approved_at IS NULL) OR ((status = ANY (ARRAY['approved'::text, 'consumed'::text])) AND
        (approved_at < expires_at)))),
    CONSTRAINT device_source_hash_shape CHECK (((source_hash = ''::text) OR (source_hash ~ '^[0-9a-f]{64}$'::text))),
    CONSTRAINT oidc_device_authorisations_check CHECK (((status = ANY (ARRAY['approved'::text, 'consumed'::text])) = ((subject <> ''::text) AND
        (subject_stamp <> ''::text) AND (source_session_id <> ''::text) AND (auth_time IS NOT NULL)))),
    CONSTRAINT oidc_device_authorisations_check1 CHECK (((status = 'consumed'::text) = ((session_id <> ''::text) AND (session_expires_at IS NOT NULL)))),
    CONSTRAINT oidc_device_authorisations_interval_seconds_check CHECK (interval_seconds > 0),
    CONSTRAINT oidc_device_authorisations_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'denied'::text, 'consumed'::text])))
);

CREATE TABLE oidc_device_interactions (
    id text NOT NULL,
    authorisation_id text NOT NULL,
    binding text NOT NULL,
    expires_at timestamp with time zone NOT NULL
);

CREATE TABLE oidc_device_policy (
    id integer NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT oidc_device_policy_id_check CHECK ((id = 1)),
    CONSTRAINT oidc_device_policy_version_check CHECK ((version > 0))
);

CREATE TABLE oidc_family_revocations (
    family text NOT NULL,
    requested_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    completed_at timestamp with time zone,
    next_attempt_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL
);

CREATE TABLE oidc_logout_jobs (
    id bigint NOT NULL,
    sid text NOT NULL,
    subject text NOT NULL,
    client_id text NOT NULL,
    logout_version bigint NOT NULL,
    endpoint text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamp with time zone DEFAULT now() NOT NULL,
    lease_until timestamp with time zone,
    lease_token text DEFAULT ''::text NOT NULL,
    last_result text DEFAULT ''::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT oidc_logout_jobs_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'processing'::text, 'delivered'::text, 'failed'::text,
        'cancelled'::text])))
);

CREATE SEQUENCE oidc_logout_jobs_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;

ALTER SEQUENCE oidc_logout_jobs_id_seq OWNED BY oidc_logout_jobs.id;

CREATE TABLE oidc_logout_receipts (
    hash text NOT NULL,
    binding_hash text NOT NULL,
    subject text NOT NULL,
    session_id text NOT NULL,
    started_at timestamp with time zone NOT NULL,
    ended_before timestamp with time zone NOT NULL,
    cursor_sid text DEFAULT ''::text NOT NULL,
    return_url text NOT NULL,
    return_client text DEFAULT ''::text NOT NULL,
    locale text NOT NULL,
    expires_at timestamp with time zone NOT NULL
);

CREATE TABLE oidc_metadata_policy (
    id integer NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT oidc_metadata_policy_id_check CHECK ((id = 1)),
    CONSTRAINT oidc_metadata_policy_version_check CHECK ((version > 0))
);

CREATE TABLE oidc_refresh (
    hash text NOT NULL,
    subject character varying(12) NOT NULL,
    client_id text NOT NULL,
    family text NOT NULL,
    data text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used boolean DEFAULT false NOT NULL,
    revoked boolean DEFAULT false NOT NULL,
    session_id text NOT NULL,
    CONSTRAINT oidc_refresh_session_required CHECK ((session_id ~ '^[A-Za-z0-9_-]{43}$'::text))
);

CREATE TABLE oidc_requests (
    id text NOT NULL,
    data text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revision bigint DEFAULT 0 NOT NULL
);

CREATE TABLE oidc_rp_sessions (
    sid text NOT NULL,
    subject text NOT NULL,
    session_id text NOT NULL,
    client_id text NOT NULL,
    logout_version bigint NOT NULL,
    backchannel_uri text NOT NULL,
    native_identity_id text DEFAULT ''::text NOT NULL,
    native_connection_id text DEFAULT ''::text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    ended_at timestamp with time zone,
    frontchannel_uri text DEFAULT ''::text NOT NULL,
    frontchannel_version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT oidc_rp_sessions_sid_check CHECK ((sid ~ '^[A-Za-z0-9_-]{43}$'::text))
);

CREATE TABLE oidc_tokens (
    id text NOT NULL,
    subject character varying(12) NOT NULL,
    client_id text NOT NULL,
    family text NOT NULL,
    data text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked boolean DEFAULT false NOT NULL,
    session_id text NOT NULL,
    CONSTRAINT oidc_tokens_session_required CHECK ((session_id ~ '^[A-Za-z0-9_-]{43}$'::text))
);

CREATE TABLE one_time_links (
    hash text NOT NULL,
    purpose text NOT NULL,
    email text NOT NULL,
    user_id uuid,
    stamp text DEFAULT ''::text NOT NULL,
    display_name text DEFAULT ''::text NOT NULL,
    browser text DEFAULT ''::text NOT NULL,
    request_id text DEFAULT ''::text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    invitation_id text DEFAULT ''::text NOT NULL,
    issued_by text DEFAULT ''::text NOT NULL,
    CONSTRAINT one_time_links_purpose_check CHECK ((purpose = ANY (ARRAY['login'::text, 'reset'::text, 'invite'::text])))
);

CREATE TABLE personal_tokens (
    id text NOT NULL,
    user_id uuid NOT NULL,
    name text NOT NULL,
    token_hash text NOT NULL,
    auth_stamp text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    last_used_at timestamp with time zone,
    rotated_at timestamp with time zone,
    revoked_at timestamp with time zone,
    CONSTRAINT personal_tokens_auth_stamp_check CHECK ((length(auth_stamp) = 64)),
    CONSTRAINT personal_tokens_check CHECK (expires_at > created_at),
    CONSTRAINT personal_tokens_name_check CHECK (((char_length(name) >= 1) AND (char_length(name) <= 80))),
    CONSTRAINT personal_tokens_token_hash_check CHECK ((length(token_hash) = 64))
);

CREATE TABLE platform_authorisations (
    hash text NOT NULL,
    connection_id text NOT NULL,
    actor_id uuid,
    session_id text,
    auth_stamp text NOT NULL,
    authority_epoch bigint NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    account_session_id text,
    management_credential_id text,
    management_revision bigint,
    CONSTRAINT platform_authorisation_authority CHECK ((((management_credential_id IS NULL) AND (management_revision IS NULL) AND (actor_id IS NOT
        NULL) AND (session_id IS NOT NULL)) OR ((management_credential_id IS NOT NULL) AND (management_revision IS NOT NULL) AND (management_revision
        > 0) AND (actor_id IS NULL) AND (session_id IS NULL) AND (account_session_id IS NULL) AND (auth_stamp = ''::text))))
);

CREATE TABLE platform_components (
    platform text NOT NULL,
    component_app_id text NOT NULL,
    sealed_credentials text DEFAULT ''::text NOT NULL,
    last_ticket_at timestamp with time zone DEFAULT '1970-01-01 00:00:00+00'::timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    refresh_owner text DEFAULT ''::text NOT NULL,
    refresh_expires_at timestamp with time zone DEFAULT '1970-01-01 00:00:00+00'::timestamp with time zone NOT NULL,
    refresh_failed_at timestamp with time zone DEFAULT '1970-01-01 00:00:00+00'::timestamp with time zone NOT NULL,
    CONSTRAINT platform_components_platform_check CHECK ((platform = ANY (ARRAY['wechat'::text, 'alipay'::text]))),
    CONSTRAINT platform_components_refresh_owner_check CHECK (((refresh_owner = ''::text) OR (refresh_owner ~ '^[A-Za-z0-9_-]{43}$'::text)))
);

CREATE TABLE platform_connections (
    id text NOT NULL,
    platform text NOT NULL,
    component_app_id text NOT NULL,
    client_id text NOT NULL,
    name character varying(80) NOT NULL,
    app_id text DEFAULT ''::text NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    authority_epoch bigint DEFAULT 0 NOT NULL,
    sealed_credentials text DEFAULT ''::text NOT NULL,
    authorised_at timestamp with time zone,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    grant_started_at timestamp with time zone,
    last_checked_at timestamp with time zone,
    last_check_result text DEFAULT ''::text NOT NULL,
    created_by_machine text,
    access_mode text DEFAULT 'delegated'::text NOT NULL,
    CONSTRAINT platform_connections_access_mode_check CHECK ((access_mode = ANY (ARRAY['delegated'::text, 'direct'::text]))),
    CONSTRAINT platform_connections_authority_epoch_check CHECK ((authority_epoch >= 0)),
    CONSTRAINT platform_connections_check CHECK (((status <> ALL (ARRAY['authorized'::text, 'active'::text])) OR ((app_id <> ''::text) AND
        (sealed_credentials <> ''::text) AND (authorised_at IS NOT NULL)))),
    CONSTRAINT platform_connections_last_check_result_check CHECK ((last_check_result = ANY (ARRAY[''::text, 'valid'::text, 'invalid'::text,
        'unavailable'::text]))),
    CONSTRAINT platform_connections_platform_check CHECK ((platform = ANY (ARRAY['wechat'::text, 'alipay'::text]))),
    CONSTRAINT platform_connections_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'authorized'::text, 'active'::text, 'revoked'::text])))
);

CREATE TABLE platform_event_receipts (
    platform text NOT NULL,
    component_app_id text NOT NULL,
    id text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT platform_event_receipts_platform_check CHECK ((platform = ANY (ARRAY['wechat'::text, 'alipay'::text])))
);

CREATE TABLE platform_reconciliation_lease (
    id smallint NOT NULL,
    owner text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT platform_reconciliation_lease_id_check CHECK ((id = 1)),
    CONSTRAINT platform_reconciliation_lease_owner_check CHECK ((owner ~ '^[A-Za-z0-9_-]{43}$'::text))
);

CREATE TABLE platform_revocations (
    platform text NOT NULL,
    component_app_id text NOT NULL,
    app_id text NOT NULL,
    revoked_at timestamp with time zone NOT NULL,
    CONSTRAINT platform_revocations_platform_check CHECK ((platform = ANY (ARRAY['wechat'::text, 'alipay'::text])))
);

CREATE TABLE recovery_codes (
    user_id uuid NOT NULL,
    hash text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE security_notice_events (
    event text NOT NULL
);

CREATE TABLE sessions (
    id text NOT NULL,
    user_id uuid NOT NULL,
    token_hash text NOT NULL,
    csrf text NOT NULL,
    audience character varying(16) NOT NULL,
    method text NOT NULL,
    mfa boolean DEFAULT false NOT NULL,
    auth_time timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    ip text DEFAULT ''::text NOT NULL,
    user_agent text DEFAULT ''::text NOT NULL,
    support_stamp text DEFAULT ''::text NOT NULL,
    authentication jsonb DEFAULT '{}'::jsonb NOT NULL,
    CONSTRAINT sessions_audience_check CHECK (audience IN ('account', 'admin', 'native', 'impersonation', 'device'))
);

CREATE TABLE users (
    id uuid NOT NULL,
    uid character varying(12) NOT NULL,
    email character varying(254),
    phone character varying(32),
    password_hash text DEFAULT ''::text NOT NULL,
    display_name character varying(80) DEFAULT ''::character varying NOT NULL,
    disabled boolean DEFAULT false NOT NULL,
    admin boolean DEFAULT false NOT NULL,
    totp_secret text DEFAULT ''::text NOT NULL,
    totp_last_step bigint DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    avatar_url text DEFAULT ''::text NOT NULL,
    custom_data jsonb DEFAULT '{}'::jsonb NOT NULL,
    last_sign_in_at timestamp with time zone,
    username character varying(128),
    profile jsonb DEFAULT '{}'::jsonb NOT NULL,
    password_changed_at timestamp with time zone DEFAULT now() NOT NULL,
    must_change_password boolean DEFAULT false NOT NULL,
    registration_client_id text DEFAULT ''::text NOT NULL,
    temporary_password_hash text DEFAULT ''::text NOT NULL,
    temporary_password_expires_at timestamp with time zone,
    totp_paused_until timestamp with time zone,
    CONSTRAINT temporary_password_deadline CHECK (((temporary_password_hash = ''::text) = (temporary_password_expires_at IS NULL))),
    CONSTRAINT users_check CHECK (((email IS NOT NULL) OR (phone IS NOT NULL))),
    CONSTRAINT users_custom_data_check CHECK ((jsonb_typeof(custom_data) = 'object'::text)),
    CONSTRAINT users_email_check CHECK (((email IS NULL) OR ((email)::text = lower((email)::text)))),
    CONSTRAINT users_profile_check CHECK ((jsonb_typeof(profile) = 'object'::text)),
    CONSTRAINT users_uid_check CHECK ((((uid)::text ~ '^[a-z0-9]{12}$'::text) AND ((uid)::text ~ '[a-z]'::text) AND ((uid)::text ~ '[0-9]'::text))),
    CONSTRAINT users_username_format CHECK (((username IS NULL) OR ((username)::text ~ '^[A-Za-z_][A-Za-z0-9_]{0,127}$'::text)))
);

ALTER TABLE ONLY audits ALTER COLUMN id SET DEFAULT nextval('audits_id_seq'::regclass);

ALTER TABLE ONLY delivery_jobs ALTER COLUMN id SET DEFAULT nextval('delivery_jobs_id_seq'::regclass);

ALTER TABLE ONLY oidc_logout_jobs ALTER COLUMN id SET DEFAULT nextval('oidc_logout_jobs_id_seq'::regclass);

ALTER TABLE ONLY account_deletion_requests
    ADD CONSTRAINT account_deletion_requests_pkey PRIMARY KEY (id);

ALTER TABLE ONLY audits
    ADD CONSTRAINT audits_pkey PRIMARY KEY (id);

ALTER TABLE ONLY auth_link_requests
    ADD CONSTRAINT auth_link_requests_pkey PRIMARY KEY (id);

ALTER TABLE ONLY auth_verification_attempts
    ADD CONSTRAINT auth_verification_attempts_pkey PRIMARY KEY (user_id, purpose);

ALTER TABLE ONLY connectors
    ADD CONSTRAINT connectors_pkey PRIMARY KEY (id);

ALTER TABLE ONLY consents
    ADD CONSTRAINT consents_pkey PRIMARY KEY (user_id, client_id);

ALTER TABLE ONLY credentials
    ADD CONSTRAINT credentials_pkey PRIMARY KEY (id);

ALTER TABLE ONLY delivery_jobs
    ADD CONSTRAINT delivery_jobs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY external_identities
    ADD CONSTRAINT external_identities_pkey PRIMARY KEY (provider, subject);

ALTER TABLE ONLY impersonation_tickets
    ADD CONSTRAINT impersonation_tickets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY impersonation_tickets
    ADD CONSTRAINT impersonation_tickets_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY instance_settings
    ADD CONSTRAINT instance_settings_pkey PRIMARY KEY (key);

ALTER TABLE ONLY management_credentials
    ADD CONSTRAINT management_credentials_pkey PRIMARY KEY (id);

ALTER TABLE ONLY management_tokens
    ADD CONSTRAINT management_tokens_pkey PRIMARY KEY (hash);

ALTER TABLE ONLY media_assets
    ADD CONSTRAINT media_assets_object_key_key UNIQUE (object_key);

ALTER TABLE ONLY media_assets
    ADD CONSTRAINT media_assets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY media_assets
    ADD CONSTRAINT media_assets_url_key UNIQUE (url);

ALTER TABLE ONLY mini_identities
    ADD CONSTRAINT mini_identities_pkey PRIMARY KEY (id);

ALTER TABLE ONLY mini_identities
    ADD CONSTRAINT mini_identities_platform_app_id_subject_kind_subject_hash_key UNIQUE (platform, app_id, subject_kind, subject_hash);

ALTER TABLE ONLY native_requests
    ADD CONSTRAINT native_requests_handle_hash_key UNIQUE (handle_hash);

ALTER TABLE ONLY native_requests
    ADD CONSTRAINT native_requests_pkey PRIMARY KEY (request_id);

ALTER TABLE ONLY native_sessions
    ADD CONSTRAINT native_sessions_pkey PRIMARY KEY (session_id);

ALTER TABLE ONLY oidc_client_metadata
    ADD CONSTRAINT oidc_client_metadata_id_key UNIQUE (id);

ALTER TABLE ONLY oidc_client_metadata
    ADD CONSTRAINT oidc_client_metadata_pkey PRIMARY KEY (client_id);

ALTER TABLE ONLY oidc_clients
    ADD CONSTRAINT oidc_clients_pkey PRIMARY KEY (id);

ALTER TABLE ONLY oidc_code_redemptions
    ADD CONSTRAINT oidc_code_redemptions_family_key UNIQUE (family);

ALTER TABLE ONLY oidc_code_redemptions
    ADD CONSTRAINT oidc_code_redemptions_pkey PRIMARY KEY (hash);

ALTER TABLE ONLY oidc_codes
    ADD CONSTRAINT oidc_codes_pkey PRIMARY KEY (hash);

ALTER TABLE ONLY oidc_codes
    ADD CONSTRAINT oidc_codes_request_id_key UNIQUE (request_id);

ALTER TABLE ONLY oidc_device_authorisations
    ADD CONSTRAINT oidc_device_authorisations_code_hash_key UNIQUE (code_hash);

ALTER TABLE ONLY oidc_device_authorisations
    ADD CONSTRAINT oidc_device_authorisations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY oidc_device_authorisations
    ADD CONSTRAINT oidc_device_authorisations_user_code_hash_key UNIQUE (user_code_hash);

ALTER TABLE ONLY oidc_device_interactions
    ADD CONSTRAINT oidc_device_interactions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY oidc_device_policy
    ADD CONSTRAINT oidc_device_policy_pkey PRIMARY KEY (id);

ALTER TABLE ONLY oidc_family_revocations
    ADD CONSTRAINT oidc_family_revocations_pkey PRIMARY KEY (family);

ALTER TABLE ONLY oidc_logout_jobs
    ADD CONSTRAINT oidc_logout_jobs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY oidc_logout_jobs
    ADD CONSTRAINT oidc_logout_jobs_sid_key UNIQUE (sid);

ALTER TABLE ONLY oidc_logout_receipts
    ADD CONSTRAINT oidc_logout_receipts_pkey PRIMARY KEY (hash);

ALTER TABLE ONLY oidc_metadata_policy
    ADD CONSTRAINT oidc_metadata_policy_pkey PRIMARY KEY (id);

ALTER TABLE ONLY oidc_refresh
    ADD CONSTRAINT oidc_refresh_pkey PRIMARY KEY (hash);

ALTER TABLE ONLY oidc_requests
    ADD CONSTRAINT oidc_requests_pkey PRIMARY KEY (id);

ALTER TABLE ONLY oidc_rp_sessions
    ADD CONSTRAINT oidc_rp_sessions_pkey PRIMARY KEY (sid);

ALTER TABLE ONLY oidc_tokens
    ADD CONSTRAINT oidc_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY one_time_links
    ADD CONSTRAINT one_time_links_pkey PRIMARY KEY (hash);

ALTER TABLE ONLY personal_tokens
    ADD CONSTRAINT personal_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY personal_tokens
    ADD CONSTRAINT personal_tokens_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY platform_authorisations
    ADD CONSTRAINT platform_authorisations_pkey PRIMARY KEY (hash);

ALTER TABLE ONLY platform_components
    ADD CONSTRAINT platform_components_pkey PRIMARY KEY (platform, component_app_id);

ALTER TABLE ONLY platform_connections
    ADD CONSTRAINT platform_connections_pkey PRIMARY KEY (id);

ALTER TABLE ONLY platform_event_receipts
    ADD CONSTRAINT platform_event_receipts_pkey PRIMARY KEY (platform, component_app_id, id);

ALTER TABLE ONLY platform_reconciliation_lease
    ADD CONSTRAINT platform_reconciliation_lease_pkey PRIMARY KEY (id);

ALTER TABLE ONLY platform_revocations
    ADD CONSTRAINT platform_revocations_pkey PRIMARY KEY (platform, component_app_id, app_id);

ALTER TABLE ONLY recovery_codes
    ADD CONSTRAINT recovery_codes_pkey PRIMARY KEY (hash);

ALTER TABLE ONLY security_notice_events
    ADD CONSTRAINT security_notice_events_pkey PRIMARY KEY (event);

ALTER TABLE ONLY sessions
    ADD CONSTRAINT sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY sessions
    ADD CONSTRAINT sessions_token_hash_key UNIQUE (token_hash);

ALTER TABLE ONLY users
    ADD CONSTRAINT users_email_key UNIQUE (email);

ALTER TABLE ONLY users
    ADD CONSTRAINT users_phone_key UNIQUE (phone);

ALTER TABLE ONLY users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY users
    ADD CONSTRAINT users_uid_key UNIQUE (uid);

CREATE INDEX account_registrations_day ON account_registrations(registered_on);

CREATE INDEX contact_code_redemptions_expiry ON contact_code_redemptions(expires_at);

CREATE UNIQUE INDEX account_deletion_one_pending ON account_deletion_requests USING btree (user_id) WHERE (status = 'pending'::text);

CREATE INDEX account_deletion_review_queue ON account_deletion_requests USING btree (status, created_at, id);

CREATE INDEX account_deletion_user_history ON account_deletion_requests USING btree (user_id, created_at DESC);

CREATE INDEX audits_actor_created_at_idx ON audits USING btree (actor, created_at DESC);

CREATE INDEX audits_created_at_idx ON audits USING btree (created_at DESC);

CREATE INDEX audits_event_created_at_idx ON audits USING btree (event, created_at DESC);

CREATE INDEX audits_target_created_at_idx ON audits USING btree (target, created_at DESC);

CREATE INDEX auth_link_requests_due ON auth_link_requests USING btree (next_attempt_at, id);

CREATE UNIQUE INDEX connectors_active_capability ON connectors USING btree (capability) WHERE (enabled AND (capability <> ALL (ARRAY['webhook'::text,
    'email'::text, 'sms'::text])));

CREATE INDEX consents_client_id_idx ON consents USING btree (client_id);

CREATE INDEX credentials_user_id_idx ON credentials USING btree (user_id);

CREATE INDEX delivery_jobs_endpoint_idx ON delivery_jobs USING btree (endpoint_id, id DESC);

CREATE INDEX delivery_jobs_pending_idx ON delivery_jobs USING btree (next_attempt_at) WHERE (state = ANY (ARRAY['pending'::text, 'processing'::text]));

CREATE INDEX device_client_pending ON oidc_device_authorisations USING btree (client_id, expires_at) WHERE (status = 'pending'::text);

CREATE INDEX device_interaction_authorisation ON oidc_device_interactions USING btree (authorisation_id);

CREATE INDEX external_identities_user_id_idx ON external_identities USING btree (user_id);

CREATE INDEX impersonation_subject_created ON impersonation_tickets USING btree (subject, created_at DESC);

CREATE INDEX impersonation_tickets_actor_idx ON impersonation_tickets USING btree (actor);

CREATE INDEX impersonation_tickets_client_id_idx ON impersonation_tickets USING btree (client_id);

CREATE INDEX management_tokens_credential ON management_tokens USING btree (credential_id, expires_at);

CREATE INDEX media_assets_cleanup ON media_assets USING btree (next_cleanup_at, created_at) WHERE (state = ANY (ARRAY['pending'::text, 'retired'::text]));

CREATE INDEX media_assets_pending_owner ON media_assets USING btree (user_id) WHERE (state = 'pending'::text);

CREATE INDEX media_assets_user_id_idx ON media_assets USING btree (user_id);

CREATE INDEX metadata_expiry ON oidc_client_metadata USING btree (expires_at) WHERE (NOT blocked);

CREATE INDEX mini_identities_user_idx ON mini_identities USING btree (user_id);

CREATE INDEX native_requests_expiry_idx ON native_requests USING btree (expires_at);

CREATE INDEX oidc_code_redemptions_expires_at ON oidc_code_redemptions USING btree (expires_at);

CREATE INDEX oidc_codes_expires_at_idx ON oidc_codes USING btree (expires_at);

CREATE INDEX oidc_family_revocations_pending ON oidc_family_revocations USING btree (next_attempt_at, requested_at) WHERE (completed_at IS NULL);

CREATE INDEX oidc_logout_jobs_active_client ON oidc_logout_jobs USING btree (client_id, lease_until) WHERE (state = 'processing'::text);

CREATE INDEX oidc_logout_jobs_active_endpoint ON oidc_logout_jobs USING btree (endpoint, lease_until) WHERE (state = 'processing'::text);

CREATE INDEX oidc_logout_jobs_due ON oidc_logout_jobs USING btree (next_attempt_at, id) WHERE (state = ANY (ARRAY['pending'::text, 'processing'::text]));

CREATE INDEX oidc_logout_jobs_recent_endpoint ON oidc_logout_jobs USING btree (endpoint, updated_at) WHERE (state = ANY (ARRAY['pending'::text,
    'failed'::text]));

CREATE INDEX oidc_logout_receipts_expiry ON oidc_logout_receipts USING btree (expires_at);

CREATE INDEX oidc_refresh_client_id_idx ON oidc_refresh USING btree (client_id);

CREATE INDEX oidc_refresh_expires_at_idx ON oidc_refresh USING btree (expires_at);

CREATE INDEX oidc_refresh_family_idx ON oidc_refresh USING btree (family);

CREATE INDEX oidc_refresh_session_idx ON oidc_refresh USING btree (subject, session_id) WHERE (NOT revoked);

CREATE INDEX oidc_refresh_subject_idx ON oidc_refresh USING btree (subject);

CREATE INDEX oidc_requests_expires_at_idx ON oidc_requests USING btree (expires_at);

CREATE UNIQUE INDEX oidc_rp_sessions_active ON oidc_rp_sessions USING btree (session_id, client_id, logout_version) WHERE (ended_at IS NULL);

CREATE INDEX oidc_rp_sessions_client ON oidc_rp_sessions USING btree (client_id) WHERE (ended_at IS NULL);

CREATE INDEX oidc_rp_sessions_connection ON oidc_rp_sessions USING btree (native_connection_id) WHERE ((ended_at IS NULL) AND (native_connection_id
    <> ''::text));

CREATE INDEX oidc_rp_sessions_ended_browser ON oidc_rp_sessions USING btree (subject, session_id, sid) WHERE ((ended_at IS NOT NULL) AND
    (frontchannel_uri <> ''::text));

CREATE INDEX oidc_rp_sessions_expiry ON oidc_rp_sessions USING btree (expires_at);

CREATE INDEX oidc_rp_sessions_native ON oidc_rp_sessions USING btree (native_identity_id) WHERE ((ended_at IS NULL) AND (native_identity_id <> ''::text));

CREATE INDEX oidc_rp_sessions_subject ON oidc_rp_sessions USING btree (subject) WHERE (ended_at IS NULL);

CREATE INDEX oidc_tokens_client_id_idx ON oidc_tokens USING btree (client_id);

CREATE INDEX oidc_tokens_expires_at_idx ON oidc_tokens USING btree (expires_at);

CREATE INDEX oidc_tokens_family_idx ON oidc_tokens USING btree (family);

CREATE INDEX oidc_tokens_session_idx ON oidc_tokens USING btree (subject, session_id) WHERE (NOT revoked);

CREATE INDEX oidc_tokens_subject_idx ON oidc_tokens USING btree (subject);

CREATE INDEX one_time_links_expires_idx ON one_time_links USING btree (expires_at);

CREATE UNIQUE INDEX one_time_links_invitation_id ON one_time_links USING btree (invitation_id) WHERE ((purpose = 'invite'::text) AND (invitation_id
    <> ''::text));

CREATE INDEX one_time_links_pending_invitations ON one_time_links USING btree (created_at DESC, invitation_id DESC) WHERE ((purpose = 'invite'::text)
    AND (used_at IS NULL));

CREATE INDEX personal_tokens_owner ON personal_tokens USING btree (user_id, created_at DESC, id);

CREATE INDEX platform_authorisations_expires_idx ON platform_authorisations USING btree (expires_at);

CREATE UNIQUE INDEX platform_connections_app_idx ON platform_connections USING btree (platform, app_id) WHERE (app_id <> ''::text);

CREATE INDEX platform_connections_client_idx ON platform_connections USING btree (client_id);

CREATE INDEX platform_event_receipts_expires_idx ON platform_event_receipts USING btree (expires_at);

CREATE INDEX recovery_codes_user_id_idx ON recovery_codes USING btree (user_id);

CREATE INDEX sessions_expires_at_idx ON sessions USING btree (expires_at);

CREATE INDEX sessions_user_id_idx ON sessions USING btree (user_id);

CREATE UNIQUE INDEX users_username_folded ON users USING btree (lower(((username)::text COLLATE "C")));

ALTER TABLE ONLY account_deletion_requests
    ADD CONSTRAINT account_deletion_requests_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE ONLY auth_link_orders
    ADD CONSTRAINT auth_link_orders_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY auth_verification_attempts
    ADD CONSTRAINT auth_verification_attempts_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY consents
    ADD CONSTRAINT consents_client_id_fkey FOREIGN KEY (client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY consents
    ADD CONSTRAINT consents_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY credentials
    ADD CONSTRAINT credentials_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY delivery_jobs
    ADD CONSTRAINT delivery_jobs_endpoint_id_fkey FOREIGN KEY (endpoint_id) REFERENCES connectors(id) ON DELETE CASCADE;

ALTER TABLE ONLY external_identities
    ADD CONSTRAINT external_identities_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY impersonation_tickets
    ADD CONSTRAINT impersonation_tickets_actor_fkey FOREIGN KEY (actor) REFERENCES users(uid) ON DELETE CASCADE;

ALTER TABLE ONLY impersonation_tickets
    ADD CONSTRAINT impersonation_tickets_client_id_fkey FOREIGN KEY (client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY impersonation_tickets
    ADD CONSTRAINT impersonation_tickets_subject_fkey FOREIGN KEY (subject) REFERENCES users(uid) ON DELETE CASCADE;

ALTER TABLE ONLY management_tokens
    ADD CONSTRAINT management_tokens_credential_id_fkey FOREIGN KEY (credential_id) REFERENCES management_credentials(id) ON DELETE CASCADE;

ALTER TABLE ONLY media_assets
    ADD CONSTRAINT media_assets_connector_id_fkey FOREIGN KEY (connector_id) REFERENCES connectors(id) ON DELETE RESTRICT;

ALTER TABLE ONLY media_assets
    ADD CONSTRAINT media_assets_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE ONLY mini_identities
    ADD CONSTRAINT mini_identities_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY native_requests
    ADD CONSTRAINT native_requests_connection_id_fkey FOREIGN KEY (connection_id) REFERENCES platform_connections(id) ON DELETE CASCADE;

ALTER TABLE ONLY native_requests
    ADD CONSTRAINT native_requests_request_id_fkey FOREIGN KEY (request_id) REFERENCES oidc_requests(id) ON DELETE CASCADE;

ALTER TABLE ONLY native_sessions
    ADD CONSTRAINT native_sessions_connection_id_fkey FOREIGN KEY (connection_id) REFERENCES platform_connections(id) ON DELETE CASCADE;

ALTER TABLE ONLY native_sessions
    ADD CONSTRAINT native_sessions_identity_id_fkey FOREIGN KEY (identity_id) REFERENCES mini_identities(id) ON DELETE CASCADE;

ALTER TABLE ONLY native_sessions
    ADD CONSTRAINT native_sessions_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY oidc_client_metadata
    ADD CONSTRAINT oidc_client_metadata_client_id_fkey FOREIGN KEY (client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY oidc_codes
    ADD CONSTRAINT oidc_codes_request_id_fkey FOREIGN KEY (request_id) REFERENCES oidc_requests(id) ON DELETE CASCADE;

ALTER TABLE ONLY oidc_device_authorisations
    ADD CONSTRAINT oidc_device_authorisations_client_id_fkey FOREIGN KEY (client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY oidc_device_interactions
    ADD CONSTRAINT oidc_device_interactions_authorisation_id_fkey FOREIGN KEY (authorisation_id) REFERENCES oidc_device_authorisations(id) ON DELETE
        CASCADE;

ALTER TABLE ONLY oidc_refresh
    ADD CONSTRAINT oidc_refresh_client_id_fkey FOREIGN KEY (client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY oidc_refresh
    ADD CONSTRAINT oidc_refresh_subject_fkey FOREIGN KEY (subject) REFERENCES users(uid) ON DELETE CASCADE;

ALTER TABLE ONLY oidc_tokens
    ADD CONSTRAINT oidc_tokens_client_id_fkey FOREIGN KEY (client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY oidc_tokens
    ADD CONSTRAINT oidc_tokens_subject_fkey FOREIGN KEY (subject) REFERENCES users(uid) ON DELETE CASCADE;

ALTER TABLE ONLY one_time_links
    ADD CONSTRAINT one_time_links_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY personal_tokens
    ADD CONSTRAINT personal_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY platform_authorisations
    ADD CONSTRAINT platform_authorisations_account_session_id_fkey FOREIGN KEY (account_session_id) REFERENCES sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY platform_authorisations
    ADD CONSTRAINT platform_authorisations_actor_id_fkey FOREIGN KEY (actor_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY platform_authorisations
    ADD CONSTRAINT platform_authorisations_connection_id_fkey FOREIGN KEY (connection_id) REFERENCES platform_connections(id) ON DELETE CASCADE;

ALTER TABLE ONLY platform_authorisations
    ADD CONSTRAINT platform_authorisations_management_credential_id_fkey FOREIGN KEY (management_credential_id) REFERENCES management_credentials(id)
        ON DELETE CASCADE;

ALTER TABLE ONLY platform_authorisations
    ADD CONSTRAINT platform_authorisations_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY platform_connections
    ADD CONSTRAINT platform_connections_client_id_fkey FOREIGN KEY (client_id) REFERENCES oidc_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY platform_connections
    ADD CONSTRAINT platform_connections_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE ONLY platform_connections
    ADD CONSTRAINT platform_connections_created_by_machine_fkey FOREIGN KEY (created_by_machine) REFERENCES management_credentials(id) ON DELETE SET NULL;

ALTER TABLE ONLY recovery_codes
    ADD CONSTRAINT recovery_codes_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE ONLY sessions
    ADD CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

-- 写入内置策略及支持发送安全通知的事件目录
INSERT INTO oidc_device_policy VALUES
	(1, false, 1);

INSERT INTO oidc_metadata_policy VALUES
	(1, false, 1);

INSERT INTO security_notice_events VALUES
	('auth.password_reset'),
	('account.password_change'),
	('account.contact_change'),
	('account.totp_enable'),
	('account.totp_disable'),
	('account.passkey_add'),
	('account.passkey_delete'),
	('account.recovery_regenerated'),
	('admin.user_password_reset'),
	('admin.user_contact_updated'),
	('admin.user_disabled'),
	('admin.user_enabled'),
	('admin.grant'),
	('admin.revoke'),
	('admin.user_temporary_password_set'),
	('admin.user_temporary_password_revoked'),
	('admin.user_totp_paused'),
	('admin.user_totp_resumed'),
	('auth.mfa_locked'),
	('auth.reauthentication_locked'),
	('admin.user_totp_removed'),
	('admin.user_passkey_removed'),
	('admin.user_recovery_removed'),
	('auth.recovery_code_used');
