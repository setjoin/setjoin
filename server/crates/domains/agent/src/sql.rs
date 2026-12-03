//! Static typed SQL contract catalog for `setjoin-agent` (#719, ARCH-039).
use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type};

pub const AGENT_FEATURE_ENABLED: SqlContract = SqlContract {
    id: "agent.feature_enabled",
    domain: "agent",
    sql: "SELECT COALESCE((SELECT enabled FROM public.feature_toggles WHERE key = 'feature.agent_access'), FALSE)",
    params: &[],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const AGENT_ORG_POLICY: SqlContract = SqlContract {
    id: "agent.org_policy",
    domain: "agent",
    sql: "SELECT max_scopes, grant_default_ttl_seconds, grant_max_ttl_seconds, grant_idle_ttl_seconds, pending_action_default_ttl_seconds, pending_action_max_ttl_seconds FROM public.agent_org_policies WHERE id = 1",
    params: &[],
    columns: &[
        ColumnSpec::named("max_scopes", Type::TEXT_ARRAY),
        ColumnSpec::named("grant_default_ttl_seconds", Type::INT4),
        ColumnSpec::named("grant_max_ttl_seconds", Type::INT4),
        ColumnSpec::named("grant_idle_ttl_seconds", Type::INT4),
        ColumnSpec::named("pending_action_default_ttl_seconds", Type::INT4),
        ColumnSpec::named("pending_action_max_ttl_seconds", Type::INT4),
    ],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const LIST_GRANTS: SqlContract = SqlContract {
    id: "agent.list_grants",
    domain: "agent",
    sql: "SELECT id::text, name, client_id, token_kind, token_prefix, scopes, allow_delegated_mailboxes, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), to_char(last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), revoked_reason FROM public.agent_grants WHERE user_id = $1 ORDER BY created_at DESC",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("client_id", Type::TEXT),
        ColumnSpec::named("token_kind", Type::TEXT),
        ColumnSpec::named("token_prefix", Type::TEXT),
        ColumnSpec::named("scopes", Type::TEXT_ARRAY),
        ColumnSpec::named("allow_delegated_mailboxes", Type::BOOL),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("revoked_reason", Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const GET_GRANT: SqlContract = SqlContract {
    id: "agent.get_grant",
    domain: "agent",
    sql: "SELECT id::text, name, client_id, token_kind, token_prefix, scopes, allow_delegated_mailboxes, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), to_char(last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), revoked_reason FROM public.agent_grants WHERE user_id = $1 AND id = $2::text::uuid",
    params: &[Type::INT8, Type::TEXT],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("client_id", Type::TEXT),
        ColumnSpec::named("token_kind", Type::TEXT),
        ColumnSpec::named("token_prefix", Type::TEXT),
        ColumnSpec::named("scopes", Type::TEXT_ARRAY),
        ColumnSpec::named("allow_delegated_mailboxes", Type::BOOL),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("revoked_reason", Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CREATE_GRANT: SqlContract = SqlContract {
    id: "agent.create_grant",
    domain: "agent",
    sql: "SELECT public.agent_grant_create($1, $2::text::jsonb, $3, $4, $5::text[], $6, $7, $8, $9, $10::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::BOOL,
        Type::INT4,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WIDEN_GRANT: SqlContract = SqlContract {
    id: "agent.widen_grant",
    domain: "agent",
    sql: "SELECT public.agent_grant_widen($1, $2::text::jsonb, $3, $4::text::uuid, $5, $6::text[], $7, $8::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::BOOL,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const REVOKE_GRANT: SqlContract = SqlContract {
    id: "agent.revoke_grant",
    domain: "agent",
    sql: "SELECT public.agent_grant_revoke($1, $2::text::uuid, $3, $4::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const LIST_AUDIT: SqlContract = SqlContract {
    id: "agent.list_audit",
    domain: "agent",
    sql: "SELECT id, to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), agent_grant_id::text, client_id, surface, tool_or_action, target_type, target_ids, outcome, confirmation_id::text FROM public.agent_audit_log WHERE user_id = $1 ORDER BY occurred_at DESC, id DESC LIMIT $2",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("client_id", Type::TEXT),
        ColumnSpec::named("surface", Type::TEXT),
        ColumnSpec::named("tool_or_action", Type::TEXT),
        ColumnSpec::named("target_type", Type::TEXT),
        ColumnSpec::named("target_ids", Type::TEXT_ARRAY),
        ColumnSpec::named("outcome", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const RECORD_AUDIT: SqlContract = SqlContract {
    id: "agent.record_audit",
    domain: "agent",
    sql: "SELECT public.agent_audit_record($1, $2::text::uuid, $3, $4, $5, $6, $7::text[], $8, $9::text::uuid, $10::text::jsonb, $11::text::inet)",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const AGENT_OAUTH_POLICY: SqlContract = SqlContract {
    id: "agent.oauth_policy",
    domain: "agent",
    sql: "SELECT max_scopes, allowed_client_ids, cimd_enabled, cimd_allowed_domains, grant_default_ttl_seconds, grant_idle_ttl_seconds FROM public.agent_org_policies WHERE id = 1",
    params: &[],
    columns: &[
        ColumnSpec::named("max_scopes", Type::TEXT_ARRAY),
        ColumnSpec::named("allowed_client_ids", Type::TEXT_ARRAY),
        ColumnSpec::named("cimd_enabled", Type::BOOL),
        ColumnSpec::named("cimd_allowed_domains", Type::TEXT_ARRAY),
        ColumnSpec::named("grant_default_ttl_seconds", Type::INT4),
        ColumnSpec::named("grant_idle_ttl_seconds", Type::INT4),
    ],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const LOOKUP_OAUTH_CLIENT: SqlContract = SqlContract {
    id: "agent.lookup_oauth_client",
    domain: "agent",
    sql: "SELECT client_id, client_name, source_kind, redirect_uris, allowed_scopes, (revoked_at IS NOT NULL) AS revoked, (expires_at IS NOT NULL AND expires_at <= now()) AS stale FROM public.agent_oauth_clients WHERE client_id = $1",
    params: &[Type::TEXT],
    columns: &[
        ColumnSpec::named("client_id", Type::TEXT),
        ColumnSpec::named("client_name", Type::TEXT),
        ColumnSpec::named("source_kind", Type::TEXT),
        ColumnSpec::named("redirect_uris", Type::TEXT_ARRAY),
        ColumnSpec::named("allowed_scopes", Type::TEXT_ARRAY),
        ColumnSpec::named("revoked", Type::BOOL),
        ColumnSpec::named("stale", Type::BOOL),
    ],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const UPSERT_CIMD_CLIENT: SqlContract = SqlContract {
    id: "agent.upsert_cimd_client",
    domain: "agent",
    sql: "SELECT public.agent_oauth_cimd_cache_upsert($1, $2, $3::text[], $4::text[], $5::text::jsonb, $6)::text",
    params: &[
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::INT4,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const OAUTH_AUTHORIZE_ISSUE: SqlContract = SqlContract {
    id: "agent.oauth_authorize_issue",
    domain: "agent",
    sql: "SELECT public.agent_oauth_authorize_issue($1, $2, $3, $4, $5, $6, $7, $8, $9::text[], $10, $11, $12, $13::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::BOOL,
        Type::TEXT,
        Type::INT4,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const OAUTH_CODE_EXCHANGE: SqlContract = SqlContract {
    id: "agent.oauth_code_exchange",
    domain: "agent",
    sql: "SELECT public.agent_oauth_code_exchange($1, $2, $3, $4, $5, $6, $7, $8, $9::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const OAUTH_REFRESH_ROTATE: SqlContract = SqlContract {
    id: "agent.oauth_refresh_rotate",
    domain: "agent",
    sql: "SELECT public.agent_oauth_refresh_rotate($1, $2, $3, $4, $5, $6::text[], $7::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SQL_CONTRACTS: &[SqlContract] = &[
    AGENT_FEATURE_ENABLED,
    AGENT_ORG_POLICY,
    LIST_GRANTS,
    GET_GRANT,
    CREATE_GRANT,
    WIDEN_GRANT,
    REVOKE_GRANT,
    LIST_AUDIT,
    RECORD_AUDIT,
    AGENT_OAUTH_POLICY,
    LOOKUP_OAUTH_CLIENT,
    UPSERT_CIMD_CLIENT,
    OAUTH_AUTHORIZE_ISSUE,
    OAUTH_CODE_EXCHANGE,
    OAUTH_REFRESH_ROTATE,
];
