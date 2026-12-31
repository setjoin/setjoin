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
    sql: "SELECT public.agent_oauth_authorize_issue($1, $2, $3, $4, $5, $6, $7, $8, $9::text[], $10, $11, $12, $13::text::inet, $14::text::jsonb, $15)::text",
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
        Type::TEXT,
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

pub const MAIL_SEARCH: SqlContract = SqlContract {
    id: "agent.mail_search",
    domain: "agent",
    sql: "SELECT m.id::text AS id, m.thread_id, m.mailbox_id, COALESCE(m.subject, '') AS subject, m.from_addr, m.from_name, m.to_addrs::text AS to_addrs, to_char(m.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS received_at, m.is_read, m.is_flagged, m.is_draft, m.has_attachments, m.size_bytes, m.crypto_type, COALESCE(ARRAY(SELECT t.name FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND t.mailbox_id = $1 ORDER BY t.name), '{}'::text[]) AS tags FROM public.messages m WHERE m.mailbox_id = $1 AND NOT m.is_deleted AND NOT EXISTS (SELECT 1 FROM public.message_tags mt_excl JOIN public.tags t_excl ON t_excl.id = mt_excl.tag_id WHERE mt_excl.message_id = m.id AND mt_excl.received_at = m.received_at AND t_excl.mailbox_id = $1 AND ((t_excl.exclusive_group = 'location' AND t_excl.name = 'Spam') OR t_excl.exclusive_group = 'quarantine' OR t_excl.name = 'Quarantined')) AND ($2::text IS NULL OR m.body_tsv @@ websearch_to_tsquery('simple', lower($2)) OR m.subject_tsv @@ websearch_to_tsquery('simple', lower($2)) OR m.from_tsv @@ websearch_to_tsquery('simple', lower($2)) OR strpos(lower(COALESCE(m.subject, '')), lower($2)) > 0 OR strpos(lower(m.from_addr), lower($2)) > 0) AND ($3::text IS NULL OR strpos(lower(m.from_addr), lower($3)) > 0 OR strpos(lower(COALESCE(m.from_name, '')), lower($3)) > 0) AND ($4::text IS NULL OR strpos(lower(COALESCE(m.subject, '')), lower($4)) > 0) AND ($5::text IS NULL OR (lower($5) = 'archive' AND NOT EXISTS (SELECT 1 FROM public.message_tags mt_loc JOIN public.tags t_loc ON t_loc.id = mt_loc.tag_id WHERE mt_loc.message_id = m.id AND mt_loc.received_at = m.received_at AND t_loc.mailbox_id = $1 AND t_loc.exclusive_group = 'location')) OR (lower($5) <> 'archive' AND EXISTS (SELECT 1 FROM public.message_tags mt_f JOIN public.tags t_f ON t_f.id = mt_f.tag_id WHERE mt_f.message_id = m.id AND mt_f.received_at = m.received_at AND t_f.mailbox_id = $1 AND (lower(t_f.name) = lower($5) OR t_f.id::text = $5) AND (t_f.exclusive_group IS DISTINCT FROM 'location' OR NOT EXISTS (SELECT 1 FROM public.message_tags mt_sn JOIN public.tags t_sn ON t_sn.id = mt_sn.tag_id WHERE mt_sn.message_id = m.id AND mt_sn.received_at = m.received_at AND t_sn.mailbox_id = $1 AND t_sn.exclusive_group = 'snooze'))))) AND ($6::bool IS NOT TRUE OR m.is_read = FALSE) AND ($7::bool IS NULL OR m.has_attachments = $7) AND ($8::text IS NULL OR m.received_at >= $8::text::timestamptz) AND ($9::text IS NULL OR m.received_at <= $9::text::timestamptz) ORDER BY m.pinned_at IS NOT NULL DESC, m.received_at DESC, m.id DESC LIMIT $10 OFFSET $11",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::BOOL,
        Type::BOOL,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::INT4,
    ],
    columns: &[
        ColumnSpec::named("id", Type::TEXT),
        ColumnSpec::named("thread_id", Type::TEXT),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::named("subject", Type::TEXT),
        ColumnSpec::named("from_addr", Type::TEXT),
        ColumnSpec::named("from_name", Type::TEXT),
        ColumnSpec::named("to_addrs", Type::TEXT),
        ColumnSpec::named("received_at", Type::TEXT),
        ColumnSpec::named("is_read", Type::BOOL),
        ColumnSpec::named("is_flagged", Type::BOOL),
        ColumnSpec::named("is_draft", Type::BOOL),
        ColumnSpec::named("has_attachments", Type::BOOL),
        ColumnSpec::named("size_bytes", Type::INT8),
        ColumnSpec::named("crypto_type", Type::TEXT),
        ColumnSpec::named("tags", Type::TEXT_ARRAY),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAIL_GET_THREAD_MESSAGES: SqlContract = SqlContract {
    id: "agent.mail_get_thread_messages",
    domain: "agent",
    sql: "SELECT m.id, m.thread_id, m.mailbox_id, COALESCE(m.subject, '') AS subject, m.from_addr, m.from_name, m.to_addrs::text AS to_addrs, m.cc_addrs::text AS cc_addrs, to_char(m.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS received_at, m.is_read, m.is_flagged, m.is_draft, m.crypto_type, m.body_text, m.body_html FROM public.messages m WHERE m.mailbox_id = $1 AND m.thread_id = $2 AND NOT m.is_deleted AND NOT EXISTS (SELECT 1 FROM public.message_tags mt_excl JOIN public.tags t_excl ON t_excl.id = mt_excl.tag_id WHERE mt_excl.message_id = m.id AND mt_excl.received_at = m.received_at AND t_excl.mailbox_id = $1 AND ((t_excl.exclusive_group = 'location' AND t_excl.name = 'Spam') OR t_excl.exclusive_group = 'quarantine' OR t_excl.name = 'Quarantined')) ORDER BY m.received_at ASC, m.id ASC LIMIT 26",
    params: &[Type::INT8, Type::TEXT],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::named("thread_id", Type::TEXT),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::named("subject", Type::TEXT),
        ColumnSpec::named("from_addr", Type::TEXT),
        ColumnSpec::named("from_name", Type::TEXT),
        ColumnSpec::named("to_addrs", Type::TEXT),
        ColumnSpec::named("cc_addrs", Type::TEXT),
        ColumnSpec::named("received_at", Type::TEXT),
        ColumnSpec::named("is_read", Type::BOOL),
        ColumnSpec::named("is_flagged", Type::BOOL),
        ColumnSpec::named("is_draft", Type::BOOL),
        ColumnSpec::named("crypto_type", Type::TEXT),
        ColumnSpec::named("body_text", Type::TEXT),
        ColumnSpec::named("body_html", Type::TEXT),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAIL_GET_THREAD_ATTACHMENTS: SqlContract = SqlContract {
    id: "agent.mail_get_thread_attachments",
    domain: "agent",
    sql: "SELECT ma.message_id, ma.filename, ma.content_type, ma.disposition, ma.size_bytes FROM public.message_attachments ma JOIN public.messages m ON m.id = ma.message_id AND m.received_at = ma.received_at WHERE m.mailbox_id = $1 AND ma.message_id = ANY($2::bigint[]) ORDER BY ma.id ASC",
    params: &[Type::INT8, Type::INT8_ARRAY],
    columns: &[
        ColumnSpec::named("message_id", Type::INT8),
        ColumnSpec::named("filename", Type::TEXT),
        ColumnSpec::named("content_type", Type::TEXT),
        ColumnSpec::named("disposition", Type::TEXT),
        ColumnSpec::named("size_bytes", Type::INT8),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_LIST_OWNED: SqlContract = SqlContract {
    id: "agent.calendar_list_owned",
    domain: "agent",
    sql: "SELECT id::text AS id, name, description, timezone, is_default, is_shared FROM public.calendars WHERE mailbox_id = $1 AND ($2::bigint IS NULL OR id = $2) ORDER BY is_default DESC, name ASC, id ASC LIMIT 26",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::TEXT),
        ColumnSpec::named("name", Type::TEXT),
        ColumnSpec::named("description", Type::TEXT),
        ColumnSpec::named("timezone", Type::TEXT),
        ColumnSpec::named("is_default", Type::BOOL),
        ColumnSpec::named("is_shared", Type::BOOL),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_LIST_EVENTS_OWNED: SqlContract = SqlContract {
    id: "agent.calendar_list_events_owned",
    domain: "agent",
    sql: "SELECT ce.id::text AS id, ce.calendar_id::text AS calendar_id, ce.uid, ce.title, to_char(ce.start_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS start_at, to_char(ce.end_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS end_at, ce.all_day, COALESCE(ce.timezone, c.timezone) AS timezone, ce.status, ce.transp, ce.classification, ce.is_meeting FROM public.calendar_events ce JOIN public.calendars c ON c.id = ce.calendar_id WHERE c.mailbox_id = $1 AND ($2::bigint IS NULL OR ce.calendar_id = $2) AND ($3::text IS NULL OR ce.end_at > $3::text::timestamptz) AND ($4::text IS NULL OR ce.start_at < $4::text::timestamptz) AND ($5::text IS NULL OR strpos(lower(ce.title), lower($5)) > 0 OR strpos(lower(COALESCE(ce.description, '')), lower($5)) > 0) ORDER BY ce.start_at ASC NULLS LAST, ce.id ASC LIMIT $6 OFFSET $7",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::INT4,
    ],
    columns: &[
        ColumnSpec::named("id", Type::TEXT),
        ColumnSpec::named("calendar_id", Type::TEXT),
        ColumnSpec::named("uid", Type::TEXT),
        ColumnSpec::named("title", Type::TEXT),
        ColumnSpec::named("start_at", Type::TEXT),
        ColumnSpec::named("end_at", Type::TEXT),
        ColumnSpec::named("all_day", Type::BOOL),
        ColumnSpec::named("timezone", Type::TEXT),
        ColumnSpec::named("status", Type::TEXT),
        ColumnSpec::named("transp", Type::TEXT),
        ColumnSpec::named("classification", Type::TEXT),
        ColumnSpec::named("is_meeting", Type::BOOL),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_LIST_SHARED: SqlContract = SqlContract {
    id: "agent.calendar_list_shared",
    domain: "agent",
    sql: "SELECT public.jmap_calendar_get_shared($1, $2)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_LIST_EVENTS_SHARED: SqlContract = SqlContract {
    id: "agent.calendar_list_events_shared",
    domain: "agent",
    sql: "SELECT public.jmap_calendar_event_get_shared($1, $2, $3::text::timestamptz, $4::text::timestamptz)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_SHARED_OWNER: SqlContract = SqlContract {
    id: "agent.calendar_shared_owner",
    domain: "agent",
    sql: "SELECT public.agent_calendar_shared_owner($1, $2)",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_GET_EVENT: SqlContract = SqlContract {
    id: "agent.calendar_get_event",
    domain: "agent",
    sql: "SELECT public.agent_calendar_event_read($1, $2, $3)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const RESOLVE_IDENTITY: SqlContract = SqlContract {
    id: "agent.resolve_identity",
    domain: "agent",
    sql: "SELECT user_id, primary_mailbox, domain_id FROM public.resolve_identity($1)",
    params: &[Type::TEXT],
    columns: &[
        ColumnSpec::named("user_id", Type::INT8),
        ColumnSpec::named("primary_mailbox", Type::INT8),
        ColumnSpec::named("domain_id", Type::INT8),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_FREE_BUSY_USERS: SqlContract = SqlContract {
    id: "agent.calendar_free_busy_users",
    domain: "agent",
    sql: "SELECT public.calendar_free_busy($1, $2::bigint[], $3::text::timestamptz, $4::text::timestamptz)::text",
    params: &[Type::INT8, Type::INT8_ARRAY, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_FREE_BUSY_CALENDARS: SqlContract = SqlContract {
    id: "agent.calendar_free_busy_calendars",
    domain: "agent",
    sql: "SELECT public.calendar_free_busy_multi($1, $2::bigint[], $3::text::timestamptz, $4::text::timestamptz)::text",
    params: &[Type::INT8, Type::INT8_ARRAY, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DRIVE_SEARCH: SqlContract = SqlContract {
    id: "agent.drive_search",
    domain: "agent",
    sql: "SELECT public.agent_drive_search($1, $2, $3, $4, $5)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DRIVE_READ_META: SqlContract = SqlContract {
    id: "agent.drive_read_meta",
    domain: "agent",
    sql: "SELECT public.agent_drive_read_meta($1, $2, $3)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DRIVE_AUDIT_VIEW: SqlContract = SqlContract {
    id: "agent.drive_audit_view",
    domain: "agent",
    sql: "SELECT public.drive_access_audit_view($1, $2, $3)",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::VOID)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CHAT_LIST_CHANNELS: SqlContract = SqlContract {
    id: "agent.chat_list_channels",
    domain: "agent",
    sql: "SELECT public.agent_chat_list_channels($1, $2, $3, $4)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CHAT_READ_MESSAGES: SqlContract = SqlContract {
    id: "agent.chat_read_messages",
    domain: "agent",
    sql: "SELECT public.agent_chat_read_messages($1, $2, $3, $4, $5)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::INT4, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAIL_UPSERT_DRAFT: SqlContract = SqlContract {
    id: "agent.mail_upsert_draft",
    domain: "agent",
    sql: "SELECT public.agent_mail_upsert_draft($1, $2, $3, $4::text::jsonb)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAIL_ORGANIZE: SqlContract = SqlContract {
    id: "agent.mail_organize",
    domain: "agent",
    sql: "SELECT public.agent_mail_organize($1, $2, $3::bigint[], $4::text::jsonb)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CALENDAR_PROPOSE_MUTATE: SqlContract = SqlContract {
    id: "agent.calendar_propose_mutate",
    domain: "agent",
    sql: "SELECT public.agent_calendar_propose_mutate($1, $2, $3, $4, $5, $6::text::jsonb)::text",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DRIVE_WRITE_PREFLIGHT: SqlContract = SqlContract {
    id: "agent.drive_write_preflight",
    domain: "agent",
    sql: "SELECT public.agent_drive_write_preflight($1, $2, $3, $4)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DRIVE_WRITE_DRAFT: SqlContract = SqlContract {
    id: "agent.drive_write_draft",
    domain: "agent",
    sql: "SELECT public.agent_drive_write_draft($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)::text",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_STAGE: SqlContract = SqlContract {
    id: "agent.pending_action_stage",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_stage($1, $2::text::uuid, $3, $4, $5, $6, $7::text::jsonb, $8, $9, $10, NULLIF($11, '')::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_GET: SqlContract = SqlContract {
    id: "agent.pending_action_get",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_get($1, $2::text::uuid)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

/// Admission needs only the immutable scope and current status. The reducer
/// still performs the single-use claim and repeats the live grant checks.
pub const PENDING_ACTION_DECISION_INPUT: SqlContract = SqlContract {
    id: "agent.pending_action_decision_input",
    domain: "agent",
    sql: "SELECT agent_grant_id::text, required_scope, tool_name, target_mailbox_id, CASE WHEN status = 'pending' AND expires_at <= now() THEN 'expired' ELSE status END FROM public.agent_pending_actions WHERE user_id = $1 AND id = $2::text::uuid",
    params: &[Type::INT8, Type::TEXT],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("required_scope", Type::TEXT),
        ColumnSpec::named("tool_name", Type::TEXT),
        ColumnSpec::named("target_mailbox_id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_REJECT: SqlContract = SqlContract {
    id: "agent.pending_action_reject",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_reject($1, $2::text::uuid, $3, NULLIF($4, '')::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_EXECUTION_POLICY: SqlContract = SqlContract {
    id: "agent.pending_action_execution_policy",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_execution_policy($1, $2::text::uuid, $3::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_EXECUTION_POLICY_MAILBOX: SqlContract = SqlContract {
    id: "agent.pending_action_execution_policy_mailbox",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_execution_policy($1, $2::text::uuid, $3::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_EXECUTION_POLICY_WORKER: SqlContract = SqlContract {
    id: "agent.pending_action_execution_policy_worker",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_execution_policy($1, $2::text::uuid, $3::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_CLAIM_AND_EXECUTE: SqlContract = SqlContract {
    id: "agent.pending_action_claim_and_execute",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_claim_and_execute($1, $2::text::uuid, NULLIF($3, '')::inet, $4::text::jsonb, $5::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_CLAIM_AND_EXECUTE_MAILBOX: SqlContract = SqlContract {
    id: "agent.pending_action_claim_and_execute_mailbox",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_claim_and_execute($1, $2::text::uuid, NULLIF($3, '')::inet, $4::text::jsonb, $5::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PENDING_ACTION_CLAIM_AND_EXECUTE_WORKER: SqlContract = SqlContract {
    id: "agent.pending_action_claim_and_execute_worker",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_claim_and_execute($1, $2::text::uuid, NULLIF($3, '')::inet, $4::text::jsonb, $5::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAIL_DRAFT_SNAPSHOT: SqlContract = SqlContract {
    id: "agent.mail_draft_snapshot",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_draft_snapshot($1, $2, $3)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAIL_TRASH_PRECHECK: SqlContract = SqlContract {
    id: "agent.mail_trash_precheck",
    domain: "agent",
    sql: "SELECT public.agent_pending_action_trash_precheck($1, $2, $3::bigint[])::text",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DRIVE_SHARE_PRECHECK: SqlContract = SqlContract {
    id: "agent.drive_share_precheck",
    domain: "agent",
    sql: "SELECT public.agent_drive_share_precheck($1, $2, $3, $4, $5, $6)::text",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::INT8,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DRIVE_DELETE_PRECHECK: SqlContract = SqlContract {
    id: "agent.drive_delete_precheck",
    domain: "agent",
    sql: "SELECT public.agent_drive_delete_precheck($1, $2, $3)::text",
    params: &[Type::INT8, Type::INT8, Type::BOOL],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const CHAT_POST_PRECHECK: SqlContract = SqlContract {
    id: "agent.chat_post_precheck",
    domain: "agent",
    sql: "SELECT public.agent_chat_post_precheck($1, $2, $3, $4, $5, $6)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const COUNT_OPEN_PENDING_ACTIONS: SqlContract = SqlContract {
    id: "agent.count_open_pending_actions",
    domain: "agent",
    sql: "SELECT count(*)::int4 FROM public.agent_pending_actions WHERE user_id = $1 AND status = 'pending' AND expires_at > now()",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::INT4)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const LIST_PENDING_ACTIONS: SqlContract = SqlContract {
    id: "agent.list_pending_actions",
    domain: "agent",
    sql: "SELECT a.id::text, a.agent_grant_id::text, COALESCE(ag.name, ''), (ag.id IS NULL OR ag.revoked_at IS NOT NULL OR ag.expires_at <= now() OR NOT (a.required_scope = ANY(COALESCE(ag.scopes, '{}'::text[])))), a.client_id, a.tool_name, a.required_scope, a.summary, CASE WHEN a.status = 'pending' AND a.expires_at <= now() THEN 'expired' ELSE a.status END, a.payload::text, a.payload_sha256, to_char(a.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), to_char(a.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'), CASE WHEN a.decided_at IS NULL THEN NULL ELSE to_char(a.decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') END, a.result_summary::text, a.error_detail FROM public.agent_pending_actions a LEFT JOIN public.agent_grants ag ON ag.id = a.agent_grant_id AND ag.user_id = a.user_id WHERE a.user_id = $1 AND ($2::text = '' OR CASE WHEN a.status = 'pending' AND a.expires_at <= now() THEN 'expired' ELSE a.status END = $2::text) ORDER BY CASE WHEN a.status = 'pending' AND a.expires_at > now() THEN 0 ELSE 1 END, a.created_at DESC LIMIT $3",
    params: &[Type::INT8, Type::TEXT, Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::BOOL),
        ColumnSpec::named("client_id", Type::TEXT),
        ColumnSpec::named("tool_name", Type::TEXT),
        ColumnSpec::named("required_scope", Type::TEXT),
        ColumnSpec::named("summary", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("payload_sha256", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("error_detail", Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_OVERVIEW_GET: SqlContract = SqlContract {
    id: "agent.admin_overview_get",
    domain: "agent",
    sql: "SELECT public.agent_admin_overview_get()::text",
    params: &[],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_FEATURE_SET: SqlContract = SqlContract {
    id: "agent.admin_feature_set",
    domain: "agent",
    sql: "SELECT public.agent_admin_feature_set($1, $2, $3, $4::text::inet)::text",
    params: &[Type::INT8, Type::BOOL, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_POLICY_SET: SqlContract = SqlContract {
    id: "agent.admin_policy_set",
    domain: "agent",
    sql: "SELECT public.agent_admin_policy_set($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT_ARRAY,
        Type::TEXT_ARRAY,
        Type::BOOL,
        Type::TEXT_ARRAY,
        Type::INT4,
        Type::INT4,
        Type::INT4,
        Type::INT4,
        Type::INT4,
        Type::INT4,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_OAUTH_CLIENT_UPSERT: SqlContract = SqlContract {
    id: "agent.admin_oauth_client_upsert",
    domain: "agent",
    sql: "SELECT public.agent_admin_oauth_client_upsert($1, $2, $3, $4, $5, $6, $7::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_OAUTH_CLIENT_REVOKE: SqlContract = SqlContract {
    id: "agent.admin_oauth_client_revoke",
    domain: "agent",
    sql: "SELECT public.agent_admin_oauth_client_revoke($1, $2, $3, $4, $5::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::BOOL, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_GRANTS_LIST: SqlContract = SqlContract {
    id: "agent.admin_grants_list",
    domain: "agent",
    sql: "SELECT public.agent_admin_grants_list($1, $2, $3, $4, $5, $6, $7)::text",
    params: &[
        Type::INT8,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
        Type::INT4,
        Type::INT4,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_GRANT_REVOKE: SqlContract = SqlContract {
    id: "agent.admin_grant_revoke",
    domain: "agent",
    sql: "SELECT public.agent_admin_grant_revoke($1, $2, $3::text::uuid, $4, $5::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::ReducerWritesCoreAudit,
};

pub const ADMIN_AUDIT_QUERY: SqlContract = SqlContract {
    id: "agent.admin_audit_query",
    domain: "agent",
    sql: "SELECT public.agent_admin_audit_query($1, $2, $3, $4::text::uuid, $5, $6, $7, $8::text::timestamptz, $9::text::timestamptz, $10, $11, $12)::text",
    params: &[
        Type::INT8,
        Type::TEXT_ARRAY,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::INT4,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminRead,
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
    MAIL_SEARCH,
    MAIL_GET_THREAD_MESSAGES,
    MAIL_GET_THREAD_ATTACHMENTS,
    CALENDAR_LIST_OWNED,
    CALENDAR_LIST_EVENTS_OWNED,
    CALENDAR_LIST_SHARED,
    CALENDAR_LIST_EVENTS_SHARED,
    CALENDAR_SHARED_OWNER,
    CALENDAR_GET_EVENT,
    RESOLVE_IDENTITY,
    CALENDAR_FREE_BUSY_USERS,
    CALENDAR_FREE_BUSY_CALENDARS,
    DRIVE_SEARCH,
    DRIVE_READ_META,
    DRIVE_AUDIT_VIEW,
    CHAT_LIST_CHANNELS,
    CHAT_READ_MESSAGES,
    MAIL_UPSERT_DRAFT,
    MAIL_ORGANIZE,
    CALENDAR_PROPOSE_MUTATE,
    DRIVE_WRITE_PREFLIGHT,
    DRIVE_WRITE_DRAFT,
    PENDING_ACTION_STAGE,
    PENDING_ACTION_GET,
    PENDING_ACTION_DECISION_INPUT,
    PENDING_ACTION_REJECT,
    PENDING_ACTION_EXECUTION_POLICY,
    PENDING_ACTION_EXECUTION_POLICY_MAILBOX,
    PENDING_ACTION_EXECUTION_POLICY_WORKER,
    PENDING_ACTION_CLAIM_AND_EXECUTE,
    PENDING_ACTION_CLAIM_AND_EXECUTE_MAILBOX,
    PENDING_ACTION_CLAIM_AND_EXECUTE_WORKER,
    MAIL_DRAFT_SNAPSHOT,
    MAIL_TRASH_PRECHECK,
    DRIVE_SHARE_PRECHECK,
    DRIVE_DELETE_PRECHECK,
    CHAT_POST_PRECHECK,
    COUNT_OPEN_PENDING_ACTIONS,
    LIST_PENDING_ACTIONS,
    ADMIN_OVERVIEW_GET,
    ADMIN_FEATURE_SET,
    ADMIN_POLICY_SET,
    ADMIN_OAUTH_CLIENT_UPSERT,
    ADMIN_OAUTH_CLIENT_REVOKE,
    ADMIN_GRANTS_LIST,
    ADMIN_GRANT_REVOKE,
    ADMIN_AUDIT_QUERY,
];
