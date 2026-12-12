//! Static typed SQL contract catalog for `setjoin-jmap` (Wave 1.8c, #546c).
use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type};

macro_rules! email_list_sql {
    ($direction:literal) => {
        concat!(
            "SELECT s.state, \
               (SELECT count(*) FROM messages m WHERE ",
            email_list_sql!(@where),
            ")::int8, \
               ARRAY(SELECT m.id FROM messages m WHERE ",
            email_list_sql!(@where),
            " ORDER BY m.pinned_at IS NOT NULL DESC, m.received_at ",
            $direction,
            ", m.id ",
            $direction,
            " LIMIT $6 OFFSET $5) \
             FROM (SELECT jmap_email_state::int8 AS state FROM mailboxes WHERE id = $1) s"
        )
    };
    (@where) => {
        "m.mailbox_id = $1 AND NOT m.is_deleted \
         AND EXISTS (SELECT 1 FROM message_tags mt \
                      WHERE mt.message_id = m.id AND mt.received_at = m.received_at AND mt.tag_id = $2) \
         AND (NOT EXISTS (SELECT 1 FROM tags t \
                           WHERE t.id = $2 AND t.mailbox_id = $1 AND t.exclusive_group = 'location') \
              OR NOT EXISTS (SELECT 1 FROM message_tags ms JOIN tags ts ON ts.id = ms.tag_id \
                              WHERE ms.message_id = m.id AND ms.received_at = m.received_at \
                                AND ts.mailbox_id = $1 AND ts.exclusive_group = 'snooze')) \
         AND ($3::text IS NULL OR ($3 = 'other') = EXISTS ( \
               SELECT 1 FROM message_tags mo JOIN tags o ON o.id = mo.tag_id \
                WHERE mo.message_id = m.id AND mo.received_at = m.received_at \
                  AND o.mailbox_id = $1 AND o.name = 'Other')) \
         AND ($4::bool IS NULL OR m.is_read = $4)"
    };
}

// ---- blob.rs ----

pub const BLOB_OWNED: SqlContract = SqlContract {
    id: "jmap.blob_owned",
    domain: "jmap",
    sql: "SELECT DISTINCT b.sha256,b.size_bytes,b.content_type FROM blobs b \
          JOIN message_attachments ma ON ma.blob_sha256=b.sha256 \
          JOIN messages m ON m.id=ma.message_id \
          JOIN mailboxes mb ON mb.id=m.mailbox_id \
          WHERE b.sha256=ANY($1) AND mb.user_id=$2",
    params: &[Type::TEXT_ARRAY, Type::INT8],
    columns: &[
        ColumnSpec::named("sha256", Type::TEXT),
        ColumnSpec::named("size_bytes", Type::INT8),
        ColumnSpec::named("content_type", Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- email_batch.rs ----

pub const EMAIL_RECOVER: SqlContract = SqlContract {
    id: "jmap.email_recover",
    domain: "jmap",
    sql: "WITH audit AS ( \
            INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details) \
            VALUES ($1, $2, 'email_recover', NULL, jsonb_build_object('operation', $3::text)) RETURNING 1) \
          SELECT r::text FROM jmap_email_recover($1, $4::bigint[]) AS r, audit",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_PURGE: SqlContract = SqlContract {
    id: "jmap.email_purge",
    domain: "jmap",
    sql: "WITH audit AS ( \
            INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details) \
            VALUES ($1, $2, 'email_purge', NULL, jsonb_build_object('operation', $3::text)) RETURNING 1) \
          SELECT r::text FROM jmap_email_purge($1, $4::bigint[]) AS r, audit",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_NUDGE_DISMISS: SqlContract = SqlContract {
    id: "jmap.email_nudge_dismiss",
    domain: "jmap",
    sql: "SELECT nudge_dismiss($1, $2::text)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_DELETED_QUERY: SqlContract = SqlContract {
    id: "jmap.email_deleted_query",
    domain: "jmap",
    sql: "SELECT jmap_email_query_deleted($1, $2, $3)::text",
    params: &[Type::INT8, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_BUNDLES: SqlContract = SqlContract {
    id: "jmap.email_bundles",
    domain: "jmap",
    sql: "SELECT newsletter_bundles_list($1, $2, $3)::text",
    params: &[Type::INT8, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_NUDGES: SqlContract = SqlContract {
    id: "jmap.email_nudges",
    domain: "jmap",
    sql: "SELECT stale_thread_nudges_list($1, $2, $3)::text",
    params: &[Type::INT8, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- email_changes.rs ----

pub const EMAIL_CHANGES: SqlContract = SqlContract {
    id: "jmap.email_changes",
    domain: "jmap",
    sql: "SELECT jmap_email_changes($1, $2, $3)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- email_get.rs ----

pub const EMAIL_GET: SqlContract = SqlContract {
    id: "jmap.email_get",
    domain: "jmap",
    sql: "WITH r AS MATERIALIZED (SELECT jmap_email_get($1, $3::bigint[], $4::text[]) AS res), \
          a AS (INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, message_id) \
                SELECT $1, $2, 'email_get', NULL FROM r \
                RETURNING 1) \
          SELECT r.res::text, (SELECT count(*) FROM a)::int4 FROM r",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY, Type::TEXT_ARRAY],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::INT4),
    ],
    scope: SqlScope::MailboxAuditedRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- email_list.rs ----

pub const EMAIL_LIST_NEWEST: SqlContract = SqlContract {
    id: "jmap.email_list_newest",
    domain: "jmap",
    sql: email_list_sql!("DESC"),
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::BOOL,
        Type::INT8,
        Type::INT8,
    ],
    columns: &[
        ColumnSpec::named("state", Type::INT8),
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::INT8_ARRAY),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_LIST_OLDEST: SqlContract = SqlContract {
    id: "jmap.email_list_oldest",
    domain: "jmap",
    sql: email_list_sql!("ASC"),
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::BOOL,
        Type::INT8,
        Type::INT8,
    ],
    columns: &[
        ColumnSpec::named("state", Type::INT8),
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::INT8_ARRAY),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- email_query.rs ----

pub const EMAIL_QUERY: SqlContract = SqlContract {
    id: "jmap.email_query",
    domain: "jmap",
    sql: "SELECT jmap_email_query($1, $2::text::jsonb, $3::text::jsonb, $4, $5)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- email_set.rs ----

pub const EMAIL_SET_UPDATE: SqlContract = SqlContract {
    id: "jmap.email_set_update",
    domain: "jmap",
    sql: "WITH audit AS ( \
            INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details) \
            VALUES ($1, $2, 'email_set', NULL, jsonb_build_object('operation', $3::text)) RETURNING 1) \
          SELECT r::text FROM jmap_email_set_update($1, $4::text::jsonb) AS r, audit",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_SET_DESTROY: SqlContract = SqlContract {
    id: "jmap.email_set_destroy",
    domain: "jmap",
    sql: "WITH audit AS ( \
            INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details) \
            VALUES ($1, $2, 'email_set', NULL, jsonb_build_object('operation', $3::text)) RETURNING 1) \
          SELECT r::text FROM jmap_email_set_destroy($1, $4::bigint[]) AS r, audit",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_SET_CREATE_PHASE: SqlContract = SqlContract {
    id: "jmap.email_set_create_phase",
    domain: "jmap",
    sql: "SELECT jmap_email_set_create($1, $2::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_SET_UPDATE_PHASE: SqlContract = SqlContract {
    id: "jmap.email_set_update_phase",
    domain: "jmap",
    sql: "SELECT jmap_email_set_update($1, $2::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_SET_DESTROY_PHASE: SqlContract = SqlContract {
    id: "jmap.email_set_destroy_phase",
    domain: "jmap",
    sql: "SELECT jmap_email_set_destroy($1, $2::bigint[])::text",
    params: &[Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_SET_AUDIT: SqlContract = SqlContract {
    id: "jmap.email_set_audit",
    domain: "jmap",
    sql: "INSERT INTO mailbox_audit_log \
          (mailbox_id, actor_user_id, action, message_id, details) \
          VALUES ($1, $2, 'email_set', NULL, jsonb_build_object('operation', $3::text))",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_SNOOZE: SqlContract = SqlContract {
    id: "jmap.email_snooze",
    domain: "jmap",
    sql: "SELECT message_snooze($1, $2, $3::text::timestamptz)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const EMAIL_SET_OWNED_BLOBS: SqlContract = SqlContract {
    id: "jmap.email_set_owned_blobs",
    domain: "jmap",
    sql: "SELECT q.sha \
          FROM unnest($1::text[]) AS q(sha) \
          WHERE EXISTS ( \
              SELECT 1 FROM blob_user_charges bc \
              WHERE bc.blob_sha256 = q.sha AND bc.user_id = $2 \
          ) OR EXISTS ( \
              SELECT 1 FROM message_attachments ma \
              JOIN messages m ON m.id = ma.message_id \
              JOIN mailboxes mb ON mb.id = m.mailbox_id \
              WHERE ma.blob_sha256 = q.sha AND mb.user_id = $2 \
          )",
    params: &[Type::TEXT_ARRAY, Type::INT8],
    columns: &[ColumnSpec::named("sha", Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- http_blob.rs ----

pub const HTTP_BLOB_ACCOUNT_READ: SqlContract = SqlContract {
    id: "jmap.http_blob_account_read",
    domain: "jmap",
    sql: "SELECT EXISTS(SELECT 1 FROM mailbox_delegates WHERE mailbox_id=$1 AND user_id=$2 AND permission IN ('read','send_as','send_on_behalf','full_access'))",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const HTTP_BLOB_ACCOUNT_UPLOAD: SqlContract = SqlContract {
    id: "jmap.http_blob_account_upload",
    domain: "jmap",
    sql: "SELECT blob_upload_account($1,$2,$3,$4,$5,$6,$7,$8)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
        Type::TEXT,
        Type::INT4,
        Type::INT8,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const HTTP_BLOB_METADATA: SqlContract = SqlContract {
    id: "jmap.http_blob_metadata",
    domain: "jmap",
    sql: "SELECT size_bytes,COALESCE(content_type,'application/octet-stream') FROM blobs WHERE sha256=$1",
    params: &[Type::TEXT],
    columns: &[
        ColumnSpec::named("size_bytes", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const HTTP_BLOB_DOWNLOAD_ALLOWED: SqlContract = SqlContract {
    id: "jmap.http_blob_download_allowed",
    domain: "jmap",
    sql: "SELECT EXISTS(SELECT 1 FROM message_attachments ma JOIN messages m ON m.id=ma.message_id JOIN mailboxes mb ON mb.id=m.mailbox_id WHERE ma.blob_sha256=$1 AND (mb.user_id=$2 OR mb.id=$3))",
    params: &[Type::TEXT, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const HTTP_BLOB_RECOVERY_CONTEXT: SqlContract = SqlContract {
    id: "jmap.http_blob_recovery_context",
    domain: "jmap",
    sql: "SELECT continuity_recovery_receipt_context($1,ARRAY[$2],$3::text::uuid)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxAuditedRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const HTTP_BLOB_RECOVERY_RECEIPT_CONTEXTS: SqlContract = SqlContract {
    id: "jmap.http_blob_recovery_receipt_contexts",
    domain: "jmap",
    sql: "SELECT continuity_recovery_receipt_context($1,$2,$3::text::uuid)::text",
    params: &[Type::INT8, Type::INT8_ARRAY, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxAuditedRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const HTTP_BLOB_TRANSFER_DEVICE: SqlContract = SqlContract {
    id: "jmap.http_blob_transfer_device",
    domain: "jmap",
    sql: "SELECT id FROM user_devices WHERE user_id=$1 AND fingerprint_hash=sha256($2::text::bytea) AND platform=$3 AND NOT wipe_requested ORDER BY id ASC LIMIT 1",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const HTTP_BLOB_TRANSFER_POLICY: SqlContract = SqlContract {
    id: "jmap.http_blob_transfer_policy",
    domain: "jmap",
    sql: "SELECT offline_effective_policy_snapshot($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- identity.rs ----

pub const IDENTITY_PRIMARY: SqlContract = SqlContract {
    id: "jmap.identity_primary",
    domain: "jmap",
    sql: "SELECT email::text,display_name::text,first_name::text,last_name::text,avatar_sha256::text FROM users WHERE id=$1",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IDENTITY_ALIASES: SqlContract = SqlContract {
    id: "jmap.identity_aliases",
    domain: "jmap",
    sql: "SELECT a.id,COALESCE(a.display_name,a.email)::text,a.email::text,a.signature::text,a.reply_to::text FROM aliases a JOIN mailboxes m ON m.id=a.mailbox_id WHERE m.user_id=$1",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IDENTITY_DELEGATED: SqlContract = SqlContract {
    id: "jmap.identity_delegated",
    domain: "jmap",
    sql: "SELECT mb.id,COALESCE(mb.display_name,mb.email)::text,mb.email::text FROM mailboxes mb JOIN mailbox_delegates md ON md.mailbox_id=mb.id WHERE md.user_id=$1 AND md.permission IN ('send_as','full_access') AND mb.user_id<>$1",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IDENTITY_STATE: SqlContract = SqlContract {
    id: "jmap.identity_state",
    domain: "jmap",
    sql: "SELECT floor(extract(epoch FROM updated_at) * 1000000)::bigint FROM users WHERE id=$1",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IDENTITY_SET: SqlContract = SqlContract {
    id: "jmap.identity_set",
    domain: "jmap",
    sql: "SELECT jmap_identity_set_batch($1,$2::text::jsonb,$3::text::jsonb,$4)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- mailbox.rs ----

pub const MAILBOX_THREAD_GET: SqlContract = SqlContract {
    id: "jmap.mailbox_thread_get",
    domain: "jmap",
    sql: "SELECT jmap_thread_get($1,$2)::text",
    params: &[Type::INT8, Type::TEXT_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAILBOX_THREAD_CHANGES: SqlContract = SqlContract {
    id: "jmap.mailbox_thread_changes",
    domain: "jmap",
    sql: "SELECT jmap_thread_changes($1,$2)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAILBOX_SEARCH_SNIPPET: SqlContract = SqlContract {
    id: "jmap.mailbox_search_snippet",
    domain: "jmap",
    sql: "SELECT jmap_search_snippet_get($1,$2::text::jsonb,$3)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAILBOX_GET: SqlContract = SqlContract {
    id: "jmap.mailbox_get",
    domain: "jmap",
    sql: "SELECT jmap_mailbox_get($1,$2,$3)::text",
    params: &[Type::INT8, Type::INT8_ARRAY, Type::TEXT_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAILBOX_QUERY: SqlContract = SqlContract {
    id: "jmap.mailbox_query",
    domain: "jmap",
    sql: "SELECT jmap_mailbox_query($1,$2::text::jsonb,$3::text::jsonb,$4,$5)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAILBOX_CHANGES: SqlContract = SqlContract {
    id: "jmap.mailbox_changes",
    domain: "jmap",
    sql: "SELECT jmap_mailbox_changes($1,$2)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MAILBOX_QUERY_CHANGES: SqlContract = SqlContract {
    id: "jmap.mailbox_query_changes",
    domain: "jmap",
    sql: "SELECT jmap_mailbox_query_changes($1,$2::text::jsonb,$3::text::jsonb,$4)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- mailbox_set.rs ----

pub const MAILBOX_SET: SqlContract = SqlContract {
    id: "jmap.mailbox_set",
    domain: "jmap",
    sql: "SELECT jmap_mailbox_set_batch($1,$2::text::jsonb,$3::text::jsonb,$4)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- messages.rs ----

pub const MESSAGES_OWNED_MESSAGE: SqlContract = SqlContract {
    id: "jmap.messages_owned_message",
    domain: "jmap",
    sql: "SELECT m.raw_ref, m.mailbox_id, COALESCE(m.subject, 'message') FROM messages m \
          JOIN mailboxes mb ON mb.id = m.mailbox_id WHERE m.id = $1 AND mb.user_id = $2",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("raw_ref", Type::TEXT),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MESSAGES_SET_FOCUS: SqlContract = SqlContract {
    id: "jmap.messages_set_focus",
    domain: "jmap",
    sql: "SELECT set_message_focus(m.id, m.received_at, $4::bool, m.mailbox_id)::text FROM messages m \
          JOIN mailboxes mb ON mb.id = m.mailbox_id \
          WHERE m.id = $3::bigint AND mb.user_id = $2::bigint AND m.mailbox_id = $1::bigint",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::BOOL],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MESSAGES_ZIP_SOURCE: SqlContract = SqlContract {
    id: "jmap.messages_zip_source",
    domain: "jmap",
    sql: "SELECT ma.blob_sha256, COALESCE(ma.filename, 'attachment'), m.subject \
            FROM message_attachments ma \
            JOIN messages m   ON m.id = ma.message_id AND m.received_at = ma.received_at \
            JOIN mailboxes mb ON mb.id = m.mailbox_id \
           WHERE m.id = $1 AND mb.user_id = $2 AND ma.disposition <> 'inline' \
           ORDER BY ma.id",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("blob_sha256", Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("subject", Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MESSAGES_UNSUBSCRIBE_SOURCE: SqlContract = SqlContract {
    id: "jmap.messages_unsubscribe_source",
    domain: "jmap",
    sql: "SELECT COALESCE(m.list_unsubscribe, ''), COALESCE(m.from_addr, '') FROM messages m \
          JOIN mailboxes mb ON mb.id = m.mailbox_id WHERE m.id = $1::text::bigint AND mb.user_id = $2",
    params: &[Type::TEXT, Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MESSAGES_RECORD_UNSUBSCRIBE: SqlContract = SqlContract {
    id: "jmap.messages_record_unsubscribe",
    domain: "jmap",
    sql: "SELECT rust_jmap_unsubscribe_record($1,$2,$3)",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- push_state.rs ----

pub const PUSH_STATE_MAIL: SqlContract = SqlContract {
    id: "jmap.push_state_mail",
    domain: "jmap",
    sql: "SELECT jmap_email_state::int8,jmap_mailbox_state::int8,jmap_thread_state::int8 FROM mailboxes WHERE id=$1 AND user_id=$2",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::INT8),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PUSH_STATE_CALENDARS: SqlContract = SqlContract {
    id: "jmap.push_state_calendars",
    domain: "jmap",
    sql: "SELECT coalesce(max(jmap_state),0)::int8 FROM calendars WHERE mailbox_id=$1",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PUSH_STATE_ADDRESSBOOKS: SqlContract = SqlContract {
    id: "jmap.push_state_addressbooks",
    domain: "jmap",
    sql: "SELECT coalesce(max(jmap_state),0)::int8 FROM addressbooks WHERE mailbox_id=$1",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PUSH_STATE_TASKS: SqlContract = SqlContract {
    id: "jmap.push_state_tasks",
    domain: "jmap",
    sql: "SELECT coalesce(max(jmap_state),0)::int8 FROM tasks WHERE mailbox_id=$1",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- session.rs ----

pub const SESSION_DELEGATED: SqlContract = SqlContract {
    id: "jmap.session_delegated",
    domain: "jmap",
    sql: "SELECT * FROM (WITH delegated AS (SELECT md.mailbox_id,array_agg(DISTINCT md.permission::text ORDER BY md.permission::text) AS grants FROM mailbox_delegates md WHERE md.user_id=$1 AND md.permission IN ('read','send_as','send_on_behalf','full_access') AND md.mailbox_id<>$2 GROUP BY md.mailbox_id) SELECT d.mailbox_id,mb.email::text,d.grants,CASE WHEN d.grants && ARRAY['send_as','full_access']::text[] THEN ARRAY(SELECT a.email::text FROM aliases a WHERE a.mailbox_id=d.mailbox_id AND lower(a.email)<>lower(mb.email) ORDER BY lower(a.email),a.id) ELSE ARRAY[]::text[] END FROM delegated d JOIN mailboxes mb ON mb.id=d.mailbox_id WHERE mb.enabled=TRUE ORDER BY lower(mb.email),d.mailbox_id) AS owned_delegates",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::named("grants", Type::TEXT_ARRAY),
        ColumnSpec::unnamed(Type::TEXT_ARRAY),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_EFFECTIVE_CAPS: SqlContract = SqlContract {
    id: "jmap.session_effective_caps",
    domain: "jmap",
    sql: "SELECT effective_capabilities($1)::text",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_PURGE_DAYS: SqlContract = SqlContract {
    id: "jmap.session_purge_days",
    domain: "jmap",
    sql: "SELECT COALESCE(mb.deleted_purge_days,COALESCE(NULLIF((SELECT value #>> '{}' FROM system_config WHERE key='deleted_items_purge_days'),'0')::int,30),30), \
          COALESCE(mb.spam_purge_days,COALESCE(NULLIF((SELECT value #>> '{}' FROM system_config WHERE key='spam_purge_days'),'0')::int,30),30) \
          FROM mailboxes mb WHERE mb.id=$1",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::INT4),
        ColumnSpec::unnamed(Type::INT4),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_BRANDING: SqlContract = SqlContract {
    id: "jmap.session_branding",
    domain: "jmap",
    sql: "SELECT COALESCE((SELECT value #>> '{}' FROM system_config WHERE key='brand_name'),'SetJoin'),COALESCE((SELECT value #>> '{}' FROM system_config WHERE key='brand_logo_url'),'')",
    params: &[],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_HELP_EMAIL: SqlContract = SqlContract {
    id: "jmap.session_help_email",
    domain: "jmap",
    sql: "SELECT COALESCE((SELECT value #>> '{}' FROM system_config WHERE key='help_email'),'')",
    params: &[],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_FEATURE_TOGGLES: SqlContract = SqlContract {
    id: "jmap.session_feature_toggles",
    domain: "jmap",
    sql: "SELECT key,enabled FROM feature_toggles WHERE key=ANY($1::text[])",
    params: &[Type::TEXT_ARRAY],
    columns: &[
        ColumnSpec::named("key", Type::TEXT),
        ColumnSpec::named("enabled", Type::BOOL),
    ],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_SOD_CLASS: SqlContract = SqlContract {
    id: "jmap.session_sod_class",
    domain: "jmap",
    sql: "SELECT DISTINCT rg.sod_class::text FROM admin_role_assignments ra JOIN admin_role_groups rg ON rg.id=ra.role_group_id WHERE ra.user_id=$1 AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND rg.sod_class IS NOT NULL",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_REGISTER_DEVICE: SqlContract = SqlContract {
    id: "jmap.session_register_device",
    domain: "jmap",
    sql: "SELECT jmap_session_device_register($1,$2,$3)",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_DEVICE_CAPS: SqlContract = SqlContract {
    id: "jmap.session_device_caps",
    domain: "jmap",
    sql: "SELECT effective_capabilities($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SESSION_PERMISSIONS: SqlContract = SqlContract {
    id: "jmap.session_permissions",
    domain: "jmap",
    sql: "SELECT rg.permissions FROM admin_role_assignments ra JOIN admin_role_groups rg ON rg.id=ra.role_group_id WHERE ra.user_id=$1 AND (ra.expires_at IS NULL OR ra.expires_at>now()) AND admin_assignment_active(ra.eligible,ra.activated_until)",
    params: &[Type::INT8],
    columns: &[ColumnSpec::named("permissions", Type::TEXT_ARRAY)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- set_seen.rs ----

pub const SET_SEEN: SqlContract = SqlContract {
    id: "jmap.set_seen",
    domain: "jmap",
    sql: "WITH audit AS ( \
            INSERT INTO mailbox_audit_log (mailbox_id, actor_user_id, action, message_id, details) \
            VALUES ($1, $2, 'email_set', NULL, jsonb_build_object('operation', $3::text)) RETURNING 1) \
          SELECT (r->>'oldState')::bigint, (r->>'newState')::bigint, \
            r->'updated' ? ($4::bigint::text), \
            r->'notUpdated'->($4::bigint::text)->>'type', \
            (r->'notUpdated'->($4::bigint::text))::text \
          FROM jmap_email_set_update($1, jsonb_build_object($4::bigint::text, \
            jsonb_build_object('keywords', jsonb_build_object('$seen', $5::text::jsonb)))) AS r, audit",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::TEXT],
    columns: &[
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::BOOL),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SET_SEEN_LOOKUP_LOCK: SqlContract = SqlContract {
    id: "jmap.set_seen_lookup_lock",
    domain: "jmap",
    sql: "SELECT 1::int4 FROM (SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))) AS l",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::INT4)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SET_SEEN_LOOKUP: SqlContract = SqlContract {
    id: "jmap.set_seen_lookup",
    domain: "jmap",
    sql: "SELECT EXISTS (SELECT 1 FROM mailbox_audit_log \
          WHERE mailbox_id = $1 AND actor_user_id = $2 AND action = 'email_set' \
          AND details->>'operation' = $3)",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// ---- submission.rs ----

pub const SUBMISSION_GET: SqlContract = SqlContract {
    id: "jmap.submission_get",
    domain: "jmap",
    sql: "SELECT jmap_email_submission_get($1,$2::bigint[])::text",
    params: &[Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_QUERY: SqlContract = SqlContract {
    id: "jmap.submission_query",
    domain: "jmap",
    sql: "SELECT jmap_email_submission_query($1,$2::text::jsonb,$3,$4)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_CANCEL: SqlContract = SqlContract {
    id: "jmap.submission_cancel",
    domain: "jmap",
    sql: "SELECT message_cancel($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_SET: SqlContract = SqlContract {
    id: "jmap.submission_set",
    domain: "jmap",
    sql: "SELECT jmap_email_submission_set($1,$2,$3::text::jsonb,$4::text::jsonb,$5::text::jsonb)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_LOCK_DRAFT: SqlContract = SqlContract {
    id: "jmap.submission_lock_draft",
    domain: "jmap",
    sql: "SELECT raw_ref, size_bytes FROM messages WHERE id = $1 AND mailbox_id = $2 FOR UPDATE",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("raw_ref", Type::TEXT),
        ColumnSpec::named("size_bytes", Type::INT8),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_UPDATE_DRAFT_SIZE: SqlContract = SqlContract {
    id: "jmap.submission_update_draft_size",
    domain: "jmap",
    sql: "UPDATE messages SET size_bytes = $1 WHERE id = $2 AND mailbox_id = $3",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_SET_WITH_NOT_CREATED: SqlContract = SqlContract {
    id: "jmap.submission_set_with_not_created",
    domain: "jmap",
    sql: "SELECT r.res::text, ARRAY(SELECT jsonb_object_keys(COALESCE(r.res->'notCreated', '{}'::jsonb))) \
          FROM (SELECT jmap_email_submission_set($1,$2,$3::text::jsonb,$4::text::jsonb,$5::text::jsonb) AS res) r",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT_ARRAY),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_RESTORE_DRAFT_SIZE: SqlContract = SqlContract {
    id: "jmap.submission_restore_draft_size",
    domain: "jmap",
    sql: "UPDATE messages SET size_bytes = $1 WHERE id = $2 AND mailbox_id = $3 AND raw_ref = $4",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT],
    columns: &[],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_UNDO: SqlContract = SqlContract {
    id: "jmap.submission_undo",
    domain: "jmap",
    sql: "SELECT undo_send($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_RECALL_SOURCE: SqlContract = SqlContract {
    id: "jmap.submission_recall_source",
    domain: "jmap",
    sql: "SELECT m.from_addr,m.received_at,m.mailbox_id,m.message_id FROM messages m JOIN mailboxes mb ON mb.id=m.mailbox_id WHERE m.id=$1 AND mb.user_id=$2",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("from_addr", Type::TEXT),
        ColumnSpec::named("received_at", Type::TIMESTAMPTZ),
        ColumnSpec::named("mailbox_id", Type::INT8),
        ColumnSpec::named("message_id", Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_SENDER_ALIAS: SqlContract = SqlContract {
    id: "jmap.submission_sender_alias",
    domain: "jmap",
    sql: "SELECT EXISTS(SELECT 1 FROM aliases a JOIN mailboxes mb ON mb.id=a.mailbox_id WHERE mb.user_id=$1 AND a.email=$2)",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_RECALL: SqlContract = SqlContract {
    id: "jmap.submission_recall",
    domain: "jmap",
    sql: "SELECT recall_message($1,$2,$3,'user')::text",
    params: &[Type::TEXT, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_PRELOCK_USER: SqlContract = SqlContract {
    id: "jmap.submission_prelock_user",
    domain: "jmap",
    sql: "SELECT u.id FROM public.users u JOIN public.mailboxes m ON m.user_id = u.id WHERE m.id = $1 FOR KEY SHARE OF u",
    params: &[Type::INT8],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_PRELOCK_MAILBOX: SqlContract = SqlContract {
    id: "jmap.submission_prelock_mailbox",
    domain: "jmap",
    sql: "SELECT id FROM public.mailboxes WHERE id = $1 FOR UPDATE",
    params: &[Type::INT8],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SUBMISSION_HAS_ATTACHMENTS: SqlContract = SqlContract {
    id: "jmap.submission_has_attachments",
    domain: "jmap",
    sql: "SELECT EXISTS(SELECT 1 FROM messages WHERE mailbox_id=$1 AND id=ANY($2::bigint[]) AND has_attachments)",
    params: &[Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CONTINUITY_CONTEXT_ISSUE: SqlContract = SqlContract {
    id: "jmap.family.continuity_context_issue",
    domain: "jmap",
    sql: "SELECT continuity_context_issue($1,$4::text::uuid)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxAuditedRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CONTINUITY_CLIENT_WITNESS_RECORD: SqlContract = SqlContract {
    id: "jmap.family.continuity_client_witness_record",
    domain: "jmap",
    sql: "SELECT continuity_client_witness_record($1,$4,$5::text::uuid,$6,$7,$8::text::timestamptz,$9::text::uuid)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxAuditedRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

// JMAP HTTP and family calls. ContactCard/set's three historical missing
// reducers stay in the schema-negative test until their migration exists.
pub const ACCOUNT_PRIMARY_MAILBOX: SqlContract = SqlContract {
    id: "jmap.account.primary_mailbox",
    domain: "jmap",
    sql: "SELECT id FROM mailboxes WHERE user_id = $1 AND is_primary = TRUE LIMIT 1",
    params: &[Type::INT8],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ACCOUNT_DELEGATE_GRANTS: SqlContract = SqlContract {
    id: "jmap.account.delegate_grants",
    domain: "jmap",
    sql: "SELECT permission::text FROM mailbox_delegates WHERE mailbox_id=$1 AND user_id=$2",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::named("permission", Type::TEXT)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const GUEST_SESSION_CAPABILITIES: SqlContract = SqlContract {
    id: "jmap.http.guest_session_capabilities",
    domain: "jmap",
    sql: "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.chat'),false) AND check_user_app_entitlement($1,'chat'), coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.meet'),false) AND coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'),false) AND check_user_app_entitlement($1,'meet'),coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.drive'),false) AND coalesce((SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'),false) AND check_user_app_entitlement($1,'drive')",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::BOOL),
        ColumnSpec::unnamed(Type::BOOL),
        ColumnSpec::unnamed(Type::BOOL),
    ],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const GUEST_PROFILE_FLAGS: SqlContract = SqlContract {
    id: "jmap.http.guest_profile_flags",
    domain: "jmap",
    sql: "SELECT guest_profile_flag($1,'allow_meet_create'),guest_profile_flag($1,'allow_meet_host'),guest_profile_flag($1,'allow_download')",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::named("guest_profile_flag", Type::BOOL),
        ColumnSpec::named("guest_profile_flag", Type::BOOL),
        ColumnSpec::named("guest_profile_flag", Type::BOOL),
    ],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const DRIVE_HAS_ADMIN_PERM: SqlContract = SqlContract {
    id: "jmap.push.drive_has_admin_perm",
    domain: "jmap",
    sql: "SELECT drive_has_admin_perm($1,'drive.view') OR drive_has_admin_perm($1,'drive.manage')",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SEAM_APP_ENTITLED: SqlContract = SqlContract {
    id: "jmap.family.seam.app_entitled",
    domain: "jmap",
    sql: "SELECT check_user_app_entitlement($1,$2)",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::named("check_user_app_entitlement", Type::BOOL)],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SEAM_CALENDAR_GET_SHARED: SqlContract = SqlContract {
    id: "jmap.family.seam.calendar_get_shared",
    domain: "jmap",
    sql: "SELECT jmap_calendar_get_shared($2,$3)::text WHERE $1::bigint>=0 AND $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SEAM_CALENDAR_EVENT_GET_SHARED: SqlContract = SqlContract {
    id: "jmap.family.seam.calendar_event_get_shared",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_get_shared($2,$3,$4::text::timestamptz,$5::text::timestamptz)::text WHERE $1::bigint>=0 AND $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SEAM_QUICK_STEP_APPLY: SqlContract = SqlContract {
    id: "jmap.family.seam.quick_step_apply",
    domain: "jmap",
    sql: "SELECT CASE WHEN r.received_at IS NULL THEN NULL ELSE quick_step_apply($1,$4,$5,r.received_at)::text END FROM (SELECT max(received_at) AS received_at FROM messages WHERE mailbox_id = $1 AND id = $5) r WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SEAM_DELEGATE_MAILBOX: SqlContract = SqlContract {
    id: "jmap.family.seam.delegate_mailbox",
    domain: "jmap",
    sql: "SELECT m.id FROM mailboxes m JOIN mailbox_delegates d ON d.mailbox_id = m.id WHERE d.user_id = $1 AND m.email = $2 AND m.is_primary = TRUE AND d.permission IN ('full_access','manage_calendar') ORDER BY m.id LIMIT 1",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::named("id", Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SEAM_DELEGATE_RSVP: SqlContract = SqlContract {
    id: "jmap.family.seam.delegate_rsvp",
    domain: "jmap",
    sql:
        "SELECT jmap_calendar_event_rsvp($1,$4,$5,$6,$2)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_ADDRESSBOOK_GET: SqlContract = SqlContract {
    id: "jmap.family.jmap_addressbook_get",
    domain: "jmap",
    sql: "SELECT jmap_addressbook_get($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_ADDRESSBOOK_CHANGES: SqlContract = SqlContract {
    id: "jmap.family.jmap_addressbook_changes",
    domain: "jmap",
    sql: "SELECT jmap_addressbook_changes($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_ADDRESSBOOK_SET_CREATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_addressbook_set_create",
    domain: "jmap",
    sql: "SELECT jmap_addressbook_set_create($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_ADDRESSBOOK_SET_UPDATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_addressbook_set_update",
    domain: "jmap",
    sql: "SELECT jmap_addressbook_set_update($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_ADDRESSBOOK_SET_DESTROY: SqlContract = SqlContract {
    id: "jmap.family.jmap_addressbook_set_destroy",
    domain: "jmap",
    sql: "SELECT jmap_addressbook_set_destroy($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACT_GROUP_GET: SqlContract = SqlContract {
    id: "jmap.family.jmap_contact_group_get",
    domain: "jmap",
    sql: "SELECT jmap_contact_group_get($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACT_GROUP_QUERY: SqlContract = SqlContract {
    id: "jmap.family.jmap_contact_group_query",
    domain: "jmap",
    sql: "SELECT jmap_contact_group_query($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACT_GROUP_SET_CREATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_contact_group_set_create",
    domain: "jmap",
    sql: "SELECT jmap_contact_group_set_create($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACT_GROUP_SET_UPDATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_contact_group_set_update",
    domain: "jmap",
    sql: "SELECT jmap_contact_group_set_update($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACT_GROUP_SET_DESTROY: SqlContract = SqlContract {
    id: "jmap.family.jmap_contact_group_set_destroy",
    domain: "jmap",
    sql: "SELECT jmap_contact_group_set_destroy($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CONTACT_GROUP_MEMBERS_SET: SqlContract = SqlContract {
    id: "jmap.family.contact_group_members_set",
    domain: "jmap",
    sql: "SELECT contact_group_members_set($1,$4,$5::text::jsonb,$6::text::jsonb)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_EXPAND_CONTACT_GROUP: SqlContract = SqlContract {
    id: "jmap.family.expand_contact_group",
    domain: "jmap",
    sql: "SELECT expand_contact_group($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_GET: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_get",
    domain: "jmap",
    sql: "SELECT jmap_calendar_get($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_CHANGES: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_changes",
    domain: "jmap",
    sql: "SELECT jmap_calendar_changes($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_SET_UPDATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_set_update",
    domain: "jmap",
    sql: "SELECT jmap_calendar_set_update($1,$4::text::jsonb)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_SHARE_GET: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_share_get",
    domain: "jmap",
    sql: "SELECT jmap_calendar_share_get($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_SHARE_SET: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_share_set",
    domain: "jmap",
    sql: "SELECT jmap_calendar_share_set($1,$4,$5::text::jsonb,$6::text::jsonb)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_GET: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_get",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_get($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_QUERY: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_query",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_query($1,$3::text::jsonb,$4::text::jsonb,$5,$6)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_CHANGES: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_changes",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_changes($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_SET_CREATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_set_create",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_set_create($1,$2,$4,$5::text::jsonb)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_SET_UPDATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_set_update",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_set_update($1,$4::text::jsonb)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_SET_DESTROY: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_set_destroy",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_set_destroy($1,$4::bigint[])::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CALENDAR_FINALIZE_CREATE_BOOKINGS: SqlContract = SqlContract {
    id: "jmap.family.calendar_finalize_create_bookings",
    domain: "jmap",
    sql: "SELECT calendar_finalize_create_bookings($1,$4::bigint[])::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CALENDAR_FINALIZE_CREATE_INVITES: SqlContract = SqlContract {
    id: "jmap.family.calendar_finalize_create_invites",
    domain: "jmap",
    sql: "SELECT calendar_finalize_create_invites($1,$3::bigint[],$4,$5)::text WHERE $2::bigint>0",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::INT8_ARRAY,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CALENDAR_IMPORT_ICS: SqlContract = SqlContract {
    id: "jmap.family.calendar_import_ics",
    domain: "jmap",
    sql: "SELECT calendar_import_ics($1,$2,$4,$5,$6::text::jsonb,$7)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CALENDAR_FREE_BUSY: SqlContract = SqlContract {
    id: "jmap.family.calendar_free_busy",
    domain: "jmap",
    sql: "SELECT calendar_free_busy($1,$3::bigint[],$4::text::timestamptz,$5::text::timestamptz)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CALENDAR_FIND_FREE_SLOTS: SqlContract = SqlContract {
    id: "jmap.family.calendar_find_free_slots",
    domain: "jmap",
    sql: "SELECT calendar_find_free_slots($1,$3::bigint[],$4::text::timestamptz,$5::text::timestamptz,$6,$7,$8::text::time,$9::text::time,$10)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY, Type::TEXT, Type::TEXT, Type::INT4, Type::INT4, Type::TEXT, Type::TEXT, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_RSVP: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_rsvp",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_rsvp($1,$4,$5,$6)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_COUNTER: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_counter",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_counter($1,$3,$4::text::timestamptz,$5::text::timestamptz,$6,$7)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_SET_OCCURRENCE: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_set_occurrence",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_set_occurrence($1,$4,$5::text::timestamptz,$6,$7::text::jsonb)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_RESOURCE_LIST: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_resource_list",
    domain: "jmap",
    sql: "SELECT jmap_calendar_resource_list($1)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CALENDAR_EVENT_SEND_UPDATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_calendar_event_send_update",
    domain: "jmap",
    sql: "SELECT jmap_calendar_event_send_update($1,$4)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACT_GET: SqlContract = SqlContract {
    id: "jmap.family.jmap_contact_get",
    domain: "jmap",
    sql: "SELECT jmap_contact_get($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACT_QUERY: SqlContract = SqlContract {
    id: "jmap.family.jmap_contact_query",
    domain: "jmap",
    sql: "SELECT jmap_contact_query($1,$3::text::jsonb,$4::text::jsonb,$5,$6)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACT_CHANGES: SqlContract = SqlContract {
    id: "jmap.family.jmap_contact_changes",
    domain: "jmap",
    sql: "SELECT jmap_contact_changes($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACTCARD_SET_CREATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_contactcard_set_create",
    domain: "jmap",
    sql: "SELECT jmap_contactcard_set_create($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACTCARD_SET_UPDATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_contactcard_set_update",
    domain: "jmap",
    sql: "SELECT jmap_contactcard_set_update($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_CONTACTCARD_SET_DESTROY: SqlContract = SqlContract {
    id: "jmap.family.jmap_contactcard_set_destroy",
    domain: "jmap",
    sql: "SELECT jmap_contactcard_set_destroy($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CONTACT_FIND_DUPLICATES: SqlContract = SqlContract {
    id: "jmap.family.contact_find_duplicates",
    domain: "jmap",
    sql: "SELECT contact_find_duplicates($1)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_CONTACT_MERGE: SqlContract = SqlContract {
    id: "jmap.family.contact_merge",
    domain: "jmap",
    sql: "SELECT contact_merge($1,$4,$5)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_GAL_SEARCH: SqlContract = SqlContract {
    id: "jmap.family.gal_search",
    domain: "jmap",
    sql: "SELECT gal_search($1,$3,$4)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_DIRECTORY_TREE: SqlContract = SqlContract {
    id: "jmap.family.directory_tree",
    domain: "jmap",
    sql: "SELECT directory_tree($1)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_DIRECTORY_MEMBERS: SqlContract = SqlContract {
    id: "jmap.family.directory_members",
    domain: "jmap",
    sql: "SELECT directory_members($1,$3,$4,$5)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::INT4, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_DIRECTORY_SEARCH: SqlContract = SqlContract {
    id: "jmap.family.directory_search",
    domain: "jmap",
    sql: "SELECT directory_search($1,$3,$4)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_DRAFT_GET: SqlContract = SqlContract {
    id: "jmap.family.mail_draft_get",
    domain: "jmap",
    sql: "SELECT mail_draft_get($1,$2,$3::text[]::uuid[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_DRAFT_SESSION_OPEN: SqlContract = SqlContract {
    id: "jmap.family.mail_draft_session_open",
    domain: "jmap",
    sql: "SELECT mail_draft_session_open($1,$2,$4::text::uuid,$5,$6::text::timestamptz,$7,$8)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_DRAFT_LEASE_ACTION: SqlContract = SqlContract {
    id: "jmap.family.mail_draft_lease_action",
    domain: "jmap",
    sql: "SELECT mail_draft_lease_action($1,$2,$4::text::uuid,$5::text::uuid,$6,$7,$8,$9,$10)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_DRAFT_REVISION_ACCEPT: SqlContract = SqlContract {
    id: "jmap.family.mail_draft_revision_accept",
    domain: "jmap",
    sql: "SELECT mail_draft_revision_accept($1,$2,$4::text::uuid,$5::text::uuid,$6,$7,$8,$9::text::timestamptz,$10,$11,$12)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8, Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_DRAFT_REPLACE: SqlContract = SqlContract {
    id: "jmap.family.mail_draft_replace",
    domain: "jmap",
    sql: "SELECT mail_draft_replace($1,$2,$4::text::uuid,$5::text::uuid,$6,$7,$8::text::jsonb,$9)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_COMMENT_GET: SqlContract = SqlContract {
    id: "jmap.family.mail_comment_get",
    domain: "jmap",
    sql: "SELECT mail_comment_get($1,$2,$3,$4::text::timestamptz,$5)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_COMMENT_SET: SqlContract = SqlContract {
    id: "jmap.family.mail_comment_set",
    domain: "jmap",
    sql: "SELECT mail_comment_set($1,$2,$4,$5::text::uuid,$6,$7,$8,$9::text::uuid,$10,$11)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT8, Type::TEXT, Type::INT8_ARRAY, Type::TEXT, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_GET: SqlContract = SqlContract {
    id: "jmap.family.mail_work_get",
    domain: "jmap",
    sql: "SELECT mail_work_get($1,$2,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_CHANGES: SqlContract = SqlContract {
    id: "jmap.family.mail_work_changes",
    domain: "jmap",
    sql: "SELECT mail_work_changes($1,$2,$3,$4)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_SET: SqlContract = SqlContract {
    id: "jmap.family.mail_work_set",
    domain: "jmap",
    sql: "SELECT mail_work_set($1,$2,$4,$5::text::uuid,$6,$7::text::bigint,$8::text::bigint,$9,$10::text::timestamptz,$11,$12)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_ACTION_ENQUEUE: SqlContract = SqlContract {
    id: "jmap.family.mail_work_action_enqueue",
    domain: "jmap",
    sql: "SELECT mail_work_action_enqueue($1,$2,$4,$5::text::uuid,$6::text::bigint,$7,$8::text::bigint,$9)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_COLLABORATORS_GET: SqlContract = SqlContract {
    id: "jmap.family.mail_work_collaborators_get",
    domain: "jmap",
    sql: "SELECT mail_work_collaborators_get($1,$2,$3,$4)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_SLA_POLICY_GET: SqlContract = SqlContract {
    id: "jmap.family.mail_work_sla_policy_get",
    domain: "jmap",
    sql: "SELECT mail_work_sla_policy_get($1,$2)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_SLA_POLICY_SET: SqlContract = SqlContract {
    id: "jmap.family.mail_work_sla_policy_set",
    domain: "jmap",
    sql: "SELECT mail_work_sla_policy_set($1,$2,$4::text::uuid,$5::text::bigint,$6,$7,$8::text::time,$9::text::time,$10::text[]::date[],$11,$12)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT4, Type::TEXT, Type::TEXT, Type::TEXT_ARRAY, Type::INT4, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_NOTIFICATION_PREFERENCES_GET: SqlContract = SqlContract {
    id: "jmap.family.mail_work_notification_preferences_get",
    domain: "jmap",
    sql: "SELECT mail_work_notification_preferences_get($1,$2)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_NOTIFICATION_PREFERENCES_SET: SqlContract = SqlContract {
    id: "jmap.family.mail_work_notification_preferences_set",
    domain: "jmap",
    sql: "SELECT mail_work_notification_preferences_set($1,$2,$4::text::uuid,$5,$6,$7,$8,$9::text::bigint,$10)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::INT4, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_MAIL_WORK_METRICS_GET: SqlContract = SqlContract {
    id: "jmap.family.mail_work_metrics_get",
    domain: "jmap",
    sql: "SELECT mail_work_metrics_get($1,$2,$3::text::date,$4::text::date,$5)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_REMINDERS_GET: SqlContract = SqlContract {
    id: "jmap.family.reminders_get",
    domain: "jmap",
    sql: "SELECT reminders_get($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT4],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_REMINDER_DISMISS_ALL: SqlContract = SqlContract {
    id: "jmap.family.reminder_dismiss_all",
    domain: "jmap",
    sql: "SELECT reminder_dismiss_all($1)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_REMINDER_DISMISS: SqlContract = SqlContract {
    id: "jmap.family.reminder_dismiss",
    domain: "jmap",
    sql: "SELECT reminder_dismiss($1,$4)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_REMINDER_SNOOZE: SqlContract = SqlContract {
    id: "jmap.family.reminder_snooze",
    domain: "jmap",
    sql: "SELECT reminder_snooze($1,$4,$5::text::timestamptz)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_TASK_GET: SqlContract = SqlContract {
    id: "jmap.family.jmap_task_get",
    domain: "jmap",
    sql: "SELECT jmap_task_get($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_TASK_QUERY: SqlContract = SqlContract {
    id: "jmap.family.jmap_task_query",
    domain: "jmap",
    sql:
        "SELECT jmap_task_query($1,$3::text::jsonb,$4::text::jsonb,$5,$6)::text WHERE $2::bigint>0",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::INT4,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_TASK_CHANGES: SqlContract = SqlContract {
    id: "jmap.family.jmap_task_changes",
    domain: "jmap",
    sql: "SELECT jmap_task_changes($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_TASK_ACTIVITY_LIST: SqlContract = SqlContract {
    id: "jmap.family.task_activity_list",
    domain: "jmap",
    sql: "SELECT task_activity_list($1,$3)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_TASK_COMMENT_CREATE: SqlContract = SqlContract {
    id: "jmap.family.task_comment_create",
    domain: "jmap",
    sql: "SELECT task_comment_create($1,$4,$5,$6::text::jsonb)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_TASK_SET_CREATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_task_set_create",
    domain: "jmap",
    sql: "SELECT jmap_task_set_create($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_TASK_SET_UPDATE: SqlContract = SqlContract {
    id: "jmap.family.jmap_task_set_update",
    domain: "jmap",
    sql: "SELECT jmap_task_set_update($1,$3::text::jsonb)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_JMAP_TASK_SET_DESTROY: SqlContract = SqlContract {
    id: "jmap.family.jmap_task_set_destroy",
    domain: "jmap",
    sql: "SELECT jmap_task_set_destroy($1,$3::bigint[])::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_SAVED_SEARCH_LIST: SqlContract = SqlContract {
    id: "jmap.family.saved_search_list",
    domain: "jmap",
    sql: "SELECT saved_search_list($1)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_SAVED_SEARCH_SET: SqlContract = SqlContract {
    id: "jmap.family.saved_search_set",
    domain: "jmap",
    sql: "SELECT saved_search_set($1,$4,$5)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_SAVED_SEARCH_DELETE: SqlContract = SqlContract {
    id: "jmap.family.saved_search_delete",
    domain: "jmap",
    sql: "SELECT saved_search_delete($1,$4)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_QUICK_STEP_LIST: SqlContract = SqlContract {
    id: "jmap.family.quick_step_list",
    domain: "jmap",
    sql: "SELECT quick_step_list($1)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_QUICK_STEP_DELETE: SqlContract = SqlContract {
    id: "jmap.family.quick_step_delete",
    domain: "jmap",
    sql: "SELECT quick_step_delete($1,$4)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_QUICK_STEP_SET: SqlContract = SqlContract {
    id: "jmap.family.quick_step_set",
    domain: "jmap",
    sql: "SELECT quick_step_set($1,$4,$5,$6,$7::text::jsonb)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_EMAIL_TEMPLATE_LIST: SqlContract = SqlContract {
    id: "jmap.family.email_template_list",
    domain: "jmap",
    sql: "SELECT email_template_list($1)::text WHERE $2::bigint>0",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadOnly,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_EMAIL_TEMPLATE_SET: SqlContract = SqlContract {
    id: "jmap.family.email_template_set",
    domain: "jmap",
    sql: "SELECT email_template_set($1,$4,$5,$6)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const FAMILY_EMAIL_TEMPLATE_DELETE: SqlContract = SqlContract {
    id: "jmap.family.email_template_delete",
    domain: "jmap",
    sql: "SELECT email_template_delete($1,$4)::text WHERE $2::bigint>0 AND $3::text<>''",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::MailboxReadWrite,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_CALENDAR_DELEGATES: SqlContract = SqlContract {
    id: "jmap.worker.calendar_delegates",
    domain: "jmap",
    sql: "SELECT coalesce(jsonb_agg(jsonb_build_object('email',x.email,'name',x.name,'permission',x.permission) ORDER BY x.name),'[]'::jsonb)::text FROM (SELECT mb.email::text AS email, COALESCE(u.display_name, mb.email)::text AS name, d.permission FROM mailbox_delegates d JOIN mailboxes mb ON mb.id = d.mailbox_id LEFT JOIN users u ON u.id = mb.user_id WHERE d.user_id = $1 AND d.permission IN ('full_access','manage_calendar')) x",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_GET: SqlContract = SqlContract {
    id: "jmap.worker.task_list_get",
    domain: "jmap",
    sql: "SELECT task_list_get($1)::text",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_TASKS: SqlContract = SqlContract {
    id: "jmap.worker.task_list_tasks",
    domain: "jmap",
    sql: "SELECT task_list_tasks($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_GET_ROSTER: SqlContract = SqlContract {
    id: "jmap.worker.task_list_get_roster",
    domain: "jmap",
    sql: "SELECT task_list_get_roster($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASKS_ASSIGNED_TO_ME: SqlContract = SqlContract {
    id: "jmap.worker.tasks_assigned_to_me",
    domain: "jmap",
    sql: "SELECT tasks_assigned_to_me($1)::text",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_CREATE: SqlContract = SqlContract {
    id: "jmap.worker.task_list_create",
    domain: "jmap",
    sql: "SELECT task_list_create($1,$2,$3)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_UPDATE: SqlContract = SqlContract {
    id: "jmap.worker.task_list_update",
    domain: "jmap",
    sql: "SELECT task_list_update($1,$2,$3::text::jsonb)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_DELETE: SqlContract = SqlContract {
    id: "jmap.worker.task_list_delete",
    domain: "jmap",
    sql: "SELECT task_list_delete($1,$2)::text",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_ADD_MEMBER: SqlContract = SqlContract {
    id: "jmap.worker.task_list_add_member",
    domain: "jmap",
    sql: "SELECT task_list_add_member($1,$2,$3)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_REMOVE_MEMBER: SqlContract = SqlContract {
    id: "jmap.worker.task_list_remove_member",
    domain: "jmap",
    sql: "SELECT task_list_remove_member($1,$2,$3)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_LIST_TASK_SET: SqlContract = SqlContract {
    id: "jmap.worker.task_list_task_set",
    domain: "jmap",
    sql: "SELECT task_list_task_set($1,$2,$3::text::jsonb,$4::text::jsonb,$5::text::jsonb)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const WORKER_TASK_ASSIGNEE_SET_STATUS: SqlContract = SqlContract {
    id: "jmap.worker.task_assignee_set_status",
    domain: "jmap",
    sql: "SELECT task_assignee_set_status($1,$2,$3)::text",
    params: &[Type::INT8, Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_DECRYPT_KEYS: SqlContract = SqlContract {
    id: "jmap.smime.decrypt_keys",
    domain: "jmap",
    sql: "SELECT cert_pem, \
                pgp_sym_decrypt(private_key_enc::bytea, current_setting('app.encryption_key')) \
         FROM user_smime_certs \
         WHERE user_id = $1 AND private_key_enc IS NOT NULL \
         ORDER BY is_default DESC, created_at DESC",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_DRAFT: SqlContract = SqlContract {
    id: "jmap.smime.draft",
    domain: "jmap",
    sql: "SELECT COALESCE(from_addr, ''), COALESCE(raw_ref, ''), received_at, COALESCE(has_attachments, FALSE) \
         FROM messages WHERE id = $1 AND mailbox_id = $2",
    params: &[Type::INT8, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT), ColumnSpec::unnamed(Type::TEXT), ColumnSpec::unnamed(Type::TIMESTAMPTZ), ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_ATTACHMENTS: SqlContract = SqlContract {
    id: "jmap.smime.attachments",
    domain: "jmap",
    sql: "SELECT ma.blob_sha256, \
                COALESCE(ma.filename, 'attachment'), \
                COALESCE(ma.content_type, 'application/octet-stream'), \
                COALESCE(ma.disposition, 'attachment'), \
                COALESCE(ma.content_id, '') \
         FROM message_attachments ma \
         JOIN messages m ON m.id = ma.message_id AND m.received_at = ma.received_at \
         WHERE ma.message_id = $1 AND ma.received_at = $2 AND m.mailbox_id = $3 \
         ORDER BY ma.id",
    params: &[Type::INT8, Type::TIMESTAMPTZ, Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_SIGN_CANDIDATES: SqlContract = SqlContract {
    id: "jmap.smime.sign_candidates",
    domain: "jmap",
    sql: "SELECT cert_pem, \
                pgp_sym_decrypt(private_key_enc::bytea, current_setting('app.encryption_key')), \
                is_default \
         FROM user_smime_certs \
         WHERE user_id = $1 AND private_key_enc IS NOT NULL \
           AND (expires_at IS NULL OR expires_at > now()) \
         ORDER BY is_default DESC, created_at DESC",
    params: &[Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::BOOL),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_CANON_RECIPIENT: SqlContract = SqlContract {
    id: "jmap.smime.canon_recipient",
    domain: "jmap",
    sql: "SELECT a2.email \
         FROM aliases a1 \
         JOIN aliases a2 ON a2.mailbox_id = a1.mailbox_id AND a2.is_primary = TRUE \
         WHERE a1.email = $1 \
         LIMIT 1",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_REVOKED: SqlContract = SqlContract {
    id: "jmap.smime.revoked",
    domain: "jmap",
    sql: "SELECT EXISTS(SELECT 1 FROM smime_revocation_blocklist WHERE fingerprint = $1) \
             OR EXISTS(SELECT 1 FROM smime_cert_revocations WHERE fingerprint = $1)",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_DIRECTORY_CERT: SqlContract = SqlContract {
    id: "jmap.smime.directory_cert",
    domain: "jmap",
    sql: "SELECT sc.cert_pem \
         FROM user_smime_certs sc \
         JOIN users u ON u.id = sc.user_id \
         WHERE lower(u.email) = $1 \
         ORDER BY sc.is_default DESC, sc.created_at DESC",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_RECIPIENT_CERT: SqlContract = SqlContract {
    id: "jmap.smime.recipient_cert",
    domain: "jmap",
    sql: "SELECT cert_pem \
         FROM recipient_smime_certs \
         WHERE owner_user_id = $1 AND email = $2 \
         ORDER BY last_seen DESC",
    params: &[Type::INT8, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_SENDER: SqlContract = SqlContract {
    id: "jmap.smime.sender",
    domain: "jmap",
    sql: "SELECT COALESCE(m.from_addr, ''), mb.domain_id, \
                COALESCE(m.to_addrs, '[]'::jsonb)::text, \
                COALESCE(m.cc_addrs, '[]'::jsonb)::text, \
                COALESCE(m.bcc_addrs, '[]'::jsonb)::text \
         FROM messages m \
         JOIN mailboxes mb ON mb.id = m.mailbox_id \
         WHERE m.id = $1 AND m.mailbox_id = $2",
    params: &[Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_JOURNAL_REQUIRED: SqlContract = SqlContract {
    id: "jmap.smime.journal_required",
    domain: "jmap",
    sql: "SELECT journaling_required_for_domain($1)",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SMIME_JOURNAL_CERT: SqlContract = SqlContract {
    id: "jmap.smime.journal_cert",
    domain: "jmap",
    sql: "SELECT COALESCE(journal_cert_pem_for_domain($1), '')",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PRESENCE_CO_MEMBERS: SqlContract = SqlContract {
    id: "jmap.presence.co_members",
    domain: "jmap",
    sql: "SELECT DISTINCT m2.user_id FROM chat_channel_members m1 JOIN chat_channel_members m2 ON m2.channel_id=m1.channel_id WHERE m1.user_id=$1 AND m2.user_id=ANY($2)",
    params: &[Type::INT8, Type::INT8_ARRAY],
    columns: &[ColumnSpec::unnamed(Type::INT8)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PRESENCE_ENABLED: SqlContract = SqlContract {
    id: "jmap.presence.enabled",
    domain: "jmap",
    sql: "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key=$1),false)",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SQL_CONTRACTS: &[SqlContract] = &[
    PRESENCE_CO_MEMBERS,
    PRESENCE_ENABLED,
    SMIME_DECRYPT_KEYS,
    SMIME_DRAFT,
    SMIME_ATTACHMENTS,
    SMIME_SIGN_CANDIDATES,
    SMIME_CANON_RECIPIENT,
    SMIME_REVOKED,
    SMIME_DIRECTORY_CERT,
    SMIME_RECIPIENT_CERT,
    SMIME_SENDER,
    SMIME_JOURNAL_REQUIRED,
    SMIME_JOURNAL_CERT,
    ACCOUNT_PRIMARY_MAILBOX,
    ACCOUNT_DELEGATE_GRANTS,
    GUEST_SESSION_CAPABILITIES,
    GUEST_PROFILE_FLAGS,
    DRIVE_HAS_ADMIN_PERM,
    SEAM_APP_ENTITLED,
    SEAM_CALENDAR_GET_SHARED,
    SEAM_CALENDAR_EVENT_GET_SHARED,
    SEAM_QUICK_STEP_APPLY,
    SEAM_DELEGATE_MAILBOX,
    SEAM_DELEGATE_RSVP,
    FAMILY_JMAP_ADDRESSBOOK_GET,
    FAMILY_JMAP_ADDRESSBOOK_CHANGES,
    FAMILY_JMAP_ADDRESSBOOK_SET_CREATE,
    FAMILY_JMAP_ADDRESSBOOK_SET_UPDATE,
    FAMILY_JMAP_ADDRESSBOOK_SET_DESTROY,
    FAMILY_JMAP_CONTACT_GROUP_GET,
    FAMILY_JMAP_CONTACT_GROUP_QUERY,
    FAMILY_JMAP_CONTACT_GROUP_SET_CREATE,
    FAMILY_JMAP_CONTACT_GROUP_SET_UPDATE,
    FAMILY_JMAP_CONTACT_GROUP_SET_DESTROY,
    FAMILY_CONTACT_GROUP_MEMBERS_SET,
    FAMILY_EXPAND_CONTACT_GROUP,
    FAMILY_JMAP_CALENDAR_GET,
    FAMILY_JMAP_CALENDAR_CHANGES,
    FAMILY_JMAP_CALENDAR_SET_UPDATE,
    FAMILY_JMAP_CALENDAR_SHARE_GET,
    FAMILY_JMAP_CALENDAR_SHARE_SET,
    FAMILY_JMAP_CALENDAR_EVENT_GET,
    FAMILY_JMAP_CALENDAR_EVENT_QUERY,
    FAMILY_JMAP_CALENDAR_EVENT_CHANGES,
    FAMILY_JMAP_CALENDAR_EVENT_SET_CREATE,
    FAMILY_JMAP_CALENDAR_EVENT_SET_UPDATE,
    FAMILY_JMAP_CALENDAR_EVENT_SET_DESTROY,
    FAMILY_CALENDAR_FINALIZE_CREATE_BOOKINGS,
    FAMILY_CALENDAR_FINALIZE_CREATE_INVITES,
    FAMILY_CALENDAR_IMPORT_ICS,
    FAMILY_CALENDAR_FREE_BUSY,
    FAMILY_CALENDAR_FIND_FREE_SLOTS,
    FAMILY_JMAP_CALENDAR_EVENT_RSVP,
    FAMILY_JMAP_CALENDAR_EVENT_COUNTER,
    FAMILY_JMAP_CALENDAR_EVENT_SET_OCCURRENCE,
    FAMILY_JMAP_CALENDAR_RESOURCE_LIST,
    FAMILY_JMAP_CALENDAR_EVENT_SEND_UPDATE,
    FAMILY_JMAP_CONTACT_GET,
    FAMILY_JMAP_CONTACT_QUERY,
    FAMILY_JMAP_CONTACT_CHANGES,
    FAMILY_CONTACT_FIND_DUPLICATES,
    FAMILY_CONTACT_MERGE,
    FAMILY_GAL_SEARCH,
    FAMILY_DIRECTORY_TREE,
    FAMILY_DIRECTORY_MEMBERS,
    FAMILY_DIRECTORY_SEARCH,
    FAMILY_MAIL_DRAFT_GET,
    FAMILY_MAIL_DRAFT_SESSION_OPEN,
    FAMILY_MAIL_DRAFT_LEASE_ACTION,
    FAMILY_MAIL_DRAFT_REVISION_ACCEPT,
    FAMILY_MAIL_DRAFT_REPLACE,
    FAMILY_MAIL_COMMENT_GET,
    FAMILY_MAIL_COMMENT_SET,
    FAMILY_MAIL_WORK_GET,
    FAMILY_MAIL_WORK_CHANGES,
    FAMILY_MAIL_WORK_SET,
    FAMILY_MAIL_WORK_ACTION_ENQUEUE,
    FAMILY_MAIL_WORK_COLLABORATORS_GET,
    FAMILY_MAIL_WORK_SLA_POLICY_GET,
    FAMILY_MAIL_WORK_SLA_POLICY_SET,
    FAMILY_MAIL_WORK_NOTIFICATION_PREFERENCES_GET,
    FAMILY_MAIL_WORK_NOTIFICATION_PREFERENCES_SET,
    FAMILY_MAIL_WORK_METRICS_GET,
    FAMILY_REMINDERS_GET,
    FAMILY_REMINDER_DISMISS_ALL,
    FAMILY_REMINDER_DISMISS,
    FAMILY_REMINDER_SNOOZE,
    FAMILY_JMAP_TASK_GET,
    FAMILY_JMAP_TASK_QUERY,
    FAMILY_JMAP_TASK_CHANGES,
    FAMILY_TASK_ACTIVITY_LIST,
    FAMILY_TASK_COMMENT_CREATE,
    FAMILY_JMAP_TASK_SET_CREATE,
    FAMILY_JMAP_TASK_SET_UPDATE,
    FAMILY_JMAP_TASK_SET_DESTROY,
    FAMILY_SAVED_SEARCH_LIST,
    FAMILY_SAVED_SEARCH_SET,
    FAMILY_SAVED_SEARCH_DELETE,
    FAMILY_QUICK_STEP_LIST,
    FAMILY_QUICK_STEP_DELETE,
    FAMILY_QUICK_STEP_SET,
    FAMILY_EMAIL_TEMPLATE_LIST,
    FAMILY_EMAIL_TEMPLATE_SET,
    FAMILY_EMAIL_TEMPLATE_DELETE,
    WORKER_CALENDAR_DELEGATES,
    WORKER_TASK_LIST_GET,
    WORKER_TASK_LIST_TASKS,
    WORKER_TASK_LIST_GET_ROSTER,
    WORKER_TASKS_ASSIGNED_TO_ME,
    WORKER_TASK_LIST_CREATE,
    WORKER_TASK_LIST_UPDATE,
    WORKER_TASK_LIST_DELETE,
    WORKER_TASK_LIST_ADD_MEMBER,
    WORKER_TASK_LIST_REMOVE_MEMBER,
    WORKER_TASK_LIST_TASK_SET,
    WORKER_TASK_ASSIGNEE_SET_STATUS,
    BLOB_OWNED,
    EMAIL_RECOVER,
    EMAIL_PURGE,
    EMAIL_NUDGE_DISMISS,
    EMAIL_DELETED_QUERY,
    EMAIL_BUNDLES,
    EMAIL_NUDGES,
    EMAIL_CHANGES,
    EMAIL_GET,
    EMAIL_LIST_NEWEST,
    EMAIL_LIST_OLDEST,
    EMAIL_QUERY,
    EMAIL_SET_UPDATE,
    EMAIL_SET_DESTROY,
    EMAIL_SET_CREATE_PHASE,
    EMAIL_SET_UPDATE_PHASE,
    EMAIL_SET_DESTROY_PHASE,
    EMAIL_SET_AUDIT,
    EMAIL_SNOOZE,
    EMAIL_SET_OWNED_BLOBS,
    HTTP_BLOB_ACCOUNT_READ,
    HTTP_BLOB_ACCOUNT_UPLOAD,
    HTTP_BLOB_METADATA,
    HTTP_BLOB_DOWNLOAD_ALLOWED,
    HTTP_BLOB_RECOVERY_CONTEXT,
    HTTP_BLOB_RECOVERY_RECEIPT_CONTEXTS,
    FAMILY_CONTINUITY_CONTEXT_ISSUE,
    FAMILY_CONTINUITY_CLIENT_WITNESS_RECORD,
    HTTP_BLOB_TRANSFER_DEVICE,
    HTTP_BLOB_TRANSFER_POLICY,
    IDENTITY_PRIMARY,
    IDENTITY_ALIASES,
    IDENTITY_DELEGATED,
    IDENTITY_STATE,
    IDENTITY_SET,
    MAILBOX_THREAD_GET,
    MAILBOX_THREAD_CHANGES,
    MAILBOX_SEARCH_SNIPPET,
    MAILBOX_GET,
    MAILBOX_QUERY,
    MAILBOX_CHANGES,
    MAILBOX_QUERY_CHANGES,
    MAILBOX_SET,
    MESSAGES_OWNED_MESSAGE,
    MESSAGES_SET_FOCUS,
    MESSAGES_ZIP_SOURCE,
    MESSAGES_UNSUBSCRIBE_SOURCE,
    MESSAGES_RECORD_UNSUBSCRIBE,
    PUSH_STATE_MAIL,
    PUSH_STATE_CALENDARS,
    PUSH_STATE_ADDRESSBOOKS,
    PUSH_STATE_TASKS,
    SESSION_DELEGATED,
    SESSION_EFFECTIVE_CAPS,
    SESSION_PURGE_DAYS,
    SESSION_BRANDING,
    SESSION_HELP_EMAIL,
    SESSION_FEATURE_TOGGLES,
    SESSION_SOD_CLASS,
    SESSION_REGISTER_DEVICE,
    SESSION_DEVICE_CAPS,
    SESSION_PERMISSIONS,
    SET_SEEN,
    SET_SEEN_LOOKUP_LOCK,
    SET_SEEN_LOOKUP,
    SUBMISSION_GET,
    SUBMISSION_QUERY,
    SUBMISSION_CANCEL,
    SUBMISSION_SET,
    SUBMISSION_PRELOCK_USER,
    SUBMISSION_PRELOCK_MAILBOX,
    SUBMISSION_LOCK_DRAFT,
    SUBMISSION_UPDATE_DRAFT_SIZE,
    SUBMISSION_SET_WITH_NOT_CREATED,
    SUBMISSION_RESTORE_DRAFT_SIZE,
    SUBMISSION_UNDO,
    SUBMISSION_RECALL_SOURCE,
    SUBMISSION_SENDER_ALIAS,
    SUBMISSION_RECALL,
    SUBMISSION_HAS_ATTACHMENTS,
];

#[cfg(test)]
pub(crate) const FAMILY_CONTRACTS: &[(&str, &SqlContract)] = &[
    ("FAMILY_JMAP_ADDRESSBOOK_GET", &FAMILY_JMAP_ADDRESSBOOK_GET),
    (
        "FAMILY_JMAP_ADDRESSBOOK_CHANGES",
        &FAMILY_JMAP_ADDRESSBOOK_CHANGES,
    ),
    (
        "FAMILY_JMAP_ADDRESSBOOK_SET_CREATE",
        &FAMILY_JMAP_ADDRESSBOOK_SET_CREATE,
    ),
    (
        "FAMILY_JMAP_ADDRESSBOOK_SET_UPDATE",
        &FAMILY_JMAP_ADDRESSBOOK_SET_UPDATE,
    ),
    (
        "FAMILY_JMAP_ADDRESSBOOK_SET_DESTROY",
        &FAMILY_JMAP_ADDRESSBOOK_SET_DESTROY,
    ),
    (
        "FAMILY_JMAP_CONTACT_GROUP_GET",
        &FAMILY_JMAP_CONTACT_GROUP_GET,
    ),
    (
        "FAMILY_JMAP_CONTACT_GROUP_QUERY",
        &FAMILY_JMAP_CONTACT_GROUP_QUERY,
    ),
    (
        "FAMILY_JMAP_CONTACT_GROUP_SET_CREATE",
        &FAMILY_JMAP_CONTACT_GROUP_SET_CREATE,
    ),
    (
        "FAMILY_JMAP_CONTACT_GROUP_SET_UPDATE",
        &FAMILY_JMAP_CONTACT_GROUP_SET_UPDATE,
    ),
    (
        "FAMILY_JMAP_CONTACT_GROUP_SET_DESTROY",
        &FAMILY_JMAP_CONTACT_GROUP_SET_DESTROY,
    ),
    (
        "FAMILY_CONTACT_GROUP_MEMBERS_SET",
        &FAMILY_CONTACT_GROUP_MEMBERS_SET,
    ),
    ("FAMILY_EXPAND_CONTACT_GROUP", &FAMILY_EXPAND_CONTACT_GROUP),
    ("FAMILY_JMAP_CALENDAR_GET", &FAMILY_JMAP_CALENDAR_GET),
    (
        "FAMILY_JMAP_CALENDAR_CHANGES",
        &FAMILY_JMAP_CALENDAR_CHANGES,
    ),
    (
        "FAMILY_JMAP_CALENDAR_SET_UPDATE",
        &FAMILY_JMAP_CALENDAR_SET_UPDATE,
    ),
    (
        "FAMILY_JMAP_CALENDAR_SHARE_GET",
        &FAMILY_JMAP_CALENDAR_SHARE_GET,
    ),
    (
        "FAMILY_JMAP_CALENDAR_SHARE_SET",
        &FAMILY_JMAP_CALENDAR_SHARE_SET,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_GET",
        &FAMILY_JMAP_CALENDAR_EVENT_GET,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_QUERY",
        &FAMILY_JMAP_CALENDAR_EVENT_QUERY,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_CHANGES",
        &FAMILY_JMAP_CALENDAR_EVENT_CHANGES,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_SET_CREATE",
        &FAMILY_JMAP_CALENDAR_EVENT_SET_CREATE,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_SET_UPDATE",
        &FAMILY_JMAP_CALENDAR_EVENT_SET_UPDATE,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_SET_DESTROY",
        &FAMILY_JMAP_CALENDAR_EVENT_SET_DESTROY,
    ),
    (
        "FAMILY_CALENDAR_FINALIZE_CREATE_BOOKINGS",
        &FAMILY_CALENDAR_FINALIZE_CREATE_BOOKINGS,
    ),
    (
        "FAMILY_CALENDAR_FINALIZE_CREATE_INVITES",
        &FAMILY_CALENDAR_FINALIZE_CREATE_INVITES,
    ),
    ("FAMILY_CALENDAR_IMPORT_ICS", &FAMILY_CALENDAR_IMPORT_ICS),
    ("FAMILY_CALENDAR_FREE_BUSY", &FAMILY_CALENDAR_FREE_BUSY),
    (
        "FAMILY_CALENDAR_FIND_FREE_SLOTS",
        &FAMILY_CALENDAR_FIND_FREE_SLOTS,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_RSVP",
        &FAMILY_JMAP_CALENDAR_EVENT_RSVP,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_COUNTER",
        &FAMILY_JMAP_CALENDAR_EVENT_COUNTER,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_SET_OCCURRENCE",
        &FAMILY_JMAP_CALENDAR_EVENT_SET_OCCURRENCE,
    ),
    (
        "FAMILY_JMAP_CALENDAR_RESOURCE_LIST",
        &FAMILY_JMAP_CALENDAR_RESOURCE_LIST,
    ),
    (
        "FAMILY_JMAP_CALENDAR_EVENT_SEND_UPDATE",
        &FAMILY_JMAP_CALENDAR_EVENT_SEND_UPDATE,
    ),
    ("FAMILY_JMAP_CONTACT_GET", &FAMILY_JMAP_CONTACT_GET),
    ("FAMILY_JMAP_CONTACT_QUERY", &FAMILY_JMAP_CONTACT_QUERY),
    ("FAMILY_JMAP_CONTACT_CHANGES", &FAMILY_JMAP_CONTACT_CHANGES),
    (
        "FAMILY_JMAP_CONTACTCARD_SET_CREATE",
        &FAMILY_JMAP_CONTACTCARD_SET_CREATE,
    ),
    (
        "FAMILY_JMAP_CONTACTCARD_SET_UPDATE",
        &FAMILY_JMAP_CONTACTCARD_SET_UPDATE,
    ),
    (
        "FAMILY_JMAP_CONTACTCARD_SET_DESTROY",
        &FAMILY_JMAP_CONTACTCARD_SET_DESTROY,
    ),
    (
        "FAMILY_CONTACT_FIND_DUPLICATES",
        &FAMILY_CONTACT_FIND_DUPLICATES,
    ),
    ("FAMILY_CONTACT_MERGE", &FAMILY_CONTACT_MERGE),
    ("FAMILY_GAL_SEARCH", &FAMILY_GAL_SEARCH),
    ("FAMILY_DIRECTORY_TREE", &FAMILY_DIRECTORY_TREE),
    ("FAMILY_DIRECTORY_MEMBERS", &FAMILY_DIRECTORY_MEMBERS),
    ("FAMILY_DIRECTORY_SEARCH", &FAMILY_DIRECTORY_SEARCH),
    (
        "FAMILY_CONTINUITY_CONTEXT_ISSUE",
        &FAMILY_CONTINUITY_CONTEXT_ISSUE,
    ),
    (
        "FAMILY_CONTINUITY_CLIENT_WITNESS_RECORD",
        &FAMILY_CONTINUITY_CLIENT_WITNESS_RECORD,
    ),
    ("FAMILY_MAIL_DRAFT_GET", &FAMILY_MAIL_DRAFT_GET),
    (
        "FAMILY_MAIL_DRAFT_SESSION_OPEN",
        &FAMILY_MAIL_DRAFT_SESSION_OPEN,
    ),
    (
        "FAMILY_MAIL_DRAFT_LEASE_ACTION",
        &FAMILY_MAIL_DRAFT_LEASE_ACTION,
    ),
    (
        "FAMILY_MAIL_DRAFT_REVISION_ACCEPT",
        &FAMILY_MAIL_DRAFT_REVISION_ACCEPT,
    ),
    ("FAMILY_MAIL_DRAFT_REPLACE", &FAMILY_MAIL_DRAFT_REPLACE),
    ("FAMILY_MAIL_COMMENT_GET", &FAMILY_MAIL_COMMENT_GET),
    ("FAMILY_MAIL_COMMENT_SET", &FAMILY_MAIL_COMMENT_SET),
    ("FAMILY_MAIL_WORK_GET", &FAMILY_MAIL_WORK_GET),
    ("FAMILY_MAIL_WORK_CHANGES", &FAMILY_MAIL_WORK_CHANGES),
    ("FAMILY_MAIL_WORK_SET", &FAMILY_MAIL_WORK_SET),
    (
        "FAMILY_MAIL_WORK_ACTION_ENQUEUE",
        &FAMILY_MAIL_WORK_ACTION_ENQUEUE,
    ),
    (
        "FAMILY_MAIL_WORK_COLLABORATORS_GET",
        &FAMILY_MAIL_WORK_COLLABORATORS_GET,
    ),
    (
        "FAMILY_MAIL_WORK_SLA_POLICY_GET",
        &FAMILY_MAIL_WORK_SLA_POLICY_GET,
    ),
    (
        "FAMILY_MAIL_WORK_SLA_POLICY_SET",
        &FAMILY_MAIL_WORK_SLA_POLICY_SET,
    ),
    (
        "FAMILY_MAIL_WORK_NOTIFICATION_PREFERENCES_GET",
        &FAMILY_MAIL_WORK_NOTIFICATION_PREFERENCES_GET,
    ),
    (
        "FAMILY_MAIL_WORK_NOTIFICATION_PREFERENCES_SET",
        &FAMILY_MAIL_WORK_NOTIFICATION_PREFERENCES_SET,
    ),
    (
        "FAMILY_MAIL_WORK_METRICS_GET",
        &FAMILY_MAIL_WORK_METRICS_GET,
    ),
    ("FAMILY_REMINDERS_GET", &FAMILY_REMINDERS_GET),
    ("FAMILY_REMINDER_DISMISS_ALL", &FAMILY_REMINDER_DISMISS_ALL),
    ("FAMILY_REMINDER_DISMISS", &FAMILY_REMINDER_DISMISS),
    ("FAMILY_REMINDER_SNOOZE", &FAMILY_REMINDER_SNOOZE),
    ("FAMILY_JMAP_TASK_GET", &FAMILY_JMAP_TASK_GET),
    ("FAMILY_JMAP_TASK_QUERY", &FAMILY_JMAP_TASK_QUERY),
    ("FAMILY_JMAP_TASK_CHANGES", &FAMILY_JMAP_TASK_CHANGES),
    ("FAMILY_TASK_ACTIVITY_LIST", &FAMILY_TASK_ACTIVITY_LIST),
    ("FAMILY_TASK_COMMENT_CREATE", &FAMILY_TASK_COMMENT_CREATE),
    ("FAMILY_JMAP_TASK_SET_CREATE", &FAMILY_JMAP_TASK_SET_CREATE),
    ("FAMILY_JMAP_TASK_SET_UPDATE", &FAMILY_JMAP_TASK_SET_UPDATE),
    (
        "FAMILY_JMAP_TASK_SET_DESTROY",
        &FAMILY_JMAP_TASK_SET_DESTROY,
    ),
    ("FAMILY_SAVED_SEARCH_LIST", &FAMILY_SAVED_SEARCH_LIST),
    ("FAMILY_SAVED_SEARCH_SET", &FAMILY_SAVED_SEARCH_SET),
    ("FAMILY_SAVED_SEARCH_DELETE", &FAMILY_SAVED_SEARCH_DELETE),
    ("FAMILY_QUICK_STEP_LIST", &FAMILY_QUICK_STEP_LIST),
    ("FAMILY_QUICK_STEP_DELETE", &FAMILY_QUICK_STEP_DELETE),
    ("FAMILY_QUICK_STEP_SET", &FAMILY_QUICK_STEP_SET),
    ("FAMILY_EMAIL_TEMPLATE_LIST", &FAMILY_EMAIL_TEMPLATE_LIST),
    ("FAMILY_EMAIL_TEMPLATE_SET", &FAMILY_EMAIL_TEMPLATE_SET),
    (
        "FAMILY_EMAIL_TEMPLATE_DELETE",
        &FAMILY_EMAIL_TEMPLATE_DELETE,
    ),
];
