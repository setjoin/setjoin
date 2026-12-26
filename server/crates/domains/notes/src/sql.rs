//! Static typed SQL contract catalog for `setjoin-notes` (E03 / #999).
//! Every statement is listed here; domain code never formats SQL.
use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type};

const JSON_TEXT: &[ColumnSpec] = &[ColumnSpec::unnamed(Type::TEXT)];
const JSON_OPTIONAL: &[ColumnSpec] = &[ColumnSpec::unnamed(Type::TEXT)];

/// `feature.notes` runtime gate; missing row fails closed to false.
pub const FEATURE_ENABLED: SqlContract = SqlContract {
    id: "notes.feature_enabled",
    domain: "notes",
    sql: "SELECT coalesce((SELECT enabled FROM feature_toggles WHERE key=$1),false)",
    params: &[Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::AuthPreScope,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

/// Fail-closed Notes app entitlement (explicit row + enabled toggle required).
pub const APP_ENTITLED: SqlContract = SqlContract {
    id: "notes.app_entitled",
    domain: "notes",
    sql: "SELECT check_user_app_entitlement($1::bigint,'notes')",
    params: &[Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const NOTEBOOKS_LIST: SqlContract = SqlContract {
    id: "notes.notebooks_list",
    domain: "notes",
    sql: "SELECT notes_notebooks_list($1::bigint)::text",
    params: &[Type::INT8],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const TREE: SqlContract = SqlContract {
    id: "notes.tree",
    domain: "notes",
    sql: "SELECT notes_tree($1::bigint,$2::text::uuid)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: JSON_OPTIONAL,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_GET: SqlContract = SqlContract {
    id: "notes.page_get",
    domain: "notes",
    sql: "SELECT notes_page_get($1::bigint,$2::text::uuid)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: JSON_OPTIONAL,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SEARCH: SqlContract = SqlContract {
    id: "notes.search",
    domain: "notes",
    sql: "SELECT notes_search($1::bigint,$2::text,$3::text::uuid,$4::text::uuid,$5::text,$6::integer,$7::text)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const NOTEBOOK_CREATE: SqlContract = SqlContract {
    id: "notes.notebook_create",
    domain: "notes",
    sql: "SELECT notes_notebook_create($1::bigint,$2::text,$3::text::uuid,$4::text,$5::text,$6::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const NOTEBOOK_RENAME: SqlContract = SqlContract {
    id: "notes.notebook_rename",
    domain: "notes",
    sql: "SELECT notes_notebook_rename($1::bigint,$2::text::uuid,$3::text,$4::text::uuid,$5::text,$6::text,$7::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const NOTEBOOK_DELETE: SqlContract = SqlContract {
    id: "notes.notebook_delete",
    domain: "notes",
    sql: "SELECT notes_notebook_delete($1::bigint,$2::text::uuid,$3::text::uuid,$4::text,$5::text,$6::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SECTION_CREATE: SqlContract = SqlContract {
    id: "notes.section_create",
    domain: "notes",
    sql: "SELECT notes_section_create($1::bigint,$2::text::uuid,$3::text,$4::text::uuid,$5::text,$6::text,$7::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SECTION_RENAME: SqlContract = SqlContract {
    id: "notes.section_rename",
    domain: "notes",
    sql: "SELECT notes_section_rename($1::bigint,$2::text::uuid,$3::text,$4::text::uuid,$5::text,$6::text,$7::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SECTION_DELETE: SqlContract = SqlContract {
    id: "notes.section_delete",
    domain: "notes",
    sql: "SELECT notes_section_delete($1::bigint,$2::text::uuid,$3::text::uuid,$4::text,$5::text,$6::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_CREATE: SqlContract = SqlContract {
    id: "notes.page_create",
    domain: "notes",
    sql: "SELECT notes_page_create($1::bigint,$2::text::uuid,$3::text,$4::text::jsonb,$5::text::uuid,$6::text::uuid,$7::text::uuid,$8::text::uuid,$9::text,$10::text,$11::text::inet)::text",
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
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const QUICK_PAGE_CREATE: SqlContract = SqlContract {
    id: "notes.quick_page_create",
    domain: "notes",
    sql: "SELECT notes_quick_page_create($1::bigint,$2::text,$3::text::jsonb,$4::text[],$5::text,$6::text::uuid,$7::text,$8::text,$9::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_SAVE: SqlContract = SqlContract {
    id: "notes.page_save",
    domain: "notes",
    sql: "SELECT notes_page_save($1::bigint,$2::text::uuid,$3::bigint,$4::text,$5::text::jsonb,$6::text[],$7::text,$8::text::uuid,$9::text,$10::text,$11::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_MOVE: SqlContract = SqlContract {
    id: "notes.page_move",
    domain: "notes",
    sql: "SELECT notes_page_move($1::bigint,$2::text::uuid,$3::text::uuid,$4::text::uuid,$5::text::uuid,$6::text::uuid,$7::bigint,$8::bigint,$9::text::uuid,$10::text,$11::text,$12::text::inet,$13::bigint)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT8,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_COPY: SqlContract = SqlContract {
    id: "notes.page_copy",
    domain: "notes",
    sql: "SELECT notes_page_copy($1::bigint,$2::text::uuid,$3::text::uuid,$4::text::uuid,$5::text,$6::text::uuid,$7::text,$8::text,$9::text::inet)::text",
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
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_DELETE: SqlContract = SqlContract {
    id: "notes.page_delete",
    domain: "notes",
    sql: "SELECT notes_page_delete($1::bigint,$2::text::uuid,$3::text::uuid,$4::text,$5::text,$6::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const QUICK_LIST: SqlContract = SqlContract {
    id: "notes.quick_list",
    domain: "notes",
    sql: "SELECT notes_quick_list($1::bigint,$2::text,$3::integer,$4::text)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT4, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const QUICK_PAGE_FROM_MAIL: SqlContract = SqlContract {
    id: "notes.quick_page_from_mail",
    domain: "notes",
    sql: "SELECT notes_quick_page_from_mail($1::bigint,$2::bigint,$3::bigint,$4::text::timestamptz,$5::text,$6::text::jsonb,$7::text[],$8::text,$9::text::uuid,$10::text,$11::text,$12::text::inet)::text",
    params: &[
        Type::INT8,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT_ARRAY,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_GET_BY_MAIL: SqlContract = SqlContract {
    id: "notes.page_get_by_mail",
    domain: "notes",
    sql: "SELECT notes_page_get_by_mail($1::bigint,$2::bigint,$3::bigint,$4::text::timestamptz)::text",
    params: &[Type::INT8, Type::INT8, Type::INT8, Type::TEXT],
    columns: JSON_OPTIONAL,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_MAIL_REF_ATTACH: SqlContract = SqlContract {
    id: "notes.page_mail_ref_attach",
    domain: "notes",
    sql: "SELECT notes_page_mail_ref_attach($1::bigint,$2::text::uuid,$3::bigint,$4::bigint,$5::text::timestamptz,$6::text::uuid,$7::text,$8::text,$9::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::INT8,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_MAIL_REF_DETACH: SqlContract = SqlContract {
    id: "notes.page_mail_ref_detach",
    domain: "notes",
    sql: "SELECT notes_page_mail_ref_detach($1::bigint,$2::text::uuid,$3::text::uuid,$4::text::uuid,$5::text,$6::text,$7::text::inet)::text",
    params: &[
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
    ],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SHARED_NOTEBOOK_CREATE: SqlContract = SqlContract {
    id: "notes.shared_notebook_create",
    domain: "notes",
    sql: "SELECT notes_shared_notebook_create($1::bigint,$2::text,$3::text::uuid,$4::text,$5::text,$6::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MEMBER_SET: SqlContract = SqlContract {
    id: "notes.member_set",
    domain: "notes",
    sql: "SELECT notes_member_set($1::bigint,$2::text::uuid,$3::bigint,$4::text,$5::boolean,$6::bigint,$7::text::uuid,$8::text,$9::text,$10::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::BOOL, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MEMBER_REVOKE: SqlContract = SqlContract {
    id: "notes.member_revoke",
    domain: "notes",
    sql: "SELECT notes_member_revoke($1::bigint,$2::text::uuid,$3::bigint,$4::bigint,$5::text::uuid,$6::text,$7::text,$8::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT8, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_SHARE_COPY: SqlContract = SqlContract {
    id: "notes.page_share_copy",
    domain: "notes",
    sql: "SELECT notes_page_share_copy($1::bigint,$2::text::uuid,$3::text::uuid,$4::bigint,$5::bigint,$6::boolean,$7::text[]::uuid[],$8::text::uuid,$9::text,$10::text,$11::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT8, Type::INT8, Type::BOOL, Type::TEXT_ARRAY, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const PAGE_CREATE_ATTACHED: SqlContract = SqlContract {
    id: "notes.page_create_attached",
    domain: "notes",
    sql: "SELECT notes_page_create_attached($1::bigint,$2::text::uuid,$3::text::jsonb,$4::text::jsonb,$5::text::uuid,$6::text,$7::text,$8::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ATTACHMENT_ADD: SqlContract = SqlContract {
    id: "notes.attachment_add",
    domain: "notes",
    sql: "SELECT notes_attachment_add($1::bigint,$2::text::uuid,$3::bigint,$4::text::jsonb,$5::text::uuid,$6::text,$7::text,$8::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ATTACHMENT_REMOVE: SqlContract = SqlContract {
    id: "notes.attachment_remove",
    domain: "notes",
    sql: "SELECT notes_attachment_remove($1::bigint,$2::text::uuid,$3::text::uuid,$4::bigint,$5::text::uuid,$6::text,$7::text,$8::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const MEMBERS_LIST: SqlContract = SqlContract {
    id: "notes.members_list",
    domain: "notes",
    sql: "SELECT notes_members_list($1::bigint,$2::text::uuid)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ATTACHMENTS_LIST: SqlContract = SqlContract {
    id: "notes.attachments_list",
    domain: "notes",
    sql: "SELECT notes_attachments_list($1::bigint,$2::text::uuid)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ATTACHMENT_RESOLVE: SqlContract = SqlContract {
    id: "notes.attachment_resolve",
    domain: "notes",
    sql: "SELECT notes_attachment_resolve($1::bigint,$2::text::uuid,$3::text::uuid,$4::text)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ATTACHMENT_DOWNLOAD: SqlContract = SqlContract {
    id: "notes.attachment_download",
    domain: "notes",
    sql:
        "SELECT notes_attachment_download($1::bigint,$2::text::uuid,$3::text::uuid,$4::text)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const AUTHORIZED_REPLAY: SqlContract = SqlContract {
    id: "notes.authorized_replay",
    domain: "notes",
    sql: "SELECT notes_authorized_replay($1::bigint,$2::text::uuid,$3::text,$4::text,$5::text::jsonb)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const UPLOAD_ALLOWED: SqlContract = SqlContract {
    id: "notes.upload_allowed",
    domain: "notes",
    sql: "SELECT CASE WHEN $3::boolean THEN EXISTS (
            SELECT 1 FROM notes_sections s
            JOIN notes_notebooks n ON n.id = s.notebook_id AND n.owner_user_id = $1::bigint
            WHERE s.id = $2::text::uuid AND NOT s.is_default AND n.kind = 'standard'
            AND notes_notebook_role($1::bigint, s.notebook_id) = 'owner'
            AND notes_attachment_access($1::bigint, s.notebook_id)
        ) ELSE EXISTS (
            SELECT 1 FROM notes_pages p WHERE p.id = $2::text::uuid
            AND notes_notebook_role($1::bigint, p.notebook_id) IN ('owner','editor')
            AND notes_attachment_access($1::bigint, p.notebook_id)
        ) END",
    params: &[Type::INT8, Type::TEXT, Type::BOOL],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IMPORT_BATCH_CREATE: SqlContract = SqlContract {
    id: "notes.import_batch_create",
    domain: "notes",
    sql: "SELECT notes_import_batch_create($1::bigint,$2::text::jsonb,$3::text,$4::text::uuid,$5::text,$6::text,$7::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IMPORT_BATCHES_LIST: SqlContract = SqlContract {
    id: "notes.import_batches_list",
    domain: "notes",
    sql: "SELECT notes_import_batches_list($1::bigint,$2::integer,$3::text::uuid)::text",
    params: &[Type::INT8, Type::INT4, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IMPORT_BATCH_GET: SqlContract = SqlContract {
    id: "notes.import_batch_get",
    domain: "notes",
    sql: "SELECT notes_import_batch_get($1::bigint,$2::text::uuid)::text",
    params: &[Type::INT8, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IMPORT_BATCH_RUN: SqlContract = SqlContract {
    id: "notes.import_batch_run",
    domain: "notes",
    sql: "SELECT notes_import_batch_run($1::bigint,$2::text::uuid,$3::bigint,$4::integer,$5::text::uuid,$6::text,$7::text,$8::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT8, Type::INT4, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IMPORT_BATCH_CANCEL: SqlContract = SqlContract {
    id: "notes.import_batch_cancel",
    domain: "notes",
    sql: "SELECT notes_import_batch_cancel($1::bigint,$2::text::uuid,$3::bigint,$4::text::uuid,$5::text,$6::text,$7::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IMPORT_ITEMS_LIST: SqlContract = SqlContract {
    id: "notes.import_items_list",
    domain: "notes",
    sql: "SELECT notes_import_items_list($1::bigint,$2::text::uuid,$3::text,$4::integer,$5::integer)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT4, Type::INT4],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IMPORT_ITEM_CORRECT: SqlContract = SqlContract {
    id: "notes.import_item_correct",
    domain: "notes",
    sql: "SELECT notes_import_item_correct($1::bigint,$2::text::uuid,$3::text::uuid,$4::bigint,$5::text::jsonb,$6::text::uuid,$7::text,$8::text,$9::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const IMPORT_ITEM_RESOLVE: SqlContract = SqlContract {
    id: "notes.import_item_resolve",
    domain: "notes",
    sql: "SELECT notes_import_item_resolve($1::bigint,$2::text::uuid,$3::text::uuid,$4::bigint,$5::text,$6::bigint,$7::text::uuid,$8::text,$9::text,$10::text::inet)::text",
    params: &[Type::INT8, Type::TEXT, Type::TEXT, Type::INT8, Type::TEXT, Type::INT8, Type::TEXT, Type::TEXT, Type::TEXT, Type::TEXT],
    columns: JSON_TEXT,
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SQL_CONTRACTS: &[SqlContract] = &[
    FEATURE_ENABLED,
    APP_ENTITLED,
    NOTEBOOKS_LIST,
    TREE,
    PAGE_GET,
    SEARCH,
    NOTEBOOK_CREATE,
    NOTEBOOK_RENAME,
    NOTEBOOK_DELETE,
    SECTION_CREATE,
    SECTION_RENAME,
    SECTION_DELETE,
    PAGE_CREATE,
    QUICK_PAGE_CREATE,
    PAGE_SAVE,
    PAGE_MOVE,
    PAGE_COPY,
    PAGE_DELETE,
    QUICK_LIST,
    QUICK_PAGE_FROM_MAIL,
    PAGE_GET_BY_MAIL,
    PAGE_MAIL_REF_ATTACH,
    PAGE_MAIL_REF_DETACH,
    SHARED_NOTEBOOK_CREATE,
    MEMBER_SET,
    MEMBER_REVOKE,
    PAGE_SHARE_COPY,
    PAGE_CREATE_ATTACHED,
    ATTACHMENT_ADD,
    ATTACHMENT_REMOVE,
    MEMBERS_LIST,
    ATTACHMENTS_LIST,
    ATTACHMENT_RESOLVE,
    ATTACHMENT_DOWNLOAD,
    AUTHORIZED_REPLAY,
    UPLOAD_ALLOWED,
    IMPORT_BATCH_CREATE,
    IMPORT_BATCHES_LIST,
    IMPORT_BATCH_GET,
    IMPORT_BATCH_RUN,
    IMPORT_BATCH_CANCEL,
    IMPORT_ITEMS_LIST,
    IMPORT_ITEM_CORRECT,
    IMPORT_ITEM_RESOLVE,
];
