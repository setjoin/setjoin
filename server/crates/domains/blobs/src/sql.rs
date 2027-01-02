//! Static typed SQL contract catalog for `setjoin-blobs` (F16).
use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type};

pub const BLOB_OWNED: SqlContract = SqlContract {
    id: "blobs.blob_owned",
    domain: "blobs",
    sql: "SELECT EXISTS (SELECT 1 FROM message_attachments ma \
         JOIN messages m ON m.id=ma.message_id AND m.received_at=ma.received_at \
         JOIN mailboxes mb ON mb.id=m.mailbox_id \
         WHERE ma.blob_sha256=$1 AND mb.user_id=$2) \
         OR EXISTS (SELECT 1 FROM contacts c \
         JOIN addressbooks ab ON ab.id=c.addressbook_id \
         JOIN mailboxes mb ON mb.id=ab.mailbox_id \
         WHERE c.avatar_sha256=$1 AND mb.user_id=$2 AND blob_uploaded_by($2,$1))",
    params: &[Type::TEXT, Type::INT8],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ACCOUNT_UPLOAD: SqlContract = SqlContract {
    id: "blobs.account_upload",
    domain: "blobs",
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

pub const COMPLETE_PROMOTE_RECOVER: SqlContract = SqlContract {
    id: "blobs.complete_promote_recover",
    domain: "blobs",
    sql: "SELECT public.blob_promote_recover_complete($1,$2,$3)",
    params: &[Type::INT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ATTACHMENT_METADATA: SqlContract = SqlContract {
    id: "blobs.attachment_metadata",
    domain: "blobs",
    sql: "SELECT b.size_bytes,COALESCE(b.content_type,'application/octet-stream') FROM blobs b WHERE b.sha256=$1 AND b.size_bytes BETWEEN 0 AND 8589934592 AND public.mail_attachment_readable(b.sha256,$2,$3)",
    params: &[Type::TEXT, Type::INT8, Type::INT8],
    columns: &[
        ColumnSpec::named("size_bytes", Type::INT8),
        ColumnSpec::unnamed(Type::TEXT),
    ],
    scope: SqlScope::WorkerBypass,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const SQL_CONTRACTS: &[SqlContract] = &[
    BLOB_OWNED,
    ACCOUNT_UPLOAD,
    COMPLETE_PROMOTE_RECOVER,
    ATTACHMENT_METADATA,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_contracts_exclude_retired_gc_dependencies() {
        for required in [
            BLOB_OWNED,
            ACCOUNT_UPLOAD,
            COMPLETE_PROMOTE_RECOVER,
            ATTACHMENT_METADATA,
        ] {
            assert!(SQL_CONTRACTS.contains(&required), "{}", required.id);
        }
        for contract in SQL_CONTRACTS {
            let sql = contract.sql.to_ascii_lowercase();
            for retired in [
                "ref_count",
                "blob_cleanup_queue",
                "blob_gc_shadow_reconcile",
            ] {
                assert!(!sql.contains(retired), "{} uses {retired}", contract.id);
            }
        }
    }

    #[test]
    fn upload_and_recovery_bind_the_staging_key() {
        for (contract, statement, arity) in [
            (
                ACCOUNT_UPLOAD,
                "SELECT blob_upload_account($1,$2,$3,$4,$5,$6,$7,$8)::text",
                8,
            ),
            (
                COMPLETE_PROMOTE_RECOVER,
                "SELECT public.blob_promote_recover_complete($1,$2,$3)",
                3,
            ),
        ] {
            assert_eq!(contract.scope, SqlScope::UserScoped);
            assert_eq!(contract.sql, statement);
            assert_eq!(contract.params.len(), arity);
            assert_eq!(contract.params.last(), Some(&Type::TEXT));
        }
    }
}
