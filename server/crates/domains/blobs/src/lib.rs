//! Blob and attachment family contracts.
#![forbid(unsafe_code)]

pub mod content;
pub mod gc;
pub mod http;
pub mod retention;
pub mod sql;
pub mod store;
pub use sql::SQL_CONTRACTS;

use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{Digest, OperationId},
};
use setjoin_pg::{CommandOutcome, ReceiptCommand, Row, StatementFailure};
use sha2::{Digest as _, Sha256};

fn deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}

fn envelope(user: &UserPrincipal, operation: [u8; 16], payload: &str) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor: user.user(),
            scope: ResourceScope::User(user.user()),
            generation: user.generation(),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload.as_bytes()).into()),
        command: (),
    }
}

pub fn decode_blob_owned(rows: &[Row]) -> Result<bool, StatementFailure> {
    rows.first()
        .and_then(|row| row.try_get(0).ok())
        .ok_or_else(|| StatementFailure {
            hint: None,
            sqlstate: None,
            message: "blob ownership returned no boolean".into(),
        })
}

/// The frozen PUT transaction: admission, caller charge, GC reactivation, and
/// durable staging promote recovery (#243/#550/#551).
#[allow(clippy::too_many_arguments)]
pub async fn account_upload(
    factory: &TxFactory,
    user: &UserPrincipal,
    hash: &str,
    reference: &str,
    size: i64,
    content_type: &str,
    staging_key: Option<&str>,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let actor = user.user().get();
    let env = envelope(
        user,
        operation,
        &format!("blob.put:{hash}:{size}:{content_type}"),
    );
    let grace: i32 = std::env::var("BLOB_RECLAIM_GRACE_MINUTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(1440);
    let quota: i64 = std::env::var("BLOB_USER_QUOTA_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::ACCOUNT_UPLOAD,
            &[
                &actor,
                &hash,
                &reference,
                &size,
                &content_type,
                &grace,
                &quota,
                &staging_key,
            ],
            Some(ReceiptCommand {
                family: "F16",
                command: "blob_upload_account",
            }),
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get(0).ok())
                    .ok_or_else(|| StatementFailure {
                        hint: None,
                        sqlstate: None,
                        message: "invalid blob accounting result".into(),
                    })
            },
        )
        .await
}

/// Cancels a pending `blob.promote_recover` item iff still unleased and matching
/// `(hash, staging_key)`. Returns `true` when safe for caller to delete staging.
pub async fn complete_promote_recover(
    factory: &TxFactory,
    user: &UserPrincipal,
    work_item_id: i64,
    hash: &str,
    staging_key: &str,
    operation: [u8; 16],
) -> Result<bool, StatementFailure> {
    let env = envelope(
        user,
        operation,
        &format!("blob.promote_recover.complete:{work_item_id}:{hash}"),
    );
    match factory
        .run_user_write_contract_pipelined(
            user,
            &env,
            deadline(),
            &sql::COMPLETE_PROMOTE_RECOVER,
            &[&work_item_id, &hash, &staging_key],
            None,
            |rows| {
                Ok(rows
                    .first()
                    .and_then(|r| r.try_get::<_, bool>(0).ok())
                    .unwrap_or(false))
            },
        )
        .await
    {
        CommandOutcome::Committed(done) => Ok(done),
        CommandOutcome::RolledBack(_) | CommandOutcome::Unknown { .. } => Ok(false),
    }
}

pub fn decode_attachment_metadata(rows: &[Row]) -> Option<(i64, String)> {
    rows.first().map(|r| (r.get(0), r.get(1)))
}
