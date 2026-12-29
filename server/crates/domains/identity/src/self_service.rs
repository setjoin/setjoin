//! Mailserver-local F21 self-service queries. The verified principal is the owner;
//! HTTP input can never construct it. Contract: ../SELF_SERVICE.md.
pub mod migration_receipt;

use crate::issuance::object;
use crate::sql;
use serde_json::json;
use setjoin_authz::principals::{MutateCapability, ReadCapability, TxFactory, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{Digest, OperationId},
};
use setjoin_pg::{CommandOutcome, StatementFailure};
use sha2::{Digest as _, Sha256};
use std::time::{Duration, Instant};

fn user_envelope(user: &UserPrincipal, operation: [u8; 16], tag: &str) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor: user.user(),
            scope: ResourceScope::User(user.user()),
            generation: user.generation(),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(tag.as_bytes()).into()),
        command: (),
    }
}

fn default_deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

/// Public certificate metadata only; the SELECT never reads private_key_enc.
pub struct UserCertificate {
    pub id: i64,
    pub label: String,
    pub pem: String,
    pub is_default: bool,
}

/// Parse an uploaded private key DER blob with OpenSSL; no private arithmetic is implemented.
pub fn smime_private_key_parses(der: &[u8]) -> bool {
    use openssl::{
        nid::Nid,
        pkey::{Id, PKey},
    };
    let Ok(key) = PKey::private_key_from_der(der) else {
        return false;
    };
    match key.id() {
        Id::RSA => key.rsa().and_then(|rsa| rsa.check_key()).unwrap_or(false),
        Id::EC => key.ec_key().ok().is_some_and(|ec| {
            matches!(
                ec.group().curve_name(),
                Some(Nid::SECP224R1 | Nid::X9_62_PRIME256V1 | Nid::SECP384R1 | Nid::SECP521R1)
            )
        }),
        Id::ED25519 | Id::X25519 => true,
        _ => false,
    }
}

/// Verify that a DER-encoded X.509 certificate's public key matches the DER-encoded
/// private key (#327).
pub fn smime_cert_matches_key(cert_der: &[u8], key_der: &[u8]) -> bool {
    use openssl::{pkey::PKey, x509::X509};
    let Ok(cert) = X509::from_der(cert_der) else {
        return false;
    };
    let Ok(cert_pub) = cert.public_key() else {
        return false;
    };
    let Ok(priv_key) = PKey::private_key_from_der(key_der) else {
        return false;
    };
    cert_pub.public_eq(&priv_key)
}

// The owner exists even before the first certificate. All three mutations must
// acquire this lock before taking a snapshot of the owner's certificates.
async fn lock_certificate_owner(
    tx: &mut setjoin_pg::UserTx<setjoin_pg::ReadWrite>,
    user: i64,
) -> Result<(), StatementFailure> {
    let rows = tx
        .query_contract(&sql::SELF_CERTIFICATE_OWNER_LOCK, &[&user])
        .await?;
    match rows.as_slice() {
        [row] if row.try_get::<_, i64>(0).ok() == Some(user) => Ok(()),
        _ => Err(StatementFailure {
            sqlstate: None,
            message: "certificate owner unavailable".into(),
            hint: None,
        }),
    }
}

/// Upload is one owned upsert. The key is encrypted
/// by pgcrypto under the executor's trusted configuration GUC, never a body key.
#[allow(clippy::too_many_arguments)]
pub async fn user_certificate_store(
    factory: &TxFactory,
    principal: &UserPrincipal,
    label: &str,
    cert: &str,
    key: &str,
    before: i64,
    after: i64,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.cert.store");
    factory
        .run_user_write(principal, &envelope, default_deadline(), async move |tx| {
            lock_certificate_owner(tx, user).await?;
            let affected = tx
                .execute_contract(
                    &sql::SELF_SERVICE_L47,
                    &[&user, &label, &cert, &key, &before, &after],
                )
                .await?;
            if affected != 1 {
                return Err(StatementFailure {
                    sqlstate: None,
                    message: "certificate not stored".into(),
                    hint: None,
                });
            }
            Ok(())
        })
        .await
}

/// The reducer owns delete + survivor promotion as one atomic transaction.
/// Failed phase verdicts abort this outer transaction too.
pub async fn user_certificate_delete(
    factory: &TxFactory,
    principal: &UserPrincipal,
    id: i64,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.cert.delete");
    factory
        .run_user_write(principal, &envelope, default_deadline(), async move |tx| {
            lock_certificate_owner(tx, user).await?;
            let rows = tx
                .query_contract(&sql::SELF_SERVICE_L67, &[&user, &id])
                .await?;
            let phase = rows
                .first()
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .unwrap_or_else(|| "delete".into());
            if phase != "ok" {
                return Err(StatementFailure {
                    sqlstate: None,
                    message: phase,
                    hint: None,
                });
            }
            Ok(())
        })
        .await
}

pub async fn user_certificate_default(
    factory: &TxFactory,
    principal: &UserPrincipal,
    id: i64,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.cert.default");
    factory
        .run_user_write(principal, &envelope, default_deadline(), async move |tx| {
            lock_certificate_owner(tx, user).await?;
            let rows = tx
                .query_contract(&sql::SELF_SERVICE_L83, &[&user, &id])
                .await?;
            let phase = rows
                .first()
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .unwrap_or_else(|| "lookup".into());
            if phase != "ok" {
                return Err(StatementFailure {
                    sqlstate: None,
                    message: phase,
                    hint: None,
                });
            }
            Ok(())
        })
        .await
}

pub async fn user_certificates(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<Vec<UserCertificate>, StatementFailure> {
    let user = principal.user().get();
    let rows = factory
        .run_user_read_contract(principal, &sql::SELF_SERVICE_L94, &[&user])
        .await?;
    let bad = |_| StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid user certificate row".into(),
    };
    rows.iter()
        .map(|row| {
            Ok(UserCertificate {
                id: row.try_get(0).map_err(bad)?,
                label: row.try_get(1).map_err(bad)?,
                pem: row.try_get(2).map_err(bad)?,
                is_default: row.try_get(3).map_err(bad)?,
            })
        })
        .collect()
}

/// Recipient metadata is user-owned; the PEM is used only for the capability hint.
pub struct RecipientCertificate {
    pub id: i64,
    pub email: String,
    pub label: String,
    pub source: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub fingerprint: String,
    pub pem: String,
}

pub async fn recipient_certificates(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<Vec<RecipientCertificate>, StatementFailure> {
    let user = principal.user().get();
    let rows = factory
        .run_user_read_contract(principal, &sql::SELF_SERVICE_L124, &[&user])
        .await?;
    let bad = |_| StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid recipient certificate row".into(),
    };
    rows.iter()
        .map(|r| {
            Ok(RecipientCertificate {
                id: r.try_get(0).map_err(bad)?,
                email: r.try_get(1).map_err(bad)?,
                label: r.try_get(2).map_err(bad)?,
                source: r.try_get(3).map_err(bad)?,
                before: r.try_get(4).map_err(bad)?,
                after: r.try_get(5).map_err(bad)?,
                fingerprint: r.try_get(6).map_err(bad)?,
                pem: r.try_get(7).map_err(bad)?,
            })
        })
        .collect()
}

/// Single owned dedup upsert. Preserve original PEM/dates/first_seen on conflict.
#[allow(clippy::too_many_arguments)]
pub async fn recipient_certificate_store(
    factory: &TxFactory,
    principal: &UserPrincipal,
    email: &str,
    cert: &str,
    fingerprint: &str,
    before: i64,
    after: i64,
    label: &str,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.recipient.store");
    factory
        .run_user_write_contract_pipelined(
            principal,
            &envelope,
            default_deadline(),
            &sql::SELF_SERVICE_L150,
            &[&user, &email, &cert, &fingerprint, &before, &after, &label],
            |_| Ok(()),
        )
        .await
}

/// A missing row aborts the ownership-scoped DELETE.
pub async fn recipient_certificate_delete(
    factory: &TxFactory,
    principal: &UserPrincipal,
    id: i64,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.recipient.delete");
    factory
        .run_user_write(principal, &envelope, default_deadline(), async move |tx| {
            let rows = tx
                .query_contract(&sql::SELF_SERVICE_L164, &[&user, &id])
                .await?;
            match rows.first().and_then(|r| r.try_get::<_, bool>(0).ok()) {
                Some(true) => {}
                other => {
                    return Err(StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: if other == Some(false) {
                            "not-found"
                        } else {
                            "invalid delete result"
                        }
                        .into(),
                    });
                }
            }
            Ok(())
        })
        .await
}

/// Latest non-completed job owned by the actor (#327).
/// Returns `Ok(None)` only when no matching job exists; query/scan errors propagate as `Err`.
pub async fn migration_status(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<Option<String>, StatementFailure> {
    let user = principal.user().get();
    let rows = factory
        .run_user_read_contract(principal, &sql::SELF_SERVICE_L177, &[&user])
        .await?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let bad = |_| StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid migration status row".into(),
    };
    let id: i64 = row.try_get(0).map_err(bad)?;
    let source: String = row.try_get(1).map_err(bad)?;
    let status: String = row.try_get(2).map_err(bad)?;
    let strategy: String = row.try_get(3).map_err(bad)?;
    let progress: Option<String> = row.try_get(4).map_err(bad)?;
    let errors: Option<String> = row.try_get(5).map_err(bad)?;
    let started: Option<String> = row.try_get(6).map_err(bad)?;
    let completed: Option<String> = row.try_get(7).map_err(bad)?;
    let created: String = row.try_get(8).map_err(bad)?;
    let quoted = |value: serde_json::Value| compact_raw(&value.to_string());
    Ok(Some(format!(
        "{{\"completed_at\":{},\"conflict_strategy\":{},\"created_at\":{},\"error_log\":{},\"id\":{},\"progress\":{},\"source_type\":{},\"started_at\":{},\"status\":{}}}\n",
        quoted(json!(completed)),
        quoted(json!(strategy)),
        quoted(json!(created)),
        compact_raw(errors.as_deref().unwrap_or("null")),
        id,
        compact_raw(progress.as_deref().unwrap_or("null")),
        quoted(json!(source)),
        quoted(json!(started)),
        quoted(json!(status))
    )))
}

/// One owned history deletion via owning migration reducer.
pub async fn migration_history_delete(
    factory: &TxFactory,
    principal: &UserPrincipal,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.migration.delete");
    factory
        .run_user_write_contract_pipelined(
            principal,
            &envelope,
            default_deadline(),
            &sql::SELF_MIGRATION_HISTORY_DELETE,
            &[&user],
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get::<_, i64>(0).ok())
                    .ok_or_else(|| StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "invalid history delete result".into(),
                    })
            },
        )
        .await
}

async fn migration_id(
    factory: &TxFactory,
    principal: &UserPrincipal,
    statement: &'static setjoin_pg::SqlContract,
) -> Result<Option<i64>, StatementFailure> {
    let user = principal.user().get();
    let rows = factory
        .run_user_read_contract(principal, statement, &[&user])
        .await?;
    migration_identifier(&rows)
}

fn migration_identifier(rows: &[setjoin_pg::Row]) -> Result<Option<i64>, StatementFailure> {
    rows.first()
        .map(|row| {
            row.try_get(0).map_err(|_| StatementFailure {
                sqlstate: None,
                hint: None,
                message: "invalid migration identifier".into(),
            })
        })
        .transpose()
}

/// A self-service migration may target any owned mailbox.
pub async fn migration_mailbox(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<Option<i64>, StatementFailure> {
    migration_id(factory, principal, &sql::SELF_SERVICE_L210).await
}

pub async fn migration_cancel_job(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<Option<i64>, StatementFailure> {
    migration_id(factory, principal, &sql::SELF_SERVICE_L216).await
}

pub async fn migration_pause_job(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<Option<i64>, StatementFailure> {
    migration_id(factory, principal, &sql::SELF_SERVICE_L221).await
}

pub async fn migration_paused_job(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<Option<i64>, StatementFailure> {
    migration_id(factory, principal, &sql::SELF_SERVICE_L226).await
}

/// Upload accepts any job phase, but only an actor-owned job.
pub async fn migration_job_owned(
    factory: &TxFactory,
    principal: &UserPrincipal,
    job: i64,
) -> Result<bool, StatementFailure> {
    let user = principal.user().get();
    factory
        .run_user_read_contract(principal, &sql::SELF_SERVICE_L232, &[&user, &job])
        .await
        .map(|rows| !rows.is_empty())
}

#[allow(clippy::too_many_arguments)]
pub async fn migration_job_insert(
    factory: &TxFactory,
    principal: &UserPrincipal,
    source: &str,
    config: Option<&[u8]>,
    mailbox: i64,
    strategy: &str,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.migration.start");
    factory
        .run_user_write_contract_pipelined(
            principal,
            &envelope,
            default_deadline(),
            &sql::SELF_MIGRATION_JOB_INSERT,
            &[&user, &source, &config, &mailbox, &strategy],
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get::<_, Option<i64>>(0).ok())
                    .flatten()
                    .ok_or_else(|| StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "invalid migration insert result".into(),
                    })
            },
        )
        .await
}

/// Per-user webhook subscription ceiling.
pub const MAX_WEBHOOK_SUBSCRIPTIONS_PER_USER: i64 = 20;

/// `requireWebhookCap` count: the caller's own rows, read on the request pool
/// before the handler decodes the body. Failure is fail-closed (503).
pub async fn webhook_count(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<i64, StatementFailure> {
    let user = principal.user().get();
    let rows = factory
        .run_user_read_contract(principal, &sql::SELF_SERVICE_L255, &[&user])
        .await?;
    rows.first()
        .and_then(|r| r.try_get(0).ok())
        .ok_or_else(|| StatementFailure {
            sqlstate: None,
            message: "missing webhook count".into(),
            hint: None,
        })
}

/// Self-service subscriptions expose metadata only. The creator comes from the
/// verified session; query and scan errors propagate instead of masking as 200 [] (#327).
pub async fn webhooks(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let user = principal.user().get();
    let rows = factory
        .run_user_read_contract(principal, &sql::SELF_WEBHOOK_LIST, &[&user])
        .await?;
    let bad = || StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid webhook row".into(),
    };
    let mut values = Vec::with_capacity(rows.len());
    for row in &rows {
        let types: String = row.try_get(2).map_err(|_| bad())?;
        // json.Unmarshal into []string keeps a nil slice for non-arrays and
        // zero-value elements when a stored element is not a string.
        let types = match serde_json::from_str::<serde_json::Value>(&types).map_err(|_| bad())? {
            serde_json::Value::Array(xs) => {
                json!(xs
                    .iter()
                    .map(|x| x.as_str().unwrap_or(""))
                    .collect::<Vec<_>>())
            }
            _ => serde_json::Value::Null,
        };
        values.push(object(&[
            ("id", json!(row.try_get::<_, i64>(0).map_err(|_| bad())?)),
            (
                "url",
                json!(row.try_get::<_, String>(1).map_err(|_| bad())?),
            ),
            ("eventTypes", types),
            (
                "scope",
                json!(row.try_get::<_, String>(3).map_err(|_| bad())?),
            ),
            (
                "isActive",
                json!(row.try_get::<_, bool>(4).map_err(|_| bad())?),
            ),
            (
                "createdAt",
                json!(row.try_get::<_, String>(5).map_err(|_| bad())?),
            ),
            (
                "updatedAt",
                json!(row.try_get::<_, String>(6).map_err(|_| bad())?),
            ),
        ]));
    }
    Ok(format!("[{}]\n", values.join(",")))
}

/// Create a webhook via the owning webhook reducer.
#[allow(clippy::too_many_arguments)]
pub async fn webhook_create(
    factory: &TxFactory,
    principal: &UserPrincipal,
    url: &str,
    events: &str,
    sealed: &[u8],
    key: &str,
    operation: [u8; 16],
) -> CommandOutcome<i64, StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.webhook.create");
    factory
        .run_user_write_contract_pipelined(
            principal,
            &envelope,
            default_deadline(),
            &sql::SELF_WEBHOOK_CREATE,
            &[&user, &url, &events, &sealed, &key],
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get(0).ok())
                    .ok_or_else(|| StatementFailure {
                        sqlstate: None,
                        message: "missing webhook insert result".into(),
                        hint: None,
                    })
            },
        )
        .await
}

/// One owned DELETE via the owning webhook reducer.
pub async fn webhook_delete(
    factory: &TxFactory,
    principal: &UserPrincipal,
    id: i64,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.webhook.delete");
    factory
        .run_user_write_contract_pipelined(
            principal,
            &envelope,
            default_deadline(),
            &sql::SELF_WEBHOOK_DELETE,
            &[&user, &id],
            |rows| webhook_delete_result(&rows),
        )
        .await
}

fn webhook_delete_result(rows: &[setjoin_pg::Row]) -> Result<bool, StatementFailure> {
    let invalid = || StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid webhook delete result".into(),
    };
    let [row] = rows else {
        return Err(invalid());
    };
    row.try_get(0).map_err(|_| invalid())
}

/// The authenticated user's active app passwords; no raw token or stored hash.
pub async fn app_passwords(
    factory: &TxFactory,
    principal: &UserPrincipal,
) -> Result<String, StatementFailure> {
    let user = principal.user().get();
    let mut tx = factory.begin_user_read(principal).await?;
    let rows = tx
        .query_contract(&sql::SELF_APP_PASSWORD_LIST, &[&user])
        .await?;
    tx.finish().await?;
    app_password_metadata(&rows)
}

fn app_password_metadata(rows: &[setjoin_pg::Row]) -> Result<String, StatementFailure> {
    let bad = || StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid app password row".into(),
    };
    let values = rows
        .iter()
        .map(|row| {
            let id: i64 = row.try_get(0).map_err(|_| bad())?;
            let name: String = row.try_get(1).map_err(|_| bad())?;
            let created: String = row.try_get(2).map_err(|_| bad())?;
            let used: Option<String> = row.try_get(3).map_err(|_| bad())?;
            let expires: Option<String> = row.try_get(4).map_err(|_| bad())?;
            let mut fields = vec![
                ("id", json!(id)),
                ("name", json!(name)),
                ("createdAt", json!(created)),
            ];
            if let Some(used) = used {
                fields.push(("lastUsedAt", json!(used)));
            }
            if let Some(expires) = expires {
                fields.push(("expiresAt", json!(expires)));
            }
            Ok(object(&fields))
        })
        .collect::<Result<Vec<_>, StatementFailure>>()?;
    Ok(format!("[{}]\n", values.join(",")))
}

/// One-statement app-password creation. The plaintext is released only
/// after explicit COMMIT; the database stores its SHA-256 digest and owner.
/// Outer Err is entropy failure, before any database write.
#[allow(clippy::result_unit_err)]
pub async fn app_password_create(
    factory: &TxFactory,
    principal: &UserPrincipal,
    name: &str,
    label: &str,
    operation: [u8; 16],
) -> Result<CommandOutcome<String, StatementFailure>, ()> {
    use ring::rand::SecureRandom;
    let mut random = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| ())?;
    let token = format!(
        "mail-ap-{}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let hash = format!("{:x}", Sha256::digest(token.as_bytes()));
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.app.create");
    let outcome = factory
        .run_user_write_contract_pipelined(
            principal,
            &envelope,
            default_deadline(),
            &sql::SELF_SERVICE_L418,
            &[&user, &name, &label, &hash],
            |_| Ok(()),
        )
        .await;
    Ok(match outcome {
        CommandOutcome::Committed(()) => CommandOutcome::Committed(token),
        CommandOutcome::RolledBack(error) => CommandOutcome::RolledBack(error),
        CommandOutcome::Unknown { .. } => CommandOutcome::Unknown {
            operation: OperationId(operation),
        },
    })
}

/// Soft-revoke only a live credential owned by the authenticated user.
/// A committed no-op returns 404. Never report an uncertain outcome as success.
pub async fn app_password_revoke(
    factory: &TxFactory,
    principal: &UserPrincipal,
    id: i64,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let user = principal.user().get();
    let envelope = user_envelope(principal, operation, "self-service.app.revoke");
    factory
        .run_user_write_contract_pipelined(
            principal,
            &envelope,
            default_deadline(),
            &sql::SELF_SERVICE_L454,
            &[&user, &id],
            |rows| Ok(!rows.is_empty()),
        )
        .await
}

/// Registered default-enabled compose switches (`feature.dlp`,
/// `feature.external_sender_warn`). Returns `Ok(true)` when the override row
/// is absent (compiled default) or enabled, `Ok(false)` when explicitly
/// disabled, and `Err` on query/decode fault so security-sensitive callers fail
/// closed (#458).
pub async fn advisory_enabled(factory: &TxFactory, key: &str) -> Result<bool, StatementFailure> {
    let rows = factory
        .run_public_read_contract(&sql::SELF_SERVICE_L465, &[&key])
        .await?;
    match rows.first() {
        None => Ok(true),
        Some(row) => row.try_get::<_, bool>(0).map_err(|_| StatementFailure {
            sqlstate: None,
            hint: None,
            message: "invalid feature toggle row".into(),
        }),
    }
}

/// Resolve the account slot from the verified actor, never a body mailbox ID.
pub async fn primary_mailbox(factory: &TxFactory, principal: &UserPrincipal) -> Option<i64> {
    let user = principal.user().get();
    factory
        .run_user_read_contract(principal, &sql::SELF_SERVICE_L479, &[&user])
        .await
        .ok()?
        .first()?
        .try_get(0)
        .ok()
}

/// Read-only DLP advisory: the existing reducer is the send-time policy seam.
pub async fn dlp_check(
    factory: &TxFactory,
    cap: &ReadCapability,
    mailbox: i64,
    recipients: &str,
    subject: &str,
    text: &str,
    html: &str,
) -> Option<String> {
    factory
        .run_mailbox_read_contract(
            cap,
            &sql::SELF_SERVICE_L501,
            &[&mailbox, &recipients, &subject, &text, &html],
        )
        .await
        .ok()?
        .first()?
        .try_get(0)
        .ok()
}

/// `encoding/json` compacts RawMessage without sorting its nested object keys.
/// Input comes from PostgreSQL JSONB, so token validation belongs to PostgreSQL.
pub fn compact_raw(raw: &str) -> String {
    let (mut quoted, mut escaped) = (false, false);
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if quoted {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quoted = false;
            }
        } else if ch == '"' {
            quoted = true;
            out.push(ch);
        } else if !matches!(ch, ' ' | '\t' | '\r' | '\n') {
            out.push(ch);
        }
    }
    out
}

/// Format the org-chart JSON wire body from gateway-fetched worker rows.
pub fn format_org_chart(managers: &str, reports: &str, user: &str) -> String {
    format!(
        "{{\"managers\":{},\"reports\":{},\"user\":{}}}\n",
        compact_raw(managers),
        compact_raw(reports),
        compact_raw(user),
    )
}

fn invalid_mailtip() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid mailtip row".into(),
    }
}

fn external_warning(rows: &[setjoin_pg::Row]) -> Result<bool, StatementFailure> {
    rows.first()
        .ok_or_else(invalid_mailtip)?
        .try_get(0)
        .map_err(|_| invalid_mailtip())
}

fn local_domains(
    rows: &[setjoin_pg::Row],
) -> Result<std::collections::HashSet<String>, StatementFailure> {
    rows.iter()
        .map(|row| row.try_get(0).map_err(|_| invalid_mailtip()))
        .collect()
}

#[derive(serde::Deserialize)]
struct OutOfOffice {
    email: String,
    until: Option<String>,
}

fn out_of_office(rows: &[setjoin_pg::Row]) -> Result<Vec<OutOfOffice>, StatementFailure> {
    let raw: String = rows
        .first()
        .ok_or_else(invalid_mailtip)?
        .try_get(0)
        .map_err(|_| invalid_mailtip())?;
    serde_json::from_str(&raw).map_err(|_| invalid_mailtip())
}

/// Group warnings deterministically. A failed read must not hide a warning.
pub async fn mailtips(
    factory: &TxFactory,
    principal: &UserPrincipal,
    mailbox_read: Option<(i64, &ReadCapability)>,
    recipients: &str,
    from: &str,
    delegate_send_as_allowed: bool,
) -> Result<String, StatementFailure> {
    use std::collections::BTreeMap;
    let mut warnings = Vec::new();
    if recipients.is_empty() && from.is_empty() {
        return Ok("{\"warnings\":[]}\n".into());
    }
    let clean = recipients
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    if clean.len() > 25 {
        warnings.push(json!({"type":"large_audience","message":format!("Your message will be sent to {} recipients",clean.len()),"count":clean.len()}));
    }
    if !clean.is_empty() {
        let user = principal.user().get();
        let external = advisory_enabled(factory, "feature.external_sender_warn").await?
            && external_warning(
                &factory
                    .run_user_read_contract(principal, &sql::SELF_SERVICE_L609, &[&user])
                    .await?,
            )?;
        if external {
            let mut groups = BTreeMap::<String, Vec<&str>>::new();
            for recipient in &clean {
                if let Some((_, domain)) = recipient.split_once('@') {
                    groups
                        .entry(setjoin_authz::address::lower(domain))
                        .or_default()
                        .push(recipient);
                }
            }
            if !groups.is_empty() {
                let names = groups.keys().cloned().collect::<Vec<_>>();
                let local = local_domains(
                    &factory
                        .run_public_read_contract(&sql::SELF_SERVICE_L631, &[&names])
                        .await?,
                )?;
                for (domain, recipients) in groups {
                    if !local.contains(&domain) {
                        for recipient in recipients {
                            warnings.push(json!({"type":"external_recipient","recipient":recipient,"domain":domain}));
                        }
                    }
                }
            }
        }
        if let Some((mailbox, cap)) = mailbox_read {
            let emails = json!(clean).to_string();
            let rows = factory
                .run_mailbox_read_contract(cap, &sql::SELF_SERVICE_L653, &[&mailbox, &emails])
                .await?;
            for row in out_of_office(&rows)? {
                warnings.push(json!({"type":"ooo","recipient":row.email,"until":row.until}));
            }
        }
    }
    if !from.is_empty() && !delegate_send_as_allowed && from != principal.audit_meta().email {
        warnings.push(json!({"type":"no_send_as","message":format!("You don't have permission to send as {from}"),"from":from}));
    }
    Ok(object(&[("warnings", json!(warnings))]) + "\n")
}

/// Mailbox-keyed MDN publication. Policy, message ownership, deduplication and
/// queue/receipt writes remain in the existing send_read_receipt transaction.
pub async fn read_receipt(
    factory: &TxFactory,
    cap: &MutateCapability,
    mailbox: &setjoin_authz::principals::MailboxPrincipal,
    message: i64,
    consent: bool,
    operation: [u8; 16],
) -> CommandOutcome<String, StatementFailure> {
    let mb_id = mailbox.mailbox().get();
    let email = mailbox.audit_meta().email.as_str();
    let envelope = CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor: mailbox.actor(),
            scope: ResourceScope::Mailbox(mailbox.mailbox()),
            generation: mailbox.generation(),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(
            Sha256::digest(format!("{message}:{consent}:{email}").as_bytes()).into(),
        ),
        command: (),
    };
    factory
        .run_mailbox_write_contract_pipelined(
            cap,
            &envelope,
            default_deadline(),
            &sql::SELF_READ_RECEIPT_SEND,
            &[&mb_id, &message, &email, &consent],
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get::<_, String>(0).ok())
                    .ok_or_else(|| StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "invalid read-receipt result".into(),
                    })
            },
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invalid_row(message: &str) -> StatementFailure {
        StatementFailure {
            sqlstate: None,
            message: message.into(),
            hint: None,
        }
    }

    #[tokio::test]
    async fn typed_result_rows_reject_partial_results() {
        let Some(db) = setjoin_conformance::harness::Db::for_case("identity-row-projections")
        else {
            return;
        };
        let c = db.connect().await.unwrap();

        // Constant projections only. The catalog fixes these types on a healthy database.
        let text = c.query("SELECT 'local'::text", &[]).await.unwrap();
        let number = c.query("SELECT 41::bigint", &[]).await.unwrap();
        let null_text = c.query("SELECT NULL::text", &[]).await.unwrap();
        assert_eq!(migration_identifier(&[]), Ok(None));
        assert_eq!(migration_identifier(&number), Ok(Some(41)));
        for rows in [&text, &c.query("SELECT NULL::bigint", &[]).await.unwrap()] {
            assert_eq!(
                migration_identifier(rows),
                Err(invalid_row("invalid migration identifier"))
            );
        }

        let bad_first = c
            .query(
                "SELECT id FROM (VALUES (1, NULL::bigint), (2, 41)) AS m(pos, id) ORDER BY pos",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            migration_identifier(&bad_first),
            Err(invalid_row("invalid migration identifier"))
        );
        assert_eq!(migration_identifier(&bad_first[1..]), Ok(Some(41)));

        assert_eq!(app_password_metadata(&[]).unwrap(), "[]\n");
        let rows = c
            .query(
                "SELECT id, name, created, used, expires FROM (VALUES
                    (7::bigint, 'Laptop'::text, 'created'::text, NULL::text, 'expires'::text),
                    (8::bigint, 'Phone'::text, 'other'::text, 'used'::text, NULL::text),
                    (9::bigint, 'Tablet'::text, 'third'::text, 'recent'::text, 'next'::text)
                 ) AS m(id, name, created, used, expires) ORDER BY id",
                &[],
            )
            .await
            .unwrap();
        let payload = app_password_metadata(&rows).unwrap();
        assert_eq!(
            payload,
            concat!(
                r#"[{"id":7,"name":"Laptop","createdAt":"created","expiresAt":"expires"},"#,
                r#"{"id":8,"name":"Phone","createdAt":"other","lastUsedAt":"used"},"#,
                r#"{"id":9,"name":"Tablet","createdAt":"third","lastUsedAt":"recent","expiresAt":"next"}]"#,
                "\n"
            )
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&payload).unwrap(),
            json!([{"id":7,"name":"Laptop","createdAt":"created","expiresAt":"expires"},
                {"id":8,"name":"Phone","createdAt":"other","lastUsedAt":"used"},
                {"id":9,"name":"Tablet","createdAt":"third","lastUsedAt":"recent","expiresAt":"next"}])
        );
        // A valid first row cannot mask a malformed item further down the list.
        let mut pair = c
            .query(
                "SELECT 7::bigint, 'Laptop'::text, 'created'::text, NULL::text, 'expires'::text",
                &[],
            )
            .await
            .unwrap();
        for projection in [
            "SELECT '7'::text,'x','a',NULL::text,NULL::text",
            "SELECT 7::bigint,1,'a',NULL::text,NULL::text",
            "SELECT 7::bigint,'x',1,NULL::text,NULL::text",
            "SELECT 7::bigint,'x','a',1,NULL::text",
            "SELECT 7::bigint,'x','a',NULL::text,1",
            "SELECT NULL::bigint,'x','a',NULL::text,NULL::text",
            "SELECT 7::bigint,NULL::text,'a',NULL::text,NULL::text",
            "SELECT 7::bigint,'x',NULL::text,NULL::text,NULL::text",
        ] {
            pair.push(c.query_one(projection, &[]).await.unwrap());
            assert_eq!(
                app_password_metadata(&pair),
                Err(invalid_row("invalid app password row"))
            );
            pair.pop();
        }

        let preferences = c
            .query(
                "SELECT enabled FROM (VALUES (true),(false)) AS t(enabled) ORDER BY enabled",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(external_warning(&preferences), Ok(false));
        assert_eq!(external_warning(&preferences[1..]), Ok(true));
        assert_eq!(webhook_delete_result(&preferences[..1]), Ok(false));
        assert_eq!(webhook_delete_result(&preferences[1..]), Ok(true));
        let invalid_delete = invalid_row("invalid webhook delete result");
        let invalid = invalid_row("invalid mailtip row");
        for rows in [
            &[][..],
            &number,
            &c.query("SELECT NULL::boolean", &[]).await.unwrap(),
        ] {
            assert_eq!(external_warning(rows), Err(invalid.clone()));
            assert_eq!(webhook_delete_result(rows), Err(invalid_delete.clone()));
        }
        assert_eq!(webhook_delete_result(&preferences), Err(invalid_delete));
        let names = c
            .query(
                "VALUES ('first.test'::text), ('second.test'), ('first.test')",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            local_domains(&names).unwrap(),
            std::collections::HashSet::from(["first.test".to_string(), "second.test".to_string()])
        );
        let broken = c
            .query("VALUES ('local.test'::text), (NULL)", &[])
            .await
            .unwrap();
        assert_eq!(local_domains(&broken), Err(invalid.clone()));
        assert_eq!(local_domains(&number), Err(invalid.clone()));

        let replies = r#"[{"email":"first","until":null},{"email":"second","until":"later"}]"#;
        let ooo = c.query("SELECT $1::text", &[&replies]).await.unwrap();
        let entries = out_of_office(&ooo).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].email, "first");
        assert_eq!(entries[0].until, None);
        assert_eq!(entries[1].email, "second");
        assert_eq!(entries[1].until.as_deref(), Some("later"));
        for rows in [&[][..], &null_text, &number, &text] {
            assert!(matches!(out_of_office(rows), Err(e) if e == invalid));
        }
        let bad_json = c
            .query(r#"SELECT '[{"email":"first"},{}]'::text"#, &[])
            .await
            .unwrap();
        assert!(matches!(out_of_office(&bad_json), Err(e) if e == invalid));

        crate::identity_links::check_unlink_projection(&text, &number, &null_text);
        let display = c
            .query(r#"SELECT '{"status":"ready","sequence":3}'::text"#, &[])
            .await
            .unwrap();
        crate::webauthn::check_mint_projection(&display, &text, &number, &null_text);
    }

    fn self_signed_rsa() -> (Vec<u8>, Vec<u8>) {
        use openssl::{
            asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa, x509::X509Builder,
        };
        let rsa = Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder.set_pubkey(&key).unwrap();
        let now = Asn1Time::days_from_now(0).unwrap();
        let later = Asn1Time::days_from_now(30).unwrap();
        builder.set_not_before(&now).unwrap();
        builder.set_not_after(&later).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        (
            builder.build().to_der().unwrap(),
            key.private_key_to_der().unwrap(),
        )
    }

    #[test]
    fn smime_cert_key_pair_matching_accepts_pair_and_rejects_mismatch() {
        let (cert_a, key_a) = self_signed_rsa();
        let (cert_b, key_b) = self_signed_rsa();
        assert!(smime_private_key_parses(&key_a));
        assert!(smime_cert_matches_key(&cert_a, &key_a));
        assert!(smime_cert_matches_key(&cert_b, &key_b));
        assert!(!smime_cert_matches_key(&cert_a, &key_b));
        assert!(!smime_cert_matches_key(&cert_b, &key_a));
        assert!(!smime_cert_matches_key(b"not-der", &key_a));
    }
}
