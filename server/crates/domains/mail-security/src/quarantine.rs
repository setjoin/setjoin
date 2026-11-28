//! Slice `quarantine` (#320, #230): user self-service and admin quarantine routes.
//!
//! Both list handlers format `timestamptz` columns as RFC 3339 strings in SQL and
//! handle nullable columns (`virus_name`, `released_at`, `released_by`, `rejected_at`,
//! `rejected_by`) properly so rows serialize into `{"items":[...]}` instead of frozen
//! Go's scan-failure `{"items":null}` (#230).
//!
//! User release and reject run via `MailboxTx` (`MutateCapability`); admin
//! release and reject use the `QUARANTINE_ADMIN_RELEASE|REJECT` `WorkerBypass` contracts
//! executed by the gateway composition root so cross-tenant FORCE RLS (`V287`) is satisfied
//! without writing an extra `admin_audit_log` row beyond frozen Go's contract.
use super::{command, deadline, done, invalid, mailbox_envelope, s, sql};
use setjoin_authz::principals::{
    AdminPermissionProof, MutateCapability, ReadCapability, TxFactory, UserPrincipal,
};
use setjoin_pg::{CommandOutcome, Row, StatementFailure};

fn unscoped_mutant() -> bool {
    setjoin_contracts::mutants::on("quarantine-admin-unscoped")
}

/// `GET /quarantine`: paginated list of the authenticated user's quarantined messages (#230).
pub async fn user_list(
    factory: &TxFactory,
    cap: &ReadCapability,
    limit: i64,
    offset: i64,
) -> Result<String, StatementFailure> {
    let user = cap.actor().get();
    let rows = factory
        .run_mailbox_read_contract(cap, &sql::QUARANTINE_USER_LIST, &[&user, &limit, &offset])
        .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: i64 = row.try_get(0).map_err(|_| invalid())?;
        let message_id: i64 = row.try_get(1).map_err(|_| invalid())?;
        let subject: String = row.try_get(2).map_err(|_| invalid())?;
        let from_addr: String = row.try_get(3).map_err(|_| invalid())?;
        let reason: String = row.try_get(4).map_err(|_| invalid())?;
        let virus_name: Option<String> = row.try_get(5).map_err(|_| invalid())?;
        let preview_token: String = row.try_get(6).map_err(|_| invalid())?;
        let quarantined_at: String = row.try_get(7).map_err(|_| invalid())?;
        let released_at: Option<String> = row.try_get(8).map_err(|_| invalid())?;
        let rejected_at: Option<String> = row.try_get(9).map_err(|_| invalid())?;
        let size_bytes: i64 = row.try_get(10).map_err(|_| invalid())?;
        let mut obj = format!(
            "{{\"id\":{id},\"messageId\":{message_id},\"subject\":{},\"fromAddr\":{},\"reason\":{}",
            s(&subject),
            s(&from_addr),
            s(&reason),
        );
        if let Some(virus) = virus_name.as_deref() {
            obj.push_str(&format!(",\"virusName\":{}", s(virus)));
        }
        obj.push_str(&format!(
            ",\"previewToken\":{},\"quarantinedAt\":{}",
            s(&preview_token),
            s(&quarantined_at),
        ));
        if let Some(at) = released_at.as_deref() {
            obj.push_str(&format!(",\"releasedAt\":{}", s(at)));
        }
        if let Some(at) = rejected_at.as_deref() {
            obj.push_str(&format!(",\"rejectedAt\":{}", s(at)));
        }
        obj.push_str(&format!(",\"sizeBytes\":{size_bytes}}}"));
        items.push(obj);
    }
    Ok(done(format!("{{\"items\":[{}]}}", items.join(","))))
}

/// `GET /quarantine/count`: Go ignores the scan error, so a failed read counts 0.
pub async fn user_count(factory: &TxFactory, user: &UserPrincipal) -> String {
    let uid = user.user().get();
    let count = match factory
        .run_user_read_contract(user, &sql::QUARANTINE_USER_COUNT, &[&uid])
        .await
    {
        Ok(rows) => rows
            .first()
            .and_then(|r| r.try_get::<_, i64>(0).ok())
            .unwrap_or(0),
        Err(_) => 0,
    };
    done(format!("{{\"count\":{count}}}"))
}

/// Admin list filter: Go's `QuarantineStatus` switch and `ILIKE` over sender and subject (#230).
pub async fn admin_list(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    status: &str,
    q: &str,
    limit: i64,
    offset: i64,
) -> Result<String, StatementFailure> {
    let user = admin.actor().get();
    let contract = if unscoped_mutant() {
        &sql::QUARANTINE_ADMIN_LIST_MUTANT
    } else {
        &sql::QUARANTINE_ADMIN_LIST
    };
    let rows = factory
        .run_admin_read_contract(admin, contract, &[&user, &status, &q, &limit, &offset])
        .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: i64 = row.try_get(0).map_err(|_| invalid())?;
        let message_id: i64 = row.try_get(1).map_err(|_| invalid())?;
        let mailbox_id: i64 = row.try_get(2).map_err(|_| invalid())?;
        let subject: String = row.try_get(3).map_err(|_| invalid())?;
        let from_addr: String = row.try_get(4).map_err(|_| invalid())?;
        let original_tag: String = row.try_get(5).map_err(|_| invalid())?;
        let reason: String = row.try_get(6).map_err(|_| invalid())?;
        let reason_type: String = row.try_get(7).map_err(|_| invalid())?;
        let virus_name: Option<String> = row.try_get(8).map_err(|_| invalid())?;
        let preview_token: String = row.try_get(9).map_err(|_| invalid())?;
        let quarantined_at: String = row.try_get(10).map_err(|_| invalid())?;
        let released_at: Option<String> = row.try_get(11).map_err(|_| invalid())?;
        let released_by: Option<i64> = row.try_get(12).map_err(|_| invalid())?;
        let rejected_at: Option<String> = row.try_get(13).map_err(|_| invalid())?;
        let rejected_by: Option<i64> = row.try_get(14).map_err(|_| invalid())?;
        let size_bytes: i64 = row.try_get(15).map_err(|_| invalid())?;
        let recipient: String = row.try_get(16).map_err(|_| invalid())?;
        let mut obj = format!(
            "{{\"id\":{id},\"messageId\":{message_id},\"mailboxId\":{mailbox_id},\"subject\":{},\"fromAddr\":{},\"originalTag\":{},\"reason\":{},\"reasonType\":{}",
            s(&subject),
            s(&from_addr),
            s(&original_tag),
            s(&reason),
            s(&reason_type),
        );
        if let Some(virus) = virus_name.as_deref() {
            obj.push_str(&format!(",\"virusName\":{}", s(virus)));
        }
        obj.push_str(&format!(
            ",\"previewToken\":{},\"quarantinedAt\":{}",
            s(&preview_token),
            s(&quarantined_at),
        ));
        if let Some(at) = released_at.as_deref() {
            obj.push_str(&format!(",\"releasedAt\":{}", s(at)));
        }
        if let Some(by) = released_by {
            obj.push_str(&format!(",\"releasedBy\":{by}"));
        }
        if let Some(at) = rejected_at.as_deref() {
            obj.push_str(&format!(",\"rejectedAt\":{}", s(at)));
        }
        if let Some(by) = rejected_by {
            obj.push_str(&format!(",\"rejectedBy\":{by}"));
        }
        obj.push_str(&format!(
            ",\"sizeBytes\":{size_bytes},\"recipient\":{}}}",
            s(&recipient)
        ));
        items.push(obj);
    }
    Ok(done(format!("{{\"items\":[{}]}}", items.join(","))))
}

/// `GET /admin/quarantine/stats`: sorted-key map; Go ignores each scan error (0).
pub async fn admin_stats(factory: &TxFactory, admin: &AdminPermissionProof) -> String {
    let user = admin.actor().get();
    let contract = if unscoped_mutant() {
        &sql::QUARANTINE_ADMIN_STATS_MUTANT
    } else {
        &sql::QUARANTINE_ADMIN_STATS
    };
    let count = |bucket: &'static str| async move {
        match factory
            .run_admin_read_contract(admin, contract, &[&user, &bucket])
            .await
        {
            Ok(rows) => rows
                .first()
                .and_then(|r| r.try_get::<_, i64>(0).ok())
                .unwrap_or(0),
            Err(_) => 0,
        }
    };
    let active = count("active").await;
    let released = count("released").await;
    let rejected = count("rejected").await;
    done(format!(
        "{{\"active\":{active},\"rejected\":{rejected},\"released\":{released}}}"
    ))
}

/// `GET /admin/quarantine/{id}/preview`: `None` is Go's 404 (no row or any read error).
pub async fn admin_preview(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    id: i64,
) -> Result<Option<String>, StatementFailure> {
    let user = admin.actor().get();
    let contract = if unscoped_mutant() {
        &sql::QUARANTINE_ADMIN_PREVIEW_MUTANT
    } else {
        &sql::QUARANTINE_ADMIN_PREVIEW
    };
    let rows = match factory
        .run_admin_read_contract(admin, contract, &[&id, &user])
        .await
    {
        Ok(rows) => rows,
        Err(_) => return Ok(None),
    };
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let text = |i: usize| row.try_get::<_, String>(i).map_err(|_| invalid());
    Ok(Some(done(format!(
        "{{\"fromAddr\":{},\"html\":{},\"quarantinedAt\":{},\"subject\":{}}}",
        s(&text(2)?),
        s(&text(0)?),
        s(&text(3)?),
        s(&text(1)?)
    ))))
}

fn first_bool(rows: Vec<Row>) -> Result<bool, StatementFailure> {
    rows.first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .ok_or_else(invalid)
}

/// Release (`reject == false`) or reject one quarantined message owned by the caller's mailbox.
/// `Committed(false)` is Go's "not found or already processed".
pub async fn user_resolve(
    factory: &TxFactory,
    cap: &MutateCapability,
    id: i64,
    reject: bool,
    operation: [u8; 16],
) -> CommandOutcome<bool, StatementFailure> {
    let user = cap.actor().get();
    let (name, contract) = if reject {
        ("quarantine.reject", &sql::QUARANTINE_USER_REJECT)
    } else {
        ("quarantine.release", &sql::QUARANTINE_USER_RELEASE)
    };
    let env = mailbox_envelope(
        cap.actor(),
        cap.mailbox(),
        operation,
        &format!("{name}:{id}:false"),
    );
    factory
        .run_mailbox_write_contract_pipelined(
            cap,
            &env,
            deadline(),
            contract,
            &[&user, &id],
            Some(command(name)),
            first_bool,
        )
        .await
}

/// Go's three one-key status documents.
pub fn status_body(status: &str) -> String {
    done(format!("{{\"status\":{}}}", s(status)))
}
