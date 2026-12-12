//! `PUT /user/offline/sync-preferences` (#307).
use super::{command, deadline, invalid, mailbox_envelope};
use serde_json::Value;
use setjoin_authz::principals::{MutateCapability, ReadCapability, TxFactory, UserPrincipal};
use setjoin_pg::{CommandOutcome, StatementFailure};

#[derive(Default)]
pub struct SyncPut {
    pub opt_in: Option<bool>,
    pub window_days: Option<i64>,
    pub background: Option<bool>,
    pub network: Option<String>,
    pub prefetch: Option<String>,
}

impl SyncPut {
    pub fn valid(&self) -> bool {
        if self.network.is_none() && self.prefetch.is_none() && self.background.is_none() {
            return self.opt_in.is_some() && self.window_days.is_none();
        }
        self.opt_in.is_some() == self.window_days.is_some()
            && self.window_days.is_none_or(|days| days >= 0)
            && self.background.is_some()
            && matches!(self.network.as_deref(), Some("never" | "unmetered" | "any"))
            && matches!(
                self.prefetch.as_deref(),
                Some("never" | "unmetered" | "always")
            )
    }
}

pub async fn unlock_methods(factory: &TxFactory) -> Result<[bool; 2], StatementFailure> {
    let rows = factory
        .run_public_read_contract(&crate::sql::SYNC_TOGGLES, &[])
        .await?;
    let row = rows.first().ok_or_else(invalid)?;
    let get = |i| row.try_get::<_, bool>(i).map_err(|_| invalid());
    Ok([get(0)?, get(1)?])
}

pub async fn device(
    factory: &TxFactory,
    user: &UserPrincipal,
    fingerprint: &str,
) -> Result<Option<i64>, StatementFailure> {
    if fingerprint.is_empty() {
        return Ok(None);
    }
    let uid = user.user().get();
    let bytes = fingerprint.as_bytes();
    let rows = factory
        .run_user_read_contract(user, &crate::sql::SYNC_DEVICE, &[&uid, &bytes])
        .await?;
    let id = rows
        .first()
        .map(|r| r.try_get::<_, i64>(0).map_err(|_| invalid()))
        .transpose()?;
    Ok(id.filter(|id| *id > 0))
}

pub async fn capabilities(
    factory: &TxFactory,
    cap: &ReadCapability,
    device: i64,
    unlock: [bool; 2],
) -> Result<Value, StatementFailure> {
    let mailbox = cap.mailbox().get();
    let rows = factory
        .run_mailbox_read_contract(cap, &crate::sql::SYNC_CAPABILITIES, &[&mailbox, &device])
        .await?;
    let text: String = rows
        .first()
        .ok_or_else(invalid)?
        .try_get(0)
        .map_err(|_| invalid())?;
    let mut caps: Value = serde_json::from_str(&text).map_err(|_| invalid())?;
    let offline = caps
        .get_mut("offline")
        .and_then(Value::as_object_mut)
        .ok_or_else(invalid)?;
    offline.insert("biometricUnlock".into(), unlock[0].into());
    offline.insert("windowsSsoUnlock".into(), unlock[1].into());
    Ok(caps)
}

pub async fn put(
    factory: &TxFactory,
    cap: &MutateCapability,
    device: i64,
    p: &SyncPut,
    operation: [u8; 16],
) -> CommandOutcome<(), StatementFailure> {
    let mailbox = cap.mailbox().get();
    let window_days = p.window_days.map(|days| days as i32);
    let env = mailbox_envelope(
        cap,
        operation,
        &format!(
            "sync.put:{device}:{}:{}:{}:{}:{}",
            p.opt_in.map(|value| value.to_string()).unwrap_or_default(),
            p.window_days
                .map(|value| value.to_string())
                .unwrap_or_default(),
            p.background
                .map(|value| value.to_string())
                .unwrap_or_default(),
            p.network.as_deref().unwrap_or_default(),
            p.prefetch.as_deref().unwrap_or_default()
        ),
    );
    factory
        .run_mailbox_write_contract_pipelined(
            cap,
            &env,
            deadline(),
            &crate::sql::SYNC_PUT,
            &[
                &mailbox,
                &device,
                &p.opt_in,
                &window_days,
                &p.background,
                &p.network,
                &p.prefetch,
            ],
            Some(command("sync.put")),
            |rows| rows.first().map(|_| ()).ok_or_else(invalid),
        )
        .await
}
