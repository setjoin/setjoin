//! User mail settings and profile (F19): `/settings/*` and `/user/*` routes. Foundation
//! dependencies only (`authz`, `contracts`, `db`, `pg`) and no other family crate.
#![forbid(unsafe_code)]
pub mod collab_a11y_prefs;
pub mod exchange_mailbox_prefs;
pub mod prefs;
pub mod profile;
pub mod quick_command_guard;
#[path = "../../mail/src/quick_commands.rs"]
pub mod quick_commands;
pub mod security;
pub mod settings;
pub mod sql;
pub mod sync;
#[path = "../../mail/src/lib.rs"]
pub mod webmail15;
pub use sql::SQL_CONTRACTS;

use setjoin_authz::principals::{MutateCapability, UserPrincipal};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    ids::{Digest, OperationId},
};
use setjoin_pg::{Row, StatementFailure};
use sha2::{Digest as _, Sha256};

pub const FAMILY: &str = "F19";

pub(crate) fn invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid user settings result".into(),
    }
}
pub(crate) fn deadline() -> std::time::Instant {
    std::time::Instant::now() + std::time::Duration::from_secs(30)
}
pub(crate) fn user_envelope(
    user: &UserPrincipal,
    operation: [u8; 16],
    payload: &str,
) -> CommandEnvelope<()> {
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
pub(crate) fn mailbox_envelope(
    cap: &MutateCapability,
    operation: [u8; 16],
    payload: &str,
) -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId(operation),
        authority: AuthorityKey {
            actor: cap.actor(),
            scope: ResourceScope::Mailbox(cap.mailbox()),
            generation: setjoin_contracts::ids::Generation(1),
        },
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: Digest(Sha256::digest(payload.as_bytes()).into()),
        command: (),
    }
}
pub use setjoin_http_wire::json_string as s;

pub fn done(text: String) -> String {
    text + "\n"
}
pub(crate) fn first_i64(rows: &[Row]) -> Result<i64, StatementFailure> {
    rows.first()
        .and_then(|r| r.try_get::<_, i64>(0).ok())
        .ok_or_else(invalid)
}

/// Every row belongs to the result. A decoding error in even the last one
/// invalidates the response, including any already rendered prefix.
fn render_rows(
    rows: &[Row],
    render: impl Fn(&Row) -> Option<String>,
) -> Result<String, StatementFailure> {
    let fields = rows
        .iter()
        .map(render)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(invalid)?;
    Ok(fields.join(","))
}
