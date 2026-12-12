//! User settings HTTP scenarios. Seed each case in an isolated database,
//! then drive the same adapter and typed SQL contracts as the server.
mod a;
mod b;
mod c;
mod live;
mod p;

use crate::common::BoxError;
use std::collections::BTreeMap;

macro_rules! case {
    ($name:ident, $action:literal, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), $crate::common::BoxError> {
            $crate::settings_oracle::run($action, $kind).await
        }
    };
}
pub(super) use case;

struct Seed {
    vars: BTreeMap<&'static str, i64>,
    extra_users: Vec<i64>,
}

struct Req {
    method: &'static str,
    path: String,
    query: String,
    body: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Group {
    Mail,
    Preferences,
    Account,
    Profile,
}

pub(super) async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    use Group::*;
    let (group, check): (Group, live::Check) = match action {
        "imap-get" | "imap-put" => (Mail, a::imap),
        "view-get" | "view-put" => (Mail, a::view),
        "undo-get" | "undo-put" => (Mail, a::undo),
        "newsletter-get" | "newsletter-put" => (Mail, a::newsletters),
        "signature-list" | "signature-put" | "signature-delete" => (Mail, a::signatures),
        "notif-get" | "notif-put" => (Preferences, b::notifications),
        "vip-get" | "vip-put" => (Preferences, b::vip),
        "vacation-get" | "vacation-put" => (Preferences, b::vacation),
        "delegation-get" | "delegation-put" => (Preferences, b::delegation),
        "sync-put" => (Preferences, b::sync),
        "sessions-list" => (Account, c::sessions),
        "devices-list" => (Account, c::devices),
        "login-history" => (Account, c::history),
        "security-score" => (Account, c::score),
        "session-revoke" | "sessions-revoke-all" | "secure-account" => (Account, c::commands),
        "profile-update" | "quota-get" => (Profile, p::expected),
        _ => return Err("unrecognized settings operation".into()),
    };
    live::run(group, action, label, check).await
}
