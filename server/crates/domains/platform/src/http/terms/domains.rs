//! Scoped domain administration. Only the documented camelCase mutation
//! fields are accepted. SQL owns uniqueness and the scope predicate.
use super::super::Body;
use super::{path_id, Action, Env};
use crate::domains::{self, Created, New, Patch, Updated};
use hyper::Request;
use hyper::Response;
use setjoin_pg::CommandOutcome;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Raw {
    name: Option<String>,
    is_local: Option<bool>,
    is_primary: Option<bool>,
    #[serde(rename = "catchAllMailboxId")]
    catch_all: Option<i64>,
    #[serde(rename = "dmarcPolicy")]
    dmarc: Option<String>,
    #[serde(rename = "mtaStsPolicy")]
    mta_sts: Option<String>,
    #[serde(rename = "maxMessageBytes")]
    max_bytes: Option<i64>,
    #[serde(rename = "quotaBytes")]
    quota: Option<i64>,
}

impl Raw {
    fn valid_policies(&self) -> bool {
        matches!(
            self.dmarc.as_deref(),
            None | Some("" | "none" | "quarantine" | "reject")
        ) && matches!(
            self.mta_sts.as_deref(),
            None | Some("" | "none" | "testing" | "enforce")
        )
    }
}

pub(super) fn canonical(name: &str) -> Result<String, &'static str> {
    let name = name.trim_ascii().to_ascii_lowercase();
    setjoin_http_wire::input::domain(&name)?;
    // V325 accepts alphabetic and ASCII-encoded internationalized suffixes.
    let tld = name.rsplit('.').next().ok_or("invalid domain suffix")?;
    let ascii = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic());
    let idn = tld.strip_prefix("xn--").is_some_and(|payload| {
        payload.len() >= 2
            && payload.starts_with(|c: char| c.is_ascii_alphanumeric())
            && payload.ends_with(|c: char| c.is_ascii_alphabetic())
    });
    if !ascii && !idn {
        return Err("invalid domain suffix");
    }
    Ok(name)
}
pub(super) async fn run(what: Action, mut r: Request<Body>, e: &Env<'_>) -> Response<Body> {
    let scope = e.domain_scope;
    let target = |r: &Request<Body>| path_id(r.uri().path(), 4);
    match what {
        Action::DomainList => match domains::list(e.factory, e.admin, scope).await {
            Ok(body) => e.reply(body, 200),
            Err(_) => e.database(),
        },
        Action::DomainGet => {
            let Some(id) = target(&r) else {
                return e.problem(400, "invalid domain id");
            };
            if scope > 0 && id != scope {
                return e.problem(403, "access denied: domain not in scope");
            }
            match domains::get(e.factory, e.admin, id).await {
                Ok(Some(body)) => e.reply(body, 200),
                Ok(None) => e.problem(404, "domain not found"),
                Err(_) => e.database(),
            }
        }
        Action::DomainCreate => {
            if scope > 0 {
                return e.problem(403, "scoped admins cannot create domains");
            }
            let Ok(body) = super::json_body::<Raw>(&mut r, 1 << 20).await else {
                return e.problem(400, "invalid JSON");
            };
            if !body.valid_policies() {
                return e.problem(400, "invalid domain policy");
            }
            let name = body.name.unwrap_or_default();
            if name.is_empty() {
                return e.problem(400, "domain name is required");
            }
            let name = match canonical(&name) {
                Ok(n) => n,
                Err(reason) => return e.problem(400, reason),
            };
            let fill = |v: Option<String>, d: &str| match v {
                Some(v) if !v.is_empty() => v,
                _ => d.to_owned(),
            };
            let new = New {
                name,
                is_local: body.is_local.unwrap_or_default(),
                is_primary: body.is_primary.unwrap_or_default(),
                dmarc_policy: fill(body.dmarc, "none"),
                mta_sts_policy: fill(body.mta_sts, "none"),
                max_message_bytes: match body.max_bytes {
                    Some(n) if n > 0 => n,
                    _ => 52_428_800,
                },
                quota_bytes: body.quota,
            };
            match domains::create(e.factory, e.user, e.admin, &new, e.operation).await {
                CommandOutcome::Committed(Created::Id(id)) => {
                    e.reply(crate::done(format!("{{\"id\":{id}}}")), 201)
                }
                CommandOutcome::Committed(Created::Conflict) => {
                    e.problem(409, "domain already exists")
                }
                CommandOutcome::RolledBack(_) => e.problem(500, "database error"),
                CommandOutcome::Unknown { operation } => e.unknown(operation),
            }
        }
        Action::DomainUpdate => {
            let Some(id) = target(&r) else {
                return e.problem(400, "invalid domain id");
            };
            if scope > 0 && id != scope {
                return e.problem(403, "access denied: domain not in scope");
            }
            let Ok(body) = super::json_body::<Raw>(&mut r, 1 << 20).await else {
                return e.problem(400, "invalid JSON");
            };
            if !body.valid_policies() {
                return e.problem(400, "invalid domain policy");
            }
            let name = match body.name.as_deref().map(canonical) {
                None => None,
                Some(Ok(n)) => Some(n),
                Some(Err(reason)) => return e.problem(400, reason),
            };
            let patch = Patch {
                name,
                is_local: body.is_local,
                is_primary: body.is_primary,
                catch_all_mailbox_id: body.catch_all,
                dmarc_policy: body.dmarc,
                mta_sts_policy: body.mta_sts,
                max_message_bytes: body.max_bytes,
                quota_bytes: body.quota,
            };
            if patch.is_empty() {
                return e.problem(400, "no fields to update");
            }
            match domains::update(e.factory, e.user, e.admin, id, scope, &patch, e.operation).await
            {
                CommandOutcome::Committed(Updated::Ok) => e.no_content(),
                CommandOutcome::Committed(Updated::NotFound) => e.problem(404, "domain not found"),
                CommandOutcome::Committed(Updated::Conflict) => {
                    e.problem(409, "domain already exists")
                }
                CommandOutcome::RolledBack(_) => e.database(),
                CommandOutcome::Unknown { operation } => e.unknown(operation),
            }
        }
        _ => {
            let Some(id) = target(&r) else {
                return e.problem(400, "invalid domain id");
            };
            if scope > 0 && id != scope {
                return e.problem(403, "access denied: domain not in scope");
            }
            match domains::delete(e.factory, e.user, e.admin, id, scope, e.operation).await {
                CommandOutcome::Committed(true) => e.no_content(),
                CommandOutcome::Committed(false) => e.problem(404, "domain not found"),
                CommandOutcome::RolledBack(_) => e.database(),
                CommandOutcome::Unknown { operation } => e.unknown(operation),
            }
        }
    }
}
