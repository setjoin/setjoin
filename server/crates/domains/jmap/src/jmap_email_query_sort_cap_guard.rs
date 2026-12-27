//! Direct-owner RFC 8621 Email/query preflight. Serialize one guard per
//! account generation across transports. Restore terminal evidence, policy
//! and time before reuse. Use fresh evidence and strictly decoded, resolved
//! arguments before classification. Execute only the admitted arguments and
//! page under a current read capability, fencing publication against revocation.
//! Admission is repeatable and retains no search data or per-query identifiers.
#![forbid(unsafe_code)]

use crate::email_query_budget_guard::{self as query, QueryError};
pub use crate::email_query_budget_guard::{Page, MAX_FILTER_DEPTH, MAX_LIMIT};
pub use crate::email_query_sort_cap_guard::MAX_SORT_KEYS;
pub use crate::jmap_query_changes_cap_guard::Status;
use serde_json::Value;
use setjoin_authz::{
    principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal},
    AuthContext,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::BTreeSet;

pub const MAX_PREDICATES: usize = query::MAX_CLAUSES;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

pub const RECEIVED_AT: u8 = 1;
pub const SENT_AT: u8 = 2;
pub const SIZE: u8 = 4;
pub const SUBJECT: u8 = 8;
pub const FROM: u8 = 16;
pub const ALL_SORT_KEYS: u8 = RECEIVED_AT | SENT_AT | SIZE | SUBJECT | FROM;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub generation: Generation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_depth: usize,
    pub max_predicates: usize,
    pub max_sort_keys: usize,
    pub max_limit: i32,
    /// Nonempty subset of ALL_SORT_KEYS, including the implicit order if allowed.
    pub allowed_sort_keys: u8,
    pub allow_calculate_total: bool,
    pub allow_collapse_threads: bool,
}

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_FILTER_DEPTH).contains(&self.max_depth)
            || !(1..=MAX_PREDICATES).contains(&self.max_predicates)
            || !(1..=MAX_SORT_KEYS).contains(&self.max_sort_keys)
            || !(1..=MAX_LIMIT).contains(&self.max_limit)
            || self.allowed_sort_keys == 0
            || self.allowed_sort_keys & !ALL_SORT_KEYS != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.tenant_id)?;
        let allowed_sort_keys = self.allowed_sort_keys & live.allowed_sort_keys;
        if allowed_sort_keys == 0 {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            max_depth: self.max_depth.min(live.max_depth),
            max_predicates: self.max_predicates.min(live.max_predicates),
            max_sort_keys: self.max_sort_keys.min(live.max_sort_keys),
            max_limit: self.max_limit.min(live.max_limit),
            allowed_sort_keys,
            allow_calculate_total: self.allow_calculate_total && live.allow_calculate_total,
            allow_collapse_threads: self.allow_collapse_threads && live.allow_collapse_threads,
            ..self
        })
    }
}

/// Current server evidence. Supply an empty inventory on incomplete reads.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub policy: Option<Policy>,
    pub readable_mailbox_ids: &'a [i64],
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub args: &'a Value,
}

/// Internal categories only. Expose a uniform refusal for access failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidArguments,
    TooDeep,
    TooManyPredicates,
    InvalidSort,
    InvalidLimit,
    Capacity,
}

// Both authority catalogs are crate-private. Tests check every shared and
// exclusive membership against admin-identity.
const PERM_CLASSES: &[(&str, &[&str])] = &[
    ("users.read", &["system", "security", "audit"]),
    ("users.create", &["system"]),
    ("users.delete", &["system"]),
    ("domains.read", &["system"]),
    ("domains.write", &["system"]),
    ("queue.read", &["system"]),
    ("queue.write", &["system"]),
    ("backup.read", &["system"]),
    ("backup.write", &["system"]),
    ("system.config", &["system"]),
    ("system.upgrade", &["system"]),
    ("mail.pipeline", &["system"]),
    ("mail.offline_policy", &["system"]),
    ("reports.read", &["system"]),
    ("users.suspend", &["security"]),
    ("users.password_reset", &["security"]),
    ("roles.manage", &["security"]),
    ("security.write", &["security"]),
    ("mail.security", &["security"]),
    ("identity.write", &["security"]),
    ("mam.write", &["security"]),
    ("compliance.write", &["security"]),
    ("compliance.read", &["security", "audit"]),
    ("scope_sets.manage", &["security"]),
    ("approvals.view", &["security"]),
    ("approvals.manage", &["security"]),
    ("sharing.read", &["security"]),
    ("sharing.manage", &["security"]),
    ("audit.read", &["audit"]),
    ("audit.export", &["audit"]),
    ("mam.read", &["audit"]),
    ("access.policy_read", &["security"]),
    ("access.policy_write", &["security"]),
    ("exchange.assessment.read", &["system", "security", "audit"]),
    ("exchange.assessment.run", &["system"]),
    ("exchange.assessment.decide", &["security"]),
    ("exchange.assessment.attest", &["audit"]),
    ("exchange.assessment.audit", &["audit"]),
    ("exchange.assessment.publish", &["security"]),
    ("exchange.assessment.delete", &["system"]),
];

struct Admin<'a> {
    actor: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: &'a [i64],
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

/// Project sealed principals from the same current session. Administrative
/// permissions only restrict a direct owner, never confer mailbox access.
pub struct Proof<'a> {
    domain: Option<i64>,
    user: (ActorId, Generation),
    mailbox_actor: (ActorId, Generation),
    account: MailboxId,
    direct_owner: bool,
    signed_admin: bool,
    signed_permissions: &'a [String],
    admin: Option<Admin<'a>>,
}

impl<'a> Proof<'a> {
    pub fn new(
        session: &'a AuthContext,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&'a AdminPrincipal>,
    ) -> Self {
        Self {
            domain: user.domain_id(),
            user: (user.user(), user.generation()),
            mailbox_actor: (mailbox.actor(), mailbox.generation()),
            account: mailbox.mailbox(),
            direct_owner: session.user_id() == user.user().get()
                && session.mailbox_id() == mailbox.mailbox().get()
                && session
                    .signed_domain_scope()
                    .is_none_or(|id| Some(id) == user.domain_id())
                && !session.is_guest()
                && !session.mailbox_blocked()
                && session.actor_id().is_none()
                && !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && mailbox.authority().is_owner()
                && mailbox.impersonator().is_none()
                && mailbox.agent_grant_id().is_none(),
            signed_admin: session.signed_admin(),
            signed_permissions: session.signed_permissions(),
            admin: admin.map(|admin| Admin {
                actor: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids(),
                unconfined: admin.is_unconfined(),
                global: !admin.global_permissions().is_empty(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_owner
            || self.domain != Some(binding.tenant_id)
            || self.user.1 != binding.generation
            || self.mailbox_actor != self.user
            || self.account != binding.account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        let admin = match (self.signed_admin, &self.admin) {
            (false, None) if self.signed_permissions.is_empty() => return Ok(()),
            (true, Some(admin)) => admin,
            _ => return Err(Denial::Forbidden),
        };
        let classes = admin.classes.ok_or(Denial::Forbidden)?;
        if admin.actor != self.user
            || admin.admin_scope != Some(binding.tenant_id)
            || !matches!(admin.roles, [id] if *id > 0)
            || !admin.unconfined
            || admin.global
            || classes.len() != 1
            || admin.permissions.is_empty()
            || admin.permissions.len() > PERM_CLASSES.len()
            || admin.permissions.contains("users.impersonate")
            || self.signed_permissions.len() > admin.permissions.len()
            || self
                .signed_permissions
                .iter()
                .any(|p| p.len() > 64 || !admin.permissions.contains(p))
        {
            return Err(Denial::Forbidden);
        }
        for permission in admin.permissions {
            if !PERM_CLASSES.iter().any(|(name, allowed)| {
                permission == name && allowed.iter().any(|class| classes.contains(*class))
            }) {
                return Err(Denial::Forbidden);
            }
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        policy.validate(binding.tenant_id)?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy,
            last_now: 0,
        })
    }

    /// Clockless terminal evidence only. Stronger observations supersede
    /// weaker ones. Success neither authorizes access nor reports quarantine.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (status.legal_hold, Denial::LegalHold),
            (status.immutable, Denial::Immutable),
            (status.locked, Denial::Locked),
            (status.compromised, Denial::Compromised),
            (status.revoked, Denial::Revoked),
            (status.disabled, Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn admit(
        &mut self,
        proof: &Proof<'_>,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Page, Denial> {
        if request.binding != self.binding || !request.matches_account() {
            return Err(Denial::Forbidden);
        }
        self.observe(live.binding, live.status)?;
        proof.authorize(self.binding)?;
        if live.status.quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }

        // A valid tightening survives even a query that it excludes.
        self.held_floor = floor;
        self.last_now = now;
        request.validate(live.readable_mailbox_ids, floor)
    }
}

impl Request<'_> {
    // The wire selector is part of the binding. Do not reveal or update a
    // terminal latch for a conflicting, noncanonical or unresolved selector.
    fn matches_account(self) -> bool {
        self.args.get("#accountId").is_none()
            && self
                .args
                .get("accountId")
                .and_then(Value::as_str)
                .is_some_and(|id| {
                    id.len() <= 19
                        && !id.starts_with('0')
                        && id.bytes().all(|b| b.is_ascii_digit())
                        && id.parse::<i64>().ok() == Some(self.binding.account_id.get())
                })
    }

    fn validate(self, ids: &[i64], floor: Policy) -> Result<Page, Denial> {
        let access = query::ReadableAccount {
            tenant_id: self.binding.tenant_id,
            account_id: self.binding.account_id.get(),
            readable_mailbox_ids: ids,
        };
        // Shared hard limits cover the full tree, mailbox exclusions, text
        // length, controls, bidi marks, fillers and variation selectors.
        let page =
            query::validate(self.binding.tenant_id, Some(access), self.args).map_err(|error| {
                match error {
                    QueryError::Unavailable => Denial::Forbidden,
                    QueryError::InvalidLimit => Denial::InvalidLimit,
                    QueryError::InvalidSort | QueryError::TooManySortKeys => Denial::InvalidSort,
                    QueryError::FilterTooDeep => Denial::TooDeep,
                    QueryError::TooManyClauses => Denial::TooManyPredicates,
                    _ => Denial::InvalidArguments,
                }
            })?;
        if page.limit > floor.max_limit {
            return Err(Denial::InvalidLimit);
        }
        for (key, allowed) in [
            ("calculateTotal", floor.allow_calculate_total),
            ("collapseThreads", floor.allow_collapse_threads),
        ] {
            if let Some(value) = self.args.get(key) {
                if value.as_bool().is_none_or(|enabled| enabled && !allowed) {
                    return Err(Denial::InvalidArguments);
                }
            }
        }
        if [
            "#calculateTotal",
            "#collapseThreads",
            "anchor",
            "anchorOffset",
            "#anchor",
            "#anchorOffset",
        ]
        .iter()
        .any(|key| self.args.get(*key).is_some())
        {
            return Err(Denial::InvalidArguments);
        }
        check_sort(self.args.get("sort"), floor)?;
        if let Some(root) = self.args.get("filter").filter(|v| !v.is_null()) {
            check_filter(root, floor)?;
        }
        Ok(page)
    }
}

fn check_sort(sort: Option<&Value>, floor: Policy) -> Result<(), Denial> {
    let keys: &[Value] = match sort {
        None | Some(Value::Null) => &[],
        Some(Value::Array(keys)) => keys.as_slice(),
        _ => return Err(Denial::InvalidSort),
    };
    if keys.len() > floor.max_sort_keys {
        return Err(Denial::InvalidSort);
    }
    // Empty and omitted comparators both execute in receivedAt order.
    let mut seen = if keys.is_empty() { RECEIVED_AT } else { 0 };
    for key in keys {
        let bit = match key.get("property").and_then(Value::as_str) {
            Some("receivedAt") => RECEIVED_AT,
            Some("sentAt") => SENT_AT,
            Some("size") => SIZE,
            Some("subject") => SUBJECT,
            Some("from") => FROM,
            _ => return Err(Denial::InvalidSort),
        };
        if seen & bit != 0 {
            return Err(Denial::InvalidSort);
        }
        seen |= bit;
    }
    if seen & !floor.allowed_sort_keys != 0 {
        return Err(Denial::InvalidSort);
    }
    Ok(())
}

// The shared validator already bounded every node, term and list. A leaf
// costs one predicate per field (at least one), including each excluded ID.
fn check_filter(root: &Value, floor: Policy) -> Result<(), Denial> {
    let mut pending = Vec::new();
    pending
        .try_reserve(query::MAX_CLAUSES)
        .map_err(|_| Denial::Capacity)?;
    pending.push((root, 1usize));
    let mut remaining = floor.max_predicates;
    while let Some((node, depth)) = pending.pop() {
        let fields = node.as_object().ok_or(Denial::InvalidArguments)?;
        if let Some(children) = fields.get("conditions").and_then(Value::as_array) {
            let next = depth.checked_add(1).ok_or(Denial::TooDeep)?;
            if next > floor.max_depth {
                return Err(Denial::TooDeep);
            }
            pending.extend(children.iter().map(|child| (child, next)));
            continue;
        }
        let exclusions = fields
            .get("inMailboxOtherThan")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        remaining = remaining
            .checked_sub(fields.len().max(1))
            .and_then(|n| n.checked_sub(exclusions))
            .ok_or(Denial::TooManyPredicates)?;
        if fields
            .values()
            .filter_map(Value::as_str)
            .any(|s| s.chars().any(|c| !c.is_ascii() && c.is_whitespace()))
        {
            return Err(Denial::InvalidArguments);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use Denial::*;

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_depth: MAX_FILTER_DEPTH,
        max_predicates: MAX_PREDICATES,
        max_sort_keys: MAX_SORT_KEYS,
        max_limit: MAX_LIMIT,
        allowed_sort_keys: ALL_SORT_KEYS,
        allow_calculate_total: true,
        allow_collapse_threads: true,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: MailboxId::new(12).unwrap(),
            generation: Generation(3),
        }
    }

    fn proof() -> Proof<'static> {
        let user = (ActorId::new(9).unwrap(), binding().generation);
        Proof {
            domain: Some(7),
            user,
            mailbox_actor: user,
            account: binding().account_id,
            direct_owner: true,
            signed_admin: false,
            signed_permissions: &[],
            admin: None,
        }
    }

    fn live(policy: Policy) -> Live<'static> {
        Live {
            binding: binding(),
            status: Status::default(),
            policy: Some(policy),
            readable_mailbox_ids: &[31, 32],
        }
    }

    fn request(args: &Value) -> Request<'_> {
        Request {
            binding: binding(),
            args,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), POLICY).unwrap()
    }

    fn query(args: Value, policy: Policy) -> Result<Page, Denial> {
        guard().admit(&proof(), live(policy), request(&args), 0)
    }

    #[test]
    fn binding_precedes_observation_and_all_latched_denials() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(bad, POLICY).err(), Some(Forbidden));
        }
        let args = json!({"accountId":"12"});
        let req = request(&args);
        let stop = Live {
            status: Status {
                revoked: true,
                quarantined: true,
                ..Status::default()
            },
            policy: None,
            ..live(POLICY)
        };
        let mut g = guard();
        for latched in [false, true] {
            for other in [
                Binding { tenant_id: 8, ..b },
                Binding {
                    account_id: MailboxId::new(13).unwrap(),
                    ..b
                },
                Binding {
                    generation: Generation(4),
                    ..b
                },
            ] {
                assert_eq!(g.observe(other, stop.status), Err(Forbidden));
                assert_eq!(
                    g.admit(
                        &proof(),
                        Live {
                            binding: other,
                            ..stop
                        },
                        req,
                        0
                    ),
                    Err(Forbidden)
                );
                assert_eq!(
                    g.admit(
                        &proof(),
                        stop,
                        Request {
                            binding: other,
                            ..req
                        },
                        0
                    ),
                    Err(Forbidden)
                );
            }
            for bad in [
                json!({"accountId":"13"}),
                json!({"accountId":"012"}),
                json!({"accountId":"12","#accountId":{}}),
            ] {
                assert_eq!(g.admit(&proof(), stop, request(&bad), 0), Err(Forbidden));
            }
            if !latched {
                assert!(g.admit(&proof(), live(POLICY), req, 0).is_ok());
            }
            let denied = Proof {
                direct_owner: false,
                ..proof()
            };
            assert_eq!(g.admit(&denied, stop, req, i64::MAX), Err(Revoked));
            assert_eq!(g.admit(&proof(), live(POLICY), req, 1), Err(Revoked));
        }
    }

    #[test]
    fn clockless_evidence_only_upgrades_terminal_priority() {
        let mut g = guard();
        let mut status = Status {
            quarantined: true,
            ..Status::default()
        };
        assert_eq!(g.observe(binding(), status), Ok(()));
        status.disabled = true;
        assert_eq!(g.observe(binding(), status), Err(Disabled));
        status.revoked = true;
        assert_eq!(g.observe(binding(), status), Err(Revoked));
        status.compromised = true;
        assert_eq!(g.observe(binding(), status), Err(Compromised));
        assert_eq!(
            g.observe(
                binding(),
                Status {
                    revoked: true,
                    ..Status::default()
                }
            ),
            Err(Compromised)
        );
        status.locked = true;
        assert_eq!(g.observe(binding(), status), Err(Locked));
        status.immutable = true;
        assert_eq!(g.observe(binding(), status), Err(Immutable));
        status.legal_hold = true;
        assert_eq!(g.observe(binding(), status), Err(LegalHold));
        assert_eq!(g.observe(binding(), Status::default()), Err(LegalHold));
    }

    #[test]
    fn only_authorized_owners_see_quarantine_or_query_diagnostics() {
        let mut g = guard();
        let args = json!({"accountId":"12","limit":0});
        let blocked = Live {
            policy: None,
            readable_mailbox_ids: &[],
            status: Status {
                quarantined: true,
                ..Status::default()
            },
            ..live(POLICY)
        };
        let other = (ActorId::new(10).unwrap(), binding().generation);
        let stale = (proof().user.0, Generation(2));
        for bad in [
            Proof {
                domain: None,
                ..proof()
            },
            Proof {
                domain: Some(8),
                ..proof()
            },
            Proof {
                account: MailboxId::new(13).unwrap(),
                ..proof()
            },
            Proof {
                direct_owner: false,
                ..proof()
            },
            Proof {
                mailbox_actor: other,
                ..proof()
            },
            Proof {
                mailbox_actor: stale,
                user: stale,
                ..proof()
            },
            Proof {
                signed_admin: true,
                ..proof()
            },
        ] {
            assert_eq!(g.admit(&bad, blocked, request(&args), -1), Err(Forbidden));
            assert_eq!(
                g.admit(&bad, live(POLICY), request(&args), 30),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.admit(&proof(), blocked, request(&args), -1),
            Err(Quarantined)
        );
        assert_eq!(
            g.admit(&proof(), live(POLICY), request(&args), 0),
            Err(InvalidLimit)
        );
    }

    #[test]
    fn permission_catalog_matches_every_canonical_class() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, table) = source
            .split_once("const PERM_CLASSES: &[(&str, &[&str])] = &[")
            .unwrap();
        let (body, _) = table.split_once("];").unwrap();
        let rows: Vec<_> = body.lines().filter_map(|s| s.split_once(", &[")).collect();
        assert_eq!(rows.len(), PERM_CLASSES.len());
        for ((name, allowed), (key, classes)) in PERM_CLASSES.iter().zip(rows) {
            assert_eq!(key.split('"').nth(1), Some(*name));
            assert_eq!(
                classes.split('"').skip(1).step_by(2).collect::<Vec<_>>(),
                *allowed
            );
        }
    }

    #[test]
    fn scoped_admin_requires_one_role_exact_sod_and_signed_subset() {
        let security = BTreeSet::from(["security".to_owned()]);
        let grants = BTreeSet::from(["users.read".to_owned(), "mail.security".to_owned()]);
        let admin = || Admin {
            actor: proof().user,
            admin_scope: Some(7),
            roles: &[5],
            unconfined: true,
            global: false,
            classes: Some(&security),
            permissions: &grants,
        };
        let signed = ["users.read".to_owned()];
        let check = |authority, claims: &[String]| {
            let p = Proof {
                signed_admin: true,
                signed_permissions: claims,
                admin: Some(authority),
                ..proof()
            };
            p.authorize(binding())
        };
        assert_eq!(check(admin(), &signed), Ok(()));
        assert_eq!(
            check(admin(), &["users.read".into(), "mail.security".into()]),
            Ok(())
        );
        assert_eq!(check(admin(), &["roles.manage".into()]), Err(Forbidden));
        let mixed = BTreeSet::from(["security".to_owned(), "system".to_owned()]);
        let wrong = BTreeSet::from(["mail.pipeline".to_owned()]);
        let impersonate = BTreeSet::from(["users.impersonate".to_owned()]);
        for bad in [
            Admin {
                actor: (proof().user.0, Generation(0)),
                ..admin()
            },
            Admin {
                admin_scope: None,
                ..admin()
            },
            Admin {
                admin_scope: Some(8),
                ..admin()
            },
            Admin {
                roles: &[],
                ..admin()
            },
            Admin {
                roles: &[5, 6],
                ..admin()
            },
            Admin {
                unconfined: false,
                ..admin()
            },
            Admin {
                global: true,
                ..admin()
            },
            Admin {
                classes: None,
                ..admin()
            },
            Admin {
                classes: Some(&mixed),
                ..admin()
            },
            Admin {
                permissions: &wrong,
                ..admin()
            },
            Admin {
                permissions: &impersonate,
                ..admin()
            },
        ] {
            assert_eq!(check(bad, &[]), Err(Forbidden));
        }
    }

    #[test]
    fn stale_policy_cannot_relax_any_cap_even_after_a_denial() {
        let mut g = guard();
        let tight = Policy {
            max_depth: 1,
            max_predicates: 1,
            max_sort_keys: 1,
            max_limit: 5,
            allowed_sort_keys: RECEIVED_AT | SIZE,
            allow_calculate_total: false,
            allow_collapse_threads: false,
            ..POLICY
        };
        let default_page = json!({"accountId":"12"});
        assert_eq!(
            g.admit(&proof(), live(tight), request(&default_page), 1),
            Err(InvalidLimit)
        );
        let mut check = |args: Value| g.admit(&proof(), live(POLICY), request(&args), 2);
        assert_eq!(
            check(json!({"accountId":"12","limit":5,"sort":[{"property":"size"}]})),
            Ok(Page {
                position: 0,
                limit: 5
            })
        );
        for (args, reason) in [
            (json!({"accountId":"12","limit":6}), InvalidLimit),
            (
                json!({"accountId":"12","limit":1,"filter":{"operator":"NOT","conditions":[{}]}}),
                TooDeep,
            ),
            (
                json!({"accountId":"12","limit":1,"filter":{"subject":"ok","minSize":0}}),
                TooManyPredicates,
            ),
            (
                json!({"accountId":"12","limit":1,"sort":[{"property":"size"},{"property":"receivedAt"}]}),
                InvalidSort,
            ),
            (
                json!({"accountId":"12","limit":1,"sort":[{"property":"subject"}]}),
                InvalidSort,
            ),
            (
                json!({"accountId":"12","limit":1,"collapseThreads":true}),
                InvalidArguments,
            ),
            (
                json!({"accountId":"12","limit":1,"calculateTotal":true}),
                InvalidArguments,
            ),
        ] {
            assert_eq!(check(args), Err(reason));
        }
        assert!(g.held_floor == tight);
    }

    #[test]
    fn overlapping_then_disjoint_allowlists_are_atomic() {
        let initial = Policy {
            allowed_sort_keys: SIZE | FROM,
            ..POLICY
        };
        let mut g = Guard::new(binding(), initial).unwrap();
        let args = json!({"accountId":"12","sort":[{"property":"size"}]});
        let req = request(&args);
        let overlap = Policy {
            allowed_sort_keys: SIZE | SUBJECT,
            ..POLICY
        };
        assert!(g.admit(&proof(), live(overlap), req, 3).is_ok());
        let disjoint = Policy {
            allowed_sort_keys: FROM | SUBJECT,
            max_limit: 1,
            allow_calculate_total: false,
            ..POLICY
        };
        assert_eq!(
            g.admit(&proof(), live(disjoint), req, 100),
            Err(InvalidPolicy)
        );
        assert_eq!(g.last_now, 3);
        assert!(
            g.held_floor
                == Policy {
                    allowed_sort_keys: SIZE,
                    ..POLICY
                }
        );
        assert!(g.admit(&proof(), live(POLICY), req, 4).is_ok());
        for args in [
            json!({"accountId":"12"}),
            json!({"accountId":"12","sort":null}),
            json!({"accountId":"12","sort":[]}),
        ] {
            assert_eq!(
                g.admit(&proof(), live(POLICY), request(&args), 4),
                Err(InvalidSort)
            );
        }
    }

    #[test]
    fn invalid_policies_and_clocks_cannot_poison_state() {
        let mut g = guard();
        let args = json!({"accountId":"12"});
        let req = request(&args);
        assert!(g.admit(&proof(), live(POLICY), req, 3).is_ok());
        let tight = Policy {
            max_limit: 1,
            ..POLICY
        };
        for bad in [
            Policy {
                tenant_id: 8,
                ..tight
            },
            Policy {
                max_depth: 0,
                ..tight
            },
            Policy {
                max_depth: usize::MAX,
                ..tight
            },
            Policy {
                max_predicates: 0,
                ..tight
            },
            Policy {
                max_predicates: usize::MAX,
                ..tight
            },
            Policy {
                max_sort_keys: 0,
                ..tight
            },
            Policy {
                max_sort_keys: usize::MAX,
                ..tight
            },
            Policy {
                max_limit: 0,
                ..tight
            },
            Policy {
                max_limit: i32::MAX,
                ..tight
            },
            Policy {
                allowed_sort_keys: 0,
                ..tight
            },
            Policy {
                allowed_sort_keys: u8::MAX,
                ..tight
            },
        ] {
            assert_eq!(Guard::new(binding(), bad).err(), Some(InvalidPolicy));
            assert_eq!(g.admit(&proof(), live(bad), req, 100), Err(InvalidPolicy));
        }
        for now in [-1, 2, i64::MAX] {
            assert_eq!(g.admit(&proof(), live(tight), req, now), Err(InvalidClock));
        }
        assert_eq!(g.last_now, 3);
        assert!(g.held_floor == POLICY);
        assert!(g.admit(&proof(), live(POLICY), req, 4).is_ok());
    }

    #[test]
    fn filter_depth_counts_root_and_predicates_span_branches_fields_and_ids() {
        let check =
            |filter: Value, policy| query(json!({"accountId":"12","filter":filter}), policy);
        let mut tree = json!({"text":"two words"});
        for _ in 1..MAX_FILTER_DEPTH {
            tree = json!({"operator":"NOT","conditions":[tree]});
        }
        assert!(check(tree.clone(), POLICY).is_ok());
        assert_eq!(
            check(json!({"operator":"OR","conditions":[tree]}), POLICY),
            Err(TooDeep)
        );
        let branches = json!({"operator":"AND","conditions":[
            {"subject":"ok","hasAttachment":false},
            {"operator":"OR","conditions":[{},{"inMailboxOtherThan":["31","32"]}]}
        ]});
        assert!(check(
            branches.clone(),
            Policy {
                max_predicates: 6,
                ..POLICY
            }
        )
        .is_ok());
        assert_eq!(
            check(
                branches,
                Policy {
                    max_predicates: 5,
                    ..POLICY
                }
            ),
            Err(TooManyPredicates)
        );
        assert_eq!(
            check(
                json!({"operator":"AND","conditions":vec![json!({}); MAX_PREDICATES]}),
                POLICY
            ),
            Err(TooManyPredicates)
        );
        assert_eq!(
            check(json!({"operator":"AND","conditions":[]}), POLICY),
            Err(InvalidArguments)
        );
        assert_eq!(
            check(
                json!({"operator":"OR","conditions":[{},{"inMailbox":"33"}]}),
                POLICY
            ),
            Err(Forbidden)
        );
        assert_eq!(
            check(json!({"minSize":-0.0}), POLICY),
            Err(InvalidArguments)
        );
    }

    #[test]
    fn comparator_schema_and_limits_are_exact() {
        for (name, mask) in [
            ("receivedAt", RECEIVED_AT),
            ("sentAt", SENT_AT),
            ("subject", SUBJECT),
            ("from", FROM),
            ("size", SIZE),
        ] {
            let args = json!({"accountId":"12", "sort":[{"property":name,"isAscending":false}]});
            assert!(query(
                args.clone(),
                Policy {
                    allowed_sort_keys: mask,
                    ..POLICY
                }
            )
            .is_ok());
            assert_eq!(
                query(
                    args,
                    Policy {
                        allowed_sort_keys: ALL_SORT_KEYS ^ mask,
                        ..POLICY
                    }
                ),
                Err(InvalidSort)
            );
        }
        let sort = |keys: Value| query(json!({"accountId":"12","sort":keys}), POLICY);
        assert!(sort(json!([{"property":"from"},{"property":"subject"}])).is_ok());
        for bad in [
            json!([{"property":"size"},{"property":"size","isAscending":false}]),
            json!([{"property":"size"},{"property":"from"},{"property":"subject"}]),
            json!([{"property":"Subject"}]),
            json!([{"property":"to"}]),
            json!([{"property":"from","isAscending":1}]),
            json!([{"property":"from","collation":"x"}]),
        ] {
            assert_eq!(sort(bad), Err(InvalidSort));
        }
        assert_eq!(
            query(json!({"accountId":"12","limit":MAX_LIMIT}), POLICY),
            Ok(Page {
                position: 0,
                limit: MAX_LIMIT
            })
        );
        for n in [
            json!(-1),
            json!(-0.0),
            json!(0),
            json!(1.5),
            json!(MAX_LIMIT + 1),
            json!(u64::MAX),
            Value::Null,
        ] {
            assert_eq!(
                query(json!({"accountId":"12","limit":n}), POLICY),
                Err(InvalidLimit)
            );
        }
        assert_eq!(
            query(
                json!({"accountId":"12","position":i32::MAX,"limit":1}),
                POLICY
            ),
            Err(InvalidArguments)
        );
    }

    #[test]
    fn rejected_text_and_sort_keys_never_enter_diagnostics() {
        for c in "\0\t\n\u{c}\u{1f}\u{7f}\u{85}\u{9f}\u{a0}\u{34f}\u{61c}\u{115f}\u{1160}\u{2007}\u{200f}\u{202e}\u{2067}\u{3000}\u{3164}\u{fe00}\u{fe0f}\u{ffa0}\u{e0100}\u{e01ef}".chars() {
            let args = json!({"accountId":"12","filter":{"operator":"NOT","conditions":[
                {"subject":format!("private{c}term"),"from":"person@example.invalid"}
            ]}});
            assert_eq!(format!("{:?}",query(args,POLICY)),"Err(InvalidArguments)");
            let args = json!({"accountId":"12","sort":[{"property":format!("size{c}")}]});
            assert_eq!(format!("{:?}",query(args,POLICY)),"Err(InvalidSort)");
        }
    }
}
