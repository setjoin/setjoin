//! RFC 9208 preflight for one root of a resolved mailbox. Run for every
//! applicable root under the same lock as the write. Never credit a pending
//! purge or use an earlier projection as authority for a later command.
//! User SETQUOTA remains denied by [crate::quota_status_acl_guard].
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
pub use crate::quota_root_guard::MAX_NAME_BYTES;
use crate::shared_namespace::Permission;
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

const MAX_COUNTER: u64 = i64::MAX as u64;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub user_id: i64,
    pub generation: Generation,
}

/// Current effective rights for this exact actor and selection.
#[derive(Clone, Copy)]
pub struct Acl<'a> {
    pub scope: Scope,
    pub rights: &'a EffectiveRights,
    pub read_only: bool,
}

/// Both resources are mandatory. Zero is a hard ceiling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// RFC 9208 STORAGE units of 1024 octets.
    pub storage: u64,
    pub messages: u64,
}

/// Keep exact octets through addition, subtraction and hold checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    pub bytes: u64,
    pub messages: u64,
}

#[derive(Clone, Copy)]
pub struct Root<'a> {
    pub scope: Scope,
    pub name: &'a str,
    pub limits: Limits,
    pub used: Usage,
    /// Protected subset of used. None means hold evidence is unavailable.
    pub legal_hold: Option<Usage>,
}

#[derive(Clone, Copy)]
pub enum Operation {
    Inspect,
    /// Internal policy update only, after checking administrative target reach.
    Tighten(Limits),
    Charge(Usage),
    /// Use the exact distinct targets from the locked EXPUNGE plan. Only
    /// Some(false) confirms that every target is individually unprotected.
    Purge {
        removed: Usage,
        targets_held: Option<bool>,
    },
}

/// Only the decoded name may originate from the IMAP client.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub scope: Scope,
    pub name: &'a str,
    pub operation: Operation,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Projection {
    pub limits: Limits,
    pub used: Usage,
}

/// Safe for diagnostics. Never attach a name, principal or counter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    InvalidRoot,
    InvalidDelta,
    Overflow,
    LegalHold,
    CeilingIncrease,
    OverQuota,
}

impl Limits {
    fn capacity(self) -> Result<Usage, Denial> {
        Usage {
            bytes: self.storage.checked_mul(1024).ok_or(Denial::Overflow)?,
            messages: self.messages,
        }
        .checked()
    }
}

impl Usage {
    fn checked(self) -> Result<Self, Denial> {
        if self.bytes > MAX_COUNTER || self.messages > MAX_COUNTER {
            return Err(Denial::Overflow);
        }
        Ok(self)
    }

    fn covers(self, other: Self) -> bool {
        self.bytes >= other.bytes && self.messages >= other.messages
    }
}

// Names are opaque and case-sensitive, including the empty default root.
// Never infer tenant membership from a prefix or normalize two names together.
fn validate_name(name: &str) -> Result<(), Denial> {
    if name.len() > MAX_NAME_BYTES
        || name.trim() != name
        || name.chars().any(|c| {
            c.is_control()
                || (c != ' ' && c.is_whitespace())
                || matches!(
                    c,
                    '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                        | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}'
                        | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}'
                        | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                        | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                        | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                        | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                        | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                        | '\u{e0000}'..='\u{e0fff}'
                )
        })
    {
        return Err(Denial::InvalidRoot);
    }
    Ok(())
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    scope: Scope,
) -> Result<(), Denial> {
    if user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || user.domain_id() != Some(scope.tenant_id)
        || user.user().get() != scope.user_id
        || user.generation() != scope.generation
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != scope.mailbox_id
        || mailbox.generation() != scope.generation
        || !mailbox.authority().can_read()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

fn quota_admin(admin: &AdminPrincipal, scope: Scope) -> bool {
    admin.actor().get() == scope.user_id
        && admin.generation() == scope.generation
        && admin.require_permission("users.create").is_ok()
        && (!admin.sod_enforced() || admin.active_sod_classes().contains("system"))
        && match admin.enforced_domain_scope() {
            Some(tenant) => tenant == scope.tenant_id,
            None => admin.global_any(&["users.create"]),
        }
}

/// Supply fresh principals from the same eligible session. Resolve by the
/// entire key in one tenant, returning None on absence, ambiguity or failure.
/// The lookup must include the committed limits and independent hold evidence.
pub fn preflight<'a>(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    admin: Option<&AdminPrincipal>,
    acl: Acl<'_>,
    request: Request<'_>,
    now: i64,
    lookup: impl FnOnce(Scope, &str) -> Option<Root<'a>>,
) -> Result<Projection, Denial> {
    require_direct_user(user, mailbox, request.scope)?;
    if !matches!(request.operation, Operation::Inspect) && !mailbox.authority().can_mutate() {
        return Err(Denial::AccessDenied);
    }
    evaluate(
        acl,
        request,
        now,
        || admin.is_some_and(|a| quota_admin(a, request.scope)),
        lookup,
    )
}

fn evaluate<'a>(
    acl: Acl<'_>,
    request: Request<'_>,
    now: i64,
    can_administer: impl FnOnce() -> bool,
    lookup: impl FnOnce(Scope, &str) -> Option<Root<'a>>,
) -> Result<Projection, Denial> {
    let Request {
        scope,
        name,
        operation,
    } = request;
    if now < 0
        || scope.tenant_id <= 0
        || scope.mailbox_id <= 0
        || scope.user_id <= 0
        || scope.generation == Generation(0)
        || scope != acl.scope
        || !acl.rights.allows(Permission::Lookup)
        || !acl.rights.allows(Permission::Read)
        || (!matches!(operation, Operation::Inspect) && acl.read_only)
    {
        return Err(Denial::AccessDenied);
    }
    let allowed = match operation {
        Operation::Inspect => true,
        Operation::Tighten(_) => acl.rights.allows(Permission::Administer) && can_administer(),
        Operation::Charge(_) => acl.rights.allows(Permission::Insert),
        Operation::Purge { .. } => acl.rights.allows(Permission::Expunge),
    };
    if !allowed {
        return Err(Denial::AccessDenied);
    }
    match operation {
        Operation::Inspect => {}
        Operation::Tighten(limits) => {
            limits.capacity()?;
        }
        Operation::Purge { targets_held, .. } if targets_held != Some(false) => {
            return Err(Denial::LegalHold);
        }
        Operation::Charge(delta) | Operation::Purge { removed: delta, .. } => {
            delta.checked()?;
            if delta.messages == 0 {
                return Err(Denial::InvalidDelta);
            }
        }
    }
    validate_name(name)?;
    let root = lookup(scope, name).ok_or(Denial::AccessDenied)?;
    // Exact equality with the validated input also excludes malformed rows.
    if root.scope != scope || root.name != name {
        return Err(Denial::AccessDenied);
    }
    root.project(operation)
}

impl Root<'_> {
    fn project(self, operation: Operation) -> Result<Projection, Denial> {
        let mut used = self.used.checked()?;
        let floor = self.legal_hold.ok_or(Denial::LegalHold)?.checked()?;
        if !used.covers(floor) {
            return Err(Denial::LegalHold);
        }
        // A hold cannot be weakened by changing policy, spending a future
        // release, or balancing a held target against unrelated live mail.
        if let Operation::Purge { removed, .. } = operation {
            used = Usage {
                bytes: used
                    .bytes
                    .checked_sub(removed.bytes)
                    .ok_or(Denial::InvalidDelta)?,
                messages: used
                    .messages
                    .checked_sub(removed.messages)
                    .ok_or(Denial::InvalidDelta)?,
            };
            if !used.covers(floor) {
                return Err(Denial::LegalHold);
            }
        }
        let limits = match operation {
            Operation::Tighten(next) => next,
            _ => self.limits,
        };
        let capacity = limits.capacity()?;
        if !capacity.covers(floor) {
            return Err(Denial::LegalHold);
        }
        match operation {
            Operation::Tighten(_) => {
                let current = self.limits.capacity()?;
                if !current.covers(floor) {
                    return Err(Denial::LegalHold);
                }
                if !current.covers(capacity) {
                    return Err(Denial::CeilingIncrease);
                }
                if !capacity.covers(used) {
                    return Err(Denial::OverQuota);
                }
            }
            Operation::Charge(delta) => {
                used = Usage {
                    bytes: used
                        .bytes
                        .checked_add(delta.bytes)
                        .ok_or(Denial::Overflow)?,
                    messages: used
                        .messages
                        .checked_add(delta.messages)
                        .ok_or(Denial::Overflow)?,
                }
                .checked()?;
                if !capacity.covers(used) {
                    return Err(Denial::OverQuota);
                }
            }
            // An existing overage remains visible and may be reduced safely.
            Operation::Inspect | Operation::Purge { .. } => {}
        }
        Ok(Projection { limits, used })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate as rights, DelegateRole};
    use crate::shared_namespace::Grant;
    use Denial::*;
    use Operation::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
        generation: Generation(4),
    };
    const ROOT: Root<'static> = Root {
        scope: SCOPE,
        name: "Team",
        limits: limits(8, 6),
        used: usage(4096, 4),
        legal_hold: Some(usage(1025, 2)),
    };

    const fn limits(storage: u64, messages: u64) -> Limits {
        Limits { storage, messages }
    }

    const fn usage(bytes: u64, messages: u64) -> Usage {
        Usage { bytes, messages }
    }

    fn purge(bytes: u64, messages: u64) -> Operation {
        Purge {
            removed: usage(bytes, messages),
            targets_held: Some(false),
        }
    }

    fn acl(rights: &EffectiveRights) -> Acl<'_> {
        Acl {
            scope: SCOPE,
            rights,
            read_only: false,
        }
    }

    fn request(operation: Operation) -> Request<'static> {
        Request {
            scope: SCOPE,
            name: ROOT.name,
            operation,
        }
    }

    fn no_lookup(_: Scope, _: &str) -> Option<Root<'static>> {
        panic!("unexpected quota lookup")
    }

    fn run(root: Root<'_>, operation: Operation) -> Result<Projection, Denial> {
        let owner = rights(DelegateRole::Owner.grant(), "");
        evaluate(
            acl(&owner),
            request(operation),
            0,
            || true,
            |scope, name| {
                assert!(scope == SCOPE && name == ROOT.name);
                Some(root)
            },
        )
    }

    #[test]
    fn scope_and_clock_precede_names_permissions_and_lookup() {
        let owner = rights(DelegateRole::Owner.grant(), "");
        let check = |access, req, now| {
            assert_eq!(
                evaluate(access, req, now, || panic!("admin probe"), no_lookup),
                Err(AccessDenied)
            );
        };
        let req = Request {
            name: "\n",
            ..request(Tighten(limits(u64::MAX, 0)))
        };
        check(acl(&owner), req, -1);
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                mailbox_id: -1,
                ..SCOPE
            },
            Scope {
                user_id: 0,
                ..SCOPE
            },
            Scope {
                generation: Generation(0),
                ..SCOPE
            },
        ] {
            check(
                Acl {
                    scope,
                    ..acl(&owner)
                },
                Request { scope, ..req },
                0,
            );
        }
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                mailbox_id: 9,
                ..SCOPE
            },
            Scope {
                user_id: 9,
                ..SCOPE
            },
            Scope {
                generation: Generation(9),
                ..SCOPE
            },
        ] {
            check(
                Acl {
                    scope,
                    ..acl(&owner)
                },
                req,
                0,
            );
            let foreign = Root {
                scope,
                legal_hold: None,
                ..ROOT
            };
            assert_eq!(run(foreign, Inspect), Err(AccessDenied));
        }
    }

    #[test]
    fn effective_rights_and_server_administration_are_independent() {
        for (operation, mask) in [
            (Inspect, "-l"),
            (Inspect, "-r"),
            (Charge(usage(1, 1)), "-i"),
            (purge(1, 1), "-e"),
            (Tighten(ROOT.limits), "-a"),
        ] {
            let masked = rights(DelegateRole::Owner.grant(), mask);
            let revoked = rights(Grant::Revoked, "");
            for access in [acl(&masked), acl(&revoked)] {
                assert_eq!(
                    evaluate(access, request(operation), 0, || true, no_lookup),
                    Err(AccessDenied)
                );
            }
        }
        let owner = rights(DelegateRole::Owner.grant(), "");
        let access = acl(&owner);
        assert_eq!(
            evaluate(
                access,
                request(Tighten(ROOT.limits)),
                0,
                || false,
                no_lookup
            ),
            Err(AccessDenied)
        );
        for op in [Tighten(ROOT.limits), Charge(usage(1, 1)), purge(1, 1)] {
            let read_only = Acl {
                read_only: true,
                ..access
            };
            assert_eq!(
                evaluate(read_only, request(op), 0, || true, no_lookup),
                Err(AccessDenied)
            );
        }
    }

    #[test]
    fn only_exact_scoped_names_resolve_including_the_default() {
        let reader = rights(DelegateRole::Reviewer.grant(), "");
        let access = acl(&reader);
        let boundary = "é".repeat(MAX_NAME_BYTES / 2);
        for name in ["", "Team Archive", "收件箱", &boundary] {
            let req = Request {
                name,
                ..request(Inspect)
            };
            let result = evaluate(access, req, 0, || false, |_, _| Some(Root { name, ..ROOT }));
            assert_eq!(
                result,
                Ok(Projection {
                    limits: ROOT.limits,
                    used: ROOT.used
                })
            );
        }
        assert_eq!(
            evaluate(access, request(Inspect), 0, || false, |_, _| None),
            Err(AccessDenied)
        );
        for name in ["team", "other/Team", "private\nroot"] {
            assert_eq!(run(Root { name, ..ROOT }, Inspect), Err(AccessDenied));
        }
        let oversized = format!("{boundary}x");
        for name in [" ", " Team", "Team ", &oversized] {
            let req = Request {
                name,
                ..request(Inspect)
            };
            assert_eq!(
                evaluate(access, req, 0, || false, no_lookup),
                Err(InvalidRoot)
            );
        }
    }

    #[test]
    fn invisible_names_never_reach_lookup_or_diagnostics() {
        let reader = rights(DelegateRole::Reviewer.grant(), "");
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e007f}',
            '\u{e0100}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            let name = format!("private{c}mail");
            let req = Request {
                name: &name,
                ..request(Inspect)
            };
            let error = evaluate(acl(&reader), req, 0, || false, no_lookup);
            assert_eq!(error, Err(InvalidRoot));
            assert_eq!(format!("{error:?}"), "Err(InvalidRoot)");
        }
    }

    #[test]
    fn ceilings_can_only_tighten_independently_and_never_force_a_purge() {
        for next in [ROOT.limits, limits(4, 6), limits(8, 4), limits(4, 4)] {
            assert_eq!(
                run(ROOT, Tighten(next)),
                Ok(Projection {
                    limits: next,
                    used: ROOT.used
                })
            );
        }
        for next in [limits(9, 4), limits(4, 7)] {
            assert_eq!(run(ROOT, Tighten(next)), Err(CeilingIncrease));
        }
        for next in [limits(3, 6), limits(8, 3)] {
            assert_eq!(run(ROOT, Tighten(next)), Err(OverQuota));
        }
        let tighter = Root {
            limits: limits(4, 4),
            ..ROOT
        };
        assert_eq!(run(tighter, Tighten(ROOT.limits)), Err(CeilingIncrease));
    }

    #[test]
    fn hold_wins_over_policy_and_protects_each_resource_to_the_last_byte() {
        let invalid_policy = Root {
            limits: limits(u64::MAX, 0),
            ..ROOT
        };
        for next in [limits(1, 7), limits(9, 1), limits(0, 0)] {
            assert_eq!(run(ROOT, Tighten(next)), Err(LegalHold));
            assert_eq!(run(invalid_policy, Tighten(next)), Err(LegalHold));
        }
        assert_eq!(run(invalid_policy, purge(3072, 1)), Err(LegalHold));
        assert_eq!(run(ROOT, purge(3072, 1)), Err(LegalHold));
        assert_eq!(run(ROOT, purge(1, 3)), Err(LegalHold));
        let remaining = usage(1025, 2);
        assert_eq!(
            run(ROOT, purge(3071, 2)),
            Ok(Projection {
                limits: ROOT.limits,
                used: remaining
            })
        );
        let held = Root {
            used: remaining,
            ..ROOT
        };
        assert!(run(held, Tighten(limits(2, 2))).is_ok());
        for targets_held in [None, Some(true)] {
            let op = Purge {
                removed: usage(1, 1),
                targets_held,
            };
            assert_eq!(run(ROOT, op), Err(LegalHold));
        }
        for legal_hold in [None, Some(usage(4097, 1)), Some(usage(1, 5))] {
            let root = Root { legal_hold, ..ROOT };
            assert_eq!(run(root, Tighten(ROOT.limits)), Err(LegalHold));
            assert_eq!(run(root, purge(1, 1)), Err(LegalHold));
        }
    }

    #[test]
    fn checked_charges_preserve_hard_zero_and_allow_safe_overage_recovery() {
        assert_eq!(
            run(ROOT, Charge(usage(4096, 2))),
            Ok(Projection {
                limits: ROOT.limits,
                used: usage(8192, 6)
            })
        );
        for delta in [usage(4097, 1), usage(1, 3)] {
            assert_eq!(run(ROOT, Charge(delta)), Err(OverQuota));
        }
        let empty = Root {
            used: usage(0, 0),
            legal_hold: Some(usage(0, 0)),
            ..ROOT
        };
        assert!(run(empty, Tighten(limits(0, 0))).is_ok());
        for limits in [limits(0, 1), limits(1, 0)] {
            assert_eq!(
                run(Root { limits, ..empty }, Charge(usage(1, 1))),
                Err(OverQuota)
            );
        }
        let over = Root {
            limits: limits(2, 2),
            ..ROOT
        };
        assert!(run(over, Inspect).is_ok());
        assert!(run(over, purge(1, 1)).is_ok());
        assert_eq!(run(over, Charge(usage(1, 1))), Err(OverQuota));
    }

    #[test]
    fn reject_unrepresentable_input_before_lookup_and_check_live_arithmetic() {
        let owner = rights(DelegateRole::Owner.grant(), "");
        for operation in [
            Tighten(limits(u64::MAX, 1)),
            Tighten(limits(MAX_COUNTER / 1024 + 1, 1)),
            Tighten(limits(1, MAX_COUNTER + 1)),
            Charge(usage(u64::MAX, 1)),
            purge(1, u64::MAX),
        ] {
            assert_eq!(
                evaluate(acl(&owner), request(operation), 0, || true, no_lookup),
                Err(Overflow)
            );
        }
        for operation in [Charge(usage(1, 0)), purge(0, 0)] {
            assert_eq!(
                evaluate(acl(&owner), request(operation), 0, || true, no_lookup),
                Err(InvalidDelta)
            );
        }
        let max = limits(MAX_COUNTER / 1024, MAX_COUNTER);
        assert!(run(
            Root {
                limits: max,
                ..ROOT
            },
            Tighten(max)
        )
        .is_ok());
        assert_eq!(
            run(
                Root {
                    limits: limits(u64::MAX, 1),
                    ..ROOT
                },
                Inspect
            ),
            Err(Overflow)
        );
        for delta in [usage(MAX_COUNTER, 1), usage(1, MAX_COUNTER)] {
            assert_eq!(run(ROOT, Charge(delta)), Err(Overflow));
        }
        for operation in [purge(4097, 1), purge(1, 5)] {
            assert_eq!(run(ROOT, operation), Err(InvalidDelta));
        }
    }
}
