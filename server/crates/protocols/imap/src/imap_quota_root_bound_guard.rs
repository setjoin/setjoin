//! RFC 9208 admission for a nonnegative charge against all QUOTAROOT rows.
//! Keep one guard per authenticated session and serialize observations and
//! checks. Supply the complete locked inventory, effective rights and a
//! server-issued operation key stable across retries. Rotate the session
//! after losing guard state. No names, identities or counters are returned.
//!
//! This preflight does not reserve space. Recheck all roots and authority
//! in the committing transaction. Map every denial to a generic wire error.
#![forbid(unsafe_code)]

pub use crate::imap_quota_set_acl_guard::{WriteKey, MAX_WRITES};
pub use crate::imap_search_cost_budget_guard::Authority;
use crate::quota_move::QuotaResource;
pub use crate::quota_root_guard::{MAX_NAME_BYTES, MAX_ROOTS};
pub use crate::quota_root_policy_guard::Scope;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::UserPrincipal;
use setjoin_authz::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_NOW: i64 = 253_402_300_799;
type Digest = CtOutput<Sha256>;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub session_id: u64,
    pub generation: Generation,
}

/// Positive inclusive ceilings. STORAGE must fit a signed octet counter.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub max_storage_kib: i64,
    pub max_messages: i64,
    pub max_roots: usize,
    pub allow_default_root: bool,
    /// Nonempty subset of STORAGE and MESSAGE.
    pub resource_mask: u8,
}

impl Policy {
    pub const STORAGE: u8 = 1;
    pub const MESSAGE: u8 = 2;
    pub const MAX: Self = Self {
        max_storage_kib: i64::MAX / 1024,
        max_messages: i64::MAX,
        max_roots: MAX_ROOTS,
        allow_default_root: true,
        resource_mask: Self::STORAGE | Self::MESSAGE,
    };

    fn validate(self) -> Result<Self, Denial> {
        if !(1..=Self::MAX.max_storage_kib).contains(&self.max_storage_kib)
            || self.max_messages <= 0
            || !(1..=MAX_ROOTS).contains(&self.max_roots)
            || self.resource_mask == 0
            || self.resource_mask & !Self::MAX.resource_mask != 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_storage_kib: self.max_storage_kib.min(live.max_storage_kib),
            max_messages: self.max_messages.min(live.max_messages),
            max_roots: self.max_roots.min(live.max_roots),
            allow_default_root: self.allow_default_root && live.allow_default_root,
            resource_mask: self.resource_mask & live.resource_mask,
        }
        .validate()
    }
}

/// Independently resolved owner and decoded, case-sensitive root name.
/// The empty string is the default root. Preserve duplicate rows for rejection.
#[derive(Clone, Copy)]
pub struct Root<'a> {
    pub scope: Scope,
    pub name: &'a str,
    pub resources: &'a [Resource<'a>],
}

/// STORAGE is measured in KiB and MESSAGE in individual messages.
/// A zero root limit is a hard zero, never an unlimited allowance.
#[derive(Clone, Copy)]
pub struct Resource<'a> {
    pub name: &'a str,
    pub usage: i64,
    pub limit: i64,
}

/// Trusted session evidence. Supply the effective grant for this mailbox
/// after negative ACLs and a complete snapshot of all applicable roots.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub closed: bool,
    pub quarantined: bool,
    pub eligible: bool,
    pub read_only: bool,
    pub mailbox_id: i64,
    pub grant: Grant<'a>,
    pub policy: Policy,
    pub roots: &'a [Root<'a>],
}

/// Trusted charge, rounded up to whole KiB before admission. Never credit
/// anticipated removals or let the client choose a subset of the roots.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub mailbox_id: i64,
    pub storage_kib: i64,
    pub messages: i64,
    pub key: WriteKey,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Closed,
    Quarantined,
    InvalidPolicy,
    InvalidTime,
    InvalidDigest,
    InvalidRoot,
    InvalidResource,
    InvalidUsage,
    Overflow,
    OverQuota,
    Replay,
    Capacity,
}

fn require_direct_user(user: &UserPrincipal, binding: Binding) -> Result<(), Denial> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() <= 0
        || user.generation() == Generation(0)
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

fn authorize(auth: &Authority<'_>, scope: Scope, binding: Binding) -> Result<(), Denial> {
    let Authority {
        user,
        mailbox,
        admin,
    } = auth;
    require_direct_user(user, binding)?;
    if user.user().get() != scope.user_id
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != scope.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().is_owner()
        || mailbox.require_mutate().is_err()
    {
        return Err(Denial::AccessDenied);
    }
    let Some(admin) = admin else {
        return Ok(());
    };
    if admin.actor() != user.user()
        || admin.generation() != user.generation()
        || !admin.sod_enforced()
        || !admin.is_unconfined()
        || !admin.global_permissions().is_empty()
    {
        return Err(Denial::AccessDenied);
    }
    check_role(
        binding.tenant_id,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.active_sod_classes(),
        admin.permissions(),
        |p| admin.global_any(&[p]) || admin.refused_for_scope(&[p]),
    )
}

fn check_role(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    classes: &BTreeSet<String>,
    permissions: &BTreeSet<String>,
    forbidden: impl Fn(&str) -> bool,
) -> Result<(), Denial> {
    if admin_scope != Some(tenant)
        || roles != 1
        || classes.len() != 1
        || permissions.is_empty()
        || permissions.len() > MAX_SCOPES
        || permissions.iter().any(|p| {
            p.len() > MAX_SCOPE_BYTES
                || p == "users.impersonate"
                || forbidden(p)
                || !permission_classes(p).iter().any(|c| classes.contains(*c))
        })
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

// The admin-identity PERM_CLASSES catalog is private. Test parity below.
fn permission_classes(permission: &str) -> &'static [&'static str] {
    match permission {
        "users.read" | "exchange.assessment.read" => &["system", "security", "audit"],
        "compliance.read" => &["security", "audit"],
        "users.create"
        | "users.delete"
        | "domains.read"
        | "domains.write"
        | "queue.read"
        | "queue.write"
        | "backup.read"
        | "backup.write"
        | "system.config"
        | "system.upgrade"
        | "mail.pipeline"
        | "mail.offline_policy"
        | "reports.read"
        | "exchange.assessment.run"
        | "exchange.assessment.delete" => &["system"],
        "users.suspend"
        | "users.password_reset"
        | "roles.manage"
        | "security.write"
        | "mail.security"
        | "identity.write"
        | "mam.write"
        | "compliance.write"
        | "scope_sets.manage"
        | "approvals.view"
        | "approvals.manage"
        | "sharing.read"
        | "sharing.manage"
        | "access.policy_read"
        | "access.policy_write"
        | "exchange.assessment.decide"
        | "exchange.assessment.publish" => &["security"],
        "audit.read"
        | "audit.export"
        | "mam.read"
        | "exchange.assessment.attest"
        | "exchange.assessment.audit" => &["audit"],
        _ => &[],
    }
}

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

pub struct Guard {
    binding: Binding,
    user_id: i64,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    spent: Vec<(Digest, i64)>,
}

impl Guard {
    pub fn new(binding: Binding, user: &UserPrincipal, policy: Policy) -> Result<Self, Denial> {
        require_direct_user(user, binding)?;
        Self::bind_verified(binding, user.user().get(), policy)
    }

    fn bind_verified(binding: Binding, user_id: i64, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.session_id == 0
            || binding.generation == Generation(0)
            || user_id <= 0
        {
            return Err(Denial::AccessDenied);
        }
        Ok(Self {
            binding,
            user_id,
            terminal: None,
            held_floor: policy.validate()?,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Report matching lifecycle events even between commands. Only stronger
    /// evidence can replace a latched reason. Success grants no access.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        for (present, reason) in [
            (live.legal_hold, Denial::LegalHold),
            (live.immutable, Denial::Immutable),
            (live.locked, Denial::Locked),
            (live.compromised, Denial::Compromised),
            (
                live.revoked || matches!(live.grant, Grant::Revoked),
                Denial::Revoked,
            ),
            (live.disabled, Denial::Disabled),
            (live.closed, Denial::Closed),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals and nondecreasing Unix seconds.
    pub fn check(
        &mut self,
        auth: &Authority<'_>,
        live: Live<'_>,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(live, request, now, |scope| {
            authorize(auth, scope, request.binding)
        })
    }

    fn admit(
        &mut self,
        live: Live<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce(Scope) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        self.observe(live)?;
        let scope = Scope {
            tenant_id: self.binding.tenant_id,
            generation: self.binding.generation,
            user_id: self.user_id,
            mailbox_id: request.mailbox_id,
        };
        authorize(scope)?;
        let Grant::Active(rights) = live.grant else {
            return Err(Denial::Revoked);
        };
        if live.mailbox_id <= 0
            || live.mailbox_id != request.mailbox_id
            || !live.eligible
            || live.read_only
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
            || !rights.contains(&Permission::Insert)
        {
            return Err(Denial::AccessDenied);
        }
        if live.quarantined {
            return Err(Denial::Quarantined);
        }

        let floor = self.held_floor.intersect(live.policy)?;
        if !(0..=MAX_NOW).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        // A valid tightening survives even a refused charge. Neither bad
        // policy nor an invalid clock may expire a previous admission.
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|(_, expiry)| *expiry > now);

        let key = request.key;
        if key.expires_at <= now || key.expires_at > MAX_NOW {
            return Err(Denial::InvalidTime);
        }
        let digest = Digest::new(key.digest.into());
        if digest == Digest::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if self.spent.iter().any(|(prior, _)| *prior == digest) {
            return Err(Denial::Replay);
        }
        check_roots(scope, live.roots, floor, request)?;
        if self.spent.len() >= MAX_WRITES {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push((digest, key.expires_at));
        Ok(())
    }
}

fn check_roots(
    scope: Scope,
    mut roots: &[Root<'_>],
    policy: Policy,
    request: Request,
) -> Result<(), Denial> {
    if roots.len() > policy.max_roots {
        return Err(Denial::Capacity);
    }
    // Check the entire ownership set before reading even the first name.
    if roots.is_empty() || roots.iter().any(|root| root.scope != scope) {
        return Err(Denial::AccessDenied);
    }
    if request.storage_kib < 0 || request.messages < 0 {
        return Err(Denial::InvalidUsage);
    }
    let mut covered = 0;
    while let Some((root, rest)) = roots.split_first() {
        validate_name(root.name)?;
        if (root.name.is_empty() && !policy.allow_default_root)
            || rest.iter().any(|other| other.name == root.name)
        {
            return Err(Denial::InvalidRoot);
        }
        if !(1..=2).contains(&root.resources.len()) {
            return Err(Denial::InvalidResource);
        }
        let mut seen = 0;
        for row in root.resources {
            if row.name.len() > "STORAGE".len() {
                return Err(Denial::InvalidResource);
            }
            let (bit, charge, cap) = match row.name.parse::<QuotaResource>() {
                Ok(QuotaResource::Storage) => {
                    (Policy::STORAGE, request.storage_kib, policy.max_storage_kib)
                }
                Ok(QuotaResource::Message) => {
                    (Policy::MESSAGE, request.messages, policy.max_messages)
                }
                _ => return Err(Denial::InvalidResource),
            };
            if seen & bit != 0 || policy.resource_mask & bit == 0 {
                return Err(Denial::InvalidResource);
            }
            seen |= bit;
            if row.usage < 0 || row.limit < 0 {
                return Err(Denial::InvalidUsage);
            }
            let next = row.usage.checked_add(charge).ok_or(Denial::Overflow)?;
            if bit == Policy::STORAGE {
                row.limit.checked_mul(1024).ok_or(Denial::Overflow)?;
                next.checked_mul(1024).ok_or(Denial::Overflow)?;
            }
            if next > row.limit.min(cap) {
                return Err(Denial::OverQuota);
            }
        }
        covered |= seen;
        roots = rest;
    }
    if (request.storage_kib > 0 && covered & Policy::STORAGE == 0)
        || (request.messages > 0 && covered & Policy::MESSAGE == 0)
    {
        return Err(Denial::InvalidResource);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Permission::{Insert, Lookup, Read};

    const SESSION: Binding = Binding {
        tenant_id: 1,
        session_id: 2,
        generation: Generation(3),
    };
    const OWNER: Scope = Scope {
        tenant_id: SESSION.tenant_id,
        generation: SESSION.generation,
        user_id: 4,
        mailbox_id: 5,
    };
    const STORAGE: Resource<'static> = Resource {
        name: "storage",
        usage: 8,
        limit: 10,
    };
    const MESSAGE: Resource<'static> = Resource {
        name: "MESSAGE",
        usage: 1,
        limit: 2,
    };
    const ROOT: Root<'static> = Root {
        scope: OWNER,
        name: "Team A",
        resources: &[STORAGE, MESSAGE],
    };
    const LIVE: Live<'static> = Live {
        binding: SESSION,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        closed: false,
        quarantined: false,
        eligible: true,
        read_only: false,
        mailbox_id: OWNER.mailbox_id,
        grant: Grant::Active(&[Lookup, Read, Insert]),
        policy: Policy::MAX,
        roots: &[ROOT],
    };
    const REQUEST: Request = Request {
        binding: SESSION,
        mailbox_id: OWNER.mailbox_id,
        storage_kib: 2,
        messages: 1,
        key: WriteKey {
            digest: [1; 32],
            expires_at: 100,
        },
    };

    fn inventory<'a>(roots: &'a [Root<'a>]) -> Live<'a> {
        Live { roots, ..LIVE }
    }

    fn guard() -> Guard {
        Guard::bind_verified(SESSION, OWNER.user_id, Policy::MAX).unwrap()
    }

    fn check(g: &mut Guard, live: Live<'_>, request: Request, now: i64) -> Result<(), Denial> {
        g.admit(live, request, now, |scope| {
            assert!(scope == OWNER);
            Ok(())
        })
    }

    #[test]
    fn foreign_bindings_cannot_install_or_read_latches() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..SESSION
            },
            Binding {
                session_id: 0,
                ..SESSION
            },
            Binding {
                generation: Generation(0),
                ..SESSION
            },
        ] {
            assert_eq!(
                Guard::bind_verified(binding, 4, Policy::MAX).err(),
                Some(AccessDenied)
            );
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..SESSION
            },
            Binding {
                session_id: 8,
                ..SESSION
            },
            Binding {
                generation: Generation(8),
                ..SESSION
            },
        ] {
            let mut g = guard();
            let request = Request { binding, ..REQUEST };
            let closed = Live {
                closed: true,
                ..LIVE
            };
            let foreign = Live {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.observe(foreign), Err(AccessDenied));
            assert_eq!(check(&mut g, closed, request, 1), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(g.observe(closed), Err(Closed));
            assert_eq!(g.observe(foreign), Err(AccessDenied));
            assert_eq!(check(&mut g, LIVE, request, 1), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Err(Closed));
        }
    }

    #[test]
    fn clockless_terminal_evidence_only_escalates_before_authorization() {
        let mut g = guard();
        for (event, reason) in [
            (
                Live {
                    closed: true,
                    ..LIVE
                },
                Closed,
            ),
            (
                Live {
                    disabled: true,
                    ..LIVE
                },
                Disabled,
            ),
            (
                Live {
                    grant: Grant::Revoked,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    ..LIVE
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..LIVE
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..LIVE
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..LIVE
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.admit(event, REQUEST, -1, |_| Err(AccessDenied)),
                Err(reason)
            );
            assert_eq!(g.observe(LIVE), Err(reason));
        }
        let mut g = guard();
        assert_eq!(
            g.observe(Live {
                closed: true,
                ..LIVE
            }),
            Err(Closed)
        );
        assert_eq!(
            g.observe(Live {
                closed: true,
                revoked: true,
                ..LIVE
            }),
            Err(Revoked)
        );
        assert_eq!(g.observe(LIVE), Err(Revoked));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_usage() {
        let mut g = guard();
        let bad = Live {
            policy: Policy {
                max_roots: 0,
                ..Policy::MAX
            },
            roots: &[],
            ..LIVE
        };
        let denied = Request {
            messages: -1,
            ..REQUEST
        };
        for quarantined in [false, true] {
            let live = Live { quarantined, ..bad };
            assert_eq!(
                g.admit(live, denied, -1, |_| Err(AccessDenied)),
                Err(AccessDenied)
            );
            for invalid in [
                Live {
                    read_only: true,
                    ..live
                },
                Live {
                    eligible: false,
                    ..live
                },
                Live {
                    mailbox_id: 9,
                    ..live
                },
                Live {
                    grant: Grant::Active(&[Read, Insert]),
                    ..live
                },
                Live {
                    grant: Grant::Active(&[Lookup, Insert]),
                    ..live
                },
                Live {
                    grant: Grant::Active(&[Lookup, Read]),
                    ..live
                },
            ] {
                assert_eq!(check(&mut g, invalid, denied, -1), Err(AccessDenied));
            }
        }
        assert_eq!(
            check(
                &mut g,
                Live {
                    quarantined: true,
                    ..bad
                },
                denied,
                -1
            ),
            Err(Quarantined)
        );
        assert_eq!(check(&mut g, LIVE, REQUEST, 0), Ok(()));
    }

    #[test]
    fn every_root_is_bound_before_any_counter_is_checked() {
        let malformed = Root {
            resources: &[],
            ..ROOT
        };
        for scope in [
            Scope {
                tenant_id: 9,
                ..OWNER
            },
            Scope {
                mailbox_id: 9,
                ..OWNER
            },
            Scope {
                user_id: 9,
                ..OWNER
            },
            Scope {
                generation: Generation(9),
                ..OWNER
            },
        ] {
            let foreign = Root {
                scope,
                name: "",
                ..ROOT
            };
            let mut g = guard();
            for roots in [&[foreign][..], &[ROOT, foreign], &[malformed, foreign], &[]] {
                assert_eq!(
                    check(&mut g, Live { roots, ..LIVE }, REQUEST, 1),
                    Err(AccessDenied)
                );
            }
            assert_eq!(check(&mut g, LIVE, REQUEST, 1), Ok(()));
        }
    }

    #[test]
    fn exact_caps_and_full_charge_on_every_applicable_root() {
        let mut g = guard();
        for request in [
            Request {
                storage_kib: 3,
                ..REQUEST
            },
            Request {
                messages: 2,
                ..REQUEST
            },
        ] {
            assert_eq!(check(&mut g, LIVE, request, 0), Err(OverQuota));
        }
        let below = [Resource {
            limit: 0,
            usage: 0,
            ..MESSAGE
        }];
        let roots = [
            ROOT,
            Root {
                name: "",
                resources: &below,
                ..ROOT
            },
        ];
        assert_eq!(check(&mut g, inventory(&roots), REQUEST, 0), Err(OverQuota));
        let split = [
            Root {
                resources: &[STORAGE],
                ..ROOT
            },
            Root {
                name: "",
                resources: &[MESSAGE],
                ..ROOT
            },
        ];
        assert_eq!(check(&mut g, inventory(&split), REQUEST, 0), Ok(()));
    }

    #[test]
    fn signed_counters_and_octet_conversion_never_wrap() {
        let mut g = guard();
        for n in [-1, i64::MIN] {
            for request in [
                Request {
                    storage_kib: n,
                    ..REQUEST
                },
                Request {
                    messages: n,
                    ..REQUEST
                },
            ] {
                assert_eq!(check(&mut g, LIVE, request, 0), Err(InvalidUsage));
            }
            for row in [STORAGE, MESSAGE] {
                for bad in [Resource { usage: n, ..row }, Resource { limit: n, ..row }] {
                    let resources = [bad];
                    let roots = [Root {
                        resources: &resources,
                        ..ROOT
                    }];
                    assert_eq!(
                        check(&mut g, inventory(&roots), REQUEST, 0),
                        Err(InvalidUsage)
                    );
                }
            }
        }
        for request in [
            Request {
                storage_kib: i64::MAX,
                ..REQUEST
            },
            Request {
                messages: i64::MAX,
                ..REQUEST
            },
        ] {
            assert_eq!(check(&mut g, LIVE, request, 0), Err(Overflow));
        }
        let max = Policy::MAX.max_storage_kib;
        for (usage, limit, expected) in [
            (max - 1, max, Err(Overflow)),
            (0, max + 1, Err(Overflow)),
            (max - 2, max, Ok(())),
        ] {
            let resources = [
                Resource {
                    usage,
                    limit,
                    ..STORAGE
                },
                MESSAGE,
            ];
            let roots = [Root {
                resources: &resources,
                ..ROOT
            }];
            assert_eq!(check(&mut g, inventory(&roots), REQUEST, 0), expected);
        }
    }

    #[test]
    fn malformed_names_duplicate_and_missing_resources_fail_closed() {
        let mut g = guard();
        for c in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{200f}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("a{c}b");
            let roots = [Root {
                name: &name,
                ..ROOT
            }];
            assert_eq!(
                check(&mut g, inventory(&roots), REQUEST, 0),
                Err(InvalidRoot)
            );
        }
        assert_eq!(validate_name(&"x".repeat(MAX_NAME_BYTES)), Ok(()));
        for name in [" x", "x ", &"x".repeat(MAX_NAME_BYTES + 1)] {
            assert_eq!(validate_name(name), Err(InvalidRoot));
        }
        for resources in [&[STORAGE][..], &[MESSAGE]] {
            let roots = [Root { resources, ..ROOT }];
            assert_eq!(
                check(&mut g, inventory(&roots), REQUEST, 0),
                Err(InvalidResource)
            );
        }
        // A missing charge must not mask malformed or duplicate rows.
        let zero = Request {
            storage_kib: 0,
            messages: 0,
            ..REQUEST
        };
        for resources in [
            &[][..],
            &[
                STORAGE,
                Resource {
                    name: "STORAGE",
                    ..STORAGE
                },
            ],
            &[Resource {
                name: "MESSAGES",
                ..MESSAGE
            }],
            &[Resource {
                name: "MAILBOX",
                ..MESSAGE
            }],
            &[Resource {
                name: "STO\u{c}RAGE",
                ..STORAGE
            }],
            &[STORAGE, MESSAGE, STORAGE],
        ] {
            let roots = [Root { resources, ..ROOT }];
            assert_eq!(
                check(&mut g, inventory(&roots), zero, 0),
                Err(InvalidResource)
            );
        }
        assert_eq!(
            check(&mut g, inventory(&[ROOT, ROOT]), REQUEST, 0),
            Err(InvalidRoot)
        );
        assert_eq!(
            check(&mut g, inventory(&[ROOT; MAX_ROOTS + 1]), REQUEST, 0),
            Err(Capacity)
        );
        let roots = [
            ROOT,
            Root {
                name: "team a",
                ..ROOT
            },
        ];
        assert_eq!(check(&mut g, inventory(&roots), REQUEST, 0), Ok(()));
    }

    #[test]
    fn stale_looser_policy_cannot_undo_any_tightening_even_after_refusal() {
        let mut g = guard();
        let tight = Policy {
            max_storage_kib: 9,
            max_messages: 1,
            max_roots: 1,
            allow_default_root: false,
            resource_mask: Policy::STORAGE,
        };
        let storage = [Root {
            resources: &[STORAGE],
            ..ROOT
        }];
        let live = Live {
            roots: &storage,
            ..LIVE
        };
        let request = Request {
            messages: 0,
            ..REQUEST
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: tight,
                    ..live
                },
                request,
                1
            ),
            Err(OverQuota)
        );
        assert_eq!(check(&mut g, live, request, 2), Err(OverQuota));
        let request = Request {
            storage_kib: 1,
            ..request
        };
        assert_eq!(check(&mut g, LIVE, request, 2), Err(InvalidResource));
        let default = Root {
            name: "",
            resources: &[STORAGE],
            ..ROOT
        };
        assert_eq!(
            check(&mut g, inventory(&[default]), request, 2),
            Err(InvalidRoot)
        );
        assert_eq!(
            check(&mut g, inventory(&[ROOT, default]), request, 2),
            Err(Capacity)
        );
        assert_eq!(check(&mut g, live, request, 2), Ok(()));
        assert!(g.held_floor == tight);

        let mut g = guard();
        let policy = Policy {
            max_messages: 1,
            ..Policy::MAX
        };
        assert_eq!(
            check(&mut g, Live { policy, ..LIVE }, REQUEST, 1),
            Err(OverQuota)
        );
        assert_eq!(check(&mut g, LIVE, REQUEST, 2), Err(OverQuota));
    }

    #[test]
    fn disjoint_invalid_and_bad_clock_observations_are_atomic() {
        let mut g = guard();
        let policy = Policy {
            resource_mask: Policy::MESSAGE,
            ..Policy::MAX
        };
        let live = Live {
            roots: &[Root {
                resources: &[MESSAGE],
                ..ROOT
            }],
            policy,
            ..LIVE
        };
        let request = Request {
            storage_kib: 0,
            ..REQUEST
        };
        assert_eq!(check(&mut g, live, request, 5), Ok(()));
        let tighter = Policy {
            max_roots: 1,
            allow_default_root: false,
            ..Policy::MAX
        };
        for invalid in [
            Policy {
                resource_mask: Policy::STORAGE,
                ..tighter
            },
            Policy {
                resource_mask: 0,
                ..tighter
            },
            Policy {
                resource_mask: 7,
                ..tighter
            },
            Policy {
                max_messages: 0,
                ..tighter
            },
            Policy {
                max_storage_kib: 0,
                ..tighter
            },
            Policy {
                max_storage_kib: i64::MAX,
                ..tighter
            },
            Policy {
                max_roots: MAX_ROOTS + 1,
                ..tighter
            },
        ] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: invalid,
                        ..live
                    },
                    request,
                    200
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: tighter,
                        ..live
                    },
                    request,
                    now
                ),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == policy);
        assert_eq!(g.last_now, 5);
        assert_eq!(check(&mut g, live, request, 5), Err(Replay));
    }

    #[test]
    fn replay_is_per_key_bounded_and_reclaims_only_expired_entries() {
        let mut g = guard();
        let keyed = |n: usize, expires_at| {
            let mut digest = [0; 32];
            digest[..size_of::<usize>()].copy_from_slice(&n.to_le_bytes());
            Request {
                key: WriteKey { digest, expires_at },
                ..REQUEST
            }
        };
        assert_eq!(check(&mut g, LIVE, keyed(0, 10), 0), Err(InvalidDigest));
        assert_eq!(check(&mut g, LIVE, keyed(1, i64::MAX), 0), Err(InvalidTime));
        assert_eq!(check(&mut g, LIVE, keyed(1, 1), 0), Ok(()));
        for n in 2..=MAX_WRITES {
            assert_eq!(check(&mut g, LIVE, keyed(n, 10), 0), Ok(()));
        }
        let next = keyed(MAX_WRITES + 1, 10);
        assert_eq!(check(&mut g, LIVE, next, 0), Err(Capacity));
        assert_eq!(check(&mut g, LIVE, keyed(1, 1), 1), Err(InvalidTime));
        assert_eq!(check(&mut g, LIVE, next, 1), Ok(()));
        assert_eq!(check(&mut g, LIVE, keyed(2, 10), 1), Err(Replay));
        assert_eq!(check(&mut g, LIVE, next, 1), Err(Replay));
    }

    #[test]
    fn admin_role_cannot_splice_scope_permissions_or_classes() {
        let set = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let system = set(&["system"]);
        let perms = set(&["users.read", "users.create"]);
        let role = |scope, roles, classes: &BTreeSet<String>, permissions: &BTreeSet<String>| {
            check_role(1, scope, roles, classes, permissions, |_| false)
        };
        assert_eq!(role(Some(1), 1, &system, &perms), Ok(()));
        for (scope, roles) in [(None, 1), (Some(2), 1), (Some(1), 0), (Some(1), 2)] {
            assert_eq!(role(scope, roles, &system, &perms), Err(AccessDenied));
        }
        for classes in [set(&[]), set(&["security"]), set(&["system", "audit"])] {
            assert_eq!(role(Some(1), 1, &classes, &perms), Err(AccessDenied));
        }
        for invalid in [
            set(&[]),
            set(&["users.impersonate"]),
            set(&["users.read", "audit.read"]),
            set(&["users.read.other"]),
        ] {
            assert_eq!(role(Some(1), 1, &system, &invalid), Err(AccessDenied));
        }
        assert_eq!(
            check_role(1, Some(1), 1, &system, &perms, |p| p == "users.read"),
            Err(AccessDenied)
        );
    }

    #[test]
    fn permission_classes_match_the_canonical_table() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let mut checked = 0;
        for line in table.lines().filter(|l| l.trim_start().starts_with("(\"")) {
            let (key, classes) = line.split_once(", &[").unwrap();
            let key = key.split('"').nth(1).unwrap();
            let classes: Vec<_> = classes.split('"').skip(1).step_by(2).collect();
            assert_eq!(permission_classes(key), classes);
            checked += 1;
        }
        assert_eq!(checked, 40);
    }
}
