//! RFC 9208 preflight for one direct owner's mailbox generation. Serialize
//! observations and checks on the same guard. Supply fresh principals and a
//! complete, locked inventory. Only the command comes from the client.
//!
//! SETQUOTA requires separate server administration authority. Replace the
//! exact resource set atomically after rechecking authority and usage in the
//! committing transaction. Never resolve a root by name alone or send a
//! projected change as a committed QUOTA response.
#![forbid(unsafe_code)]

use crate::quota_move::{Quota, QuotaResource, QuotaRoot};
pub use crate::quota_root_guard::{MAX_NAME_BYTES, MAX_ROOTS};
pub use crate::quota_root_policy_guard::Scope as Binding;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_authz::scope_token_binding_guard::{MAX_SCOPES, MAX_SCOPE_BYTES};
use setjoin_contracts::ids::Generation;
use std::collections::BTreeSet;

const MAX_RESOURCES: usize = 3;
const MAX_COUNTER: u64 = i64::MAX as u64;
const SET_QUOTA: &str = "users.create";

// The PERM_CLASSES catalog is private to admin-identity. The parity test
// checks the entire system column, including shared read permissions.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    SET_QUOTA,
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

/// Positive inclusive ceilings in wire units. Storage counters must also
/// fit the signed database counters after conversion to octets.
#[derive(Clone, Copy)]
pub struct Policy {
    pub storage: u64,
    pub messages: u64,
    pub annotation_storage: u64,
}

impl Policy {
    pub const MAX: Self = Self {
        storage: MAX_COUNTER / 1024,
        messages: MAX_COUNTER,
        annotation_storage: MAX_COUNTER / 1024,
    };

    fn validate(self, ceiling: Self) -> Result<(), Error> {
        if !(1..=ceiling.storage).contains(&self.storage)
            || !(1..=ceiling.messages).contains(&self.messages)
            || !(1..=ceiling.annotation_storage).contains(&self.annotation_storage)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }

    fn check_limit(self, resource: QuotaResource, limit: u64) -> Result<(), Error> {
        let max = match resource {
            QuotaResource::Storage => self.storage,
            QuotaResource::Message => self.messages,
            QuotaResource::AnnotationStorage => self.annotation_storage,
            QuotaResource::Mailbox => return Err(Error::InvalidResources),
        };
        check_counter(resource, limit)?;
        if limit == 0 || limit > max {
            return Err(Error::InvalidLimit);
        }
        Ok(())
    }
}

fn check_counter(resource: QuotaResource, value: u64) -> Result<(), Error> {
    let units = match resource {
        QuotaResource::Storage | QuotaResource::AnnotationStorage => 1024,
        QuotaResource::Message => 1,
        QuotaResource::Mailbox => return Err(Error::InvalidResources),
    };
    if value.checked_mul(units).ok_or(Error::Overflow)? > MAX_COUNTER {
        return Err(Error::Overflow);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct Root<'a> {
    pub binding: Binding,
    pub quota: QuotaRoot<'a>,
}

/// Trusted host evidence. Each root carries its own independently resolved
/// owner. Supply effective rights after negative ACLs.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub eligible: bool,
    pub read_only: bool,
    pub grant: Grant<'a>,
    pub policy: Policy,
    pub roots: &'a [Root<'a>],
}

/// Decoded, case-sensitive root name and original resource/decimal tokens.
/// Preserve duplicates so the entire replacement can be rejected.
#[derive(Clone, Copy)]
pub enum Command<'a> {
    GetQuota(&'a str),
    SetQuota {
        name: &'a str,
        limits: &'a [(&'a str, &'a str)],
    },
}

/// No identity or name is returned. Keep quota counters out of diagnostics.
#[must_use]
pub enum Plan {
    Quota(Vec<Quota>),
    SetQuota(Vec<Quota>),
}

/// Fixed internal reasons only. Map denials to a generic protocol failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    InvalidRoot,
    InvalidResources,
    InvalidLimit,
    OverQuota,
    Overflow,
    Capacity,
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
) -> Result<(), Error> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != binding.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != binding.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().is_owner()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

struct Admin<'a> {
    actor: i64,
    generation: Generation,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Admin<'_> {
    fn verify(
        &self,
        binding: Binding,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Error> {
        let tenant = binding.tenant_id;
        let expected = "system";
        if self.actor != binding.user_id
            || self.generation != binding.generation
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || !(1..=256).contains(&self.roles)
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > MAX_SCOPES
            || self.permissions.iter().any(|p| {
                p.len() > MAX_SCOPE_BYTES || !SYSTEM_PERMISSIONS.contains(&p.as_str())
            })
            || !self.permissions.contains(SET_QUOTA)
            // An unrestricted second role cannot lift an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&[SET_QUOTA]))
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
}

fn require_quota_admin(admin: &AdminPrincipal, binding: Binding) -> Result<(), Error> {
    Admin {
        actor: admin.actor().get(),
        generation: admin.generation(),
        admin_scope: admin.enforced_domain_scope(),
        unconfined: admin.is_unconfined(),
        roles: admin.role_group_ids().len(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .verify(binding, |keys| admin.global_any(keys))
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Error>,
    last_now: i64,
}

impl Guard {
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        binding: Binding,
        ceiling: Policy,
    ) -> Result<Self, Error> {
        require_direct_user(user, mailbox, binding)?;
        Self::bind_verified(binding, ceiling)
    }

    fn bind_verified(binding: Binding, ceiling: Policy) -> Result<Self, Error> {
        if binding.tenant_id <= 0
            || binding.mailbox_id <= 0
            || binding.user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Report matching evidence even between commands and on authorization
    /// failure. A foreign event can neither read nor install a terminal reason.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked || matches!(live.grant, Grant::Revoked) {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    pub fn check(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&AdminPrincipal>,
        live: Snapshot<'_>,
        command: Command<'_>,
        now: i64,
    ) -> Result<Plan, Error> {
        self.admit(live, command, now, || {
            require_direct_user(user, mailbox, live.binding)?;
            if matches!(command, Command::SetQuota { .. }) {
                require_quota_admin(admin.ok_or(Error::AccessDenied)?, live.binding)?;
            }
            Ok(())
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        command: Command<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Plan, Error> {
        self.observe(live)?;
        if !(0..i64::MAX).contains(&now) || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        let Grant::Active(rights) = live.grant else {
            return Err(Error::Revoked);
        };
        if !live.eligible
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
            || (matches!(command, Command::SetQuota { .. })
                && (live.read_only || !rights.contains(&Permission::Administer)))
        {
            return Err(Error::AccessDenied);
        }
        authorize()?;
        live.policy.validate(self.ceiling)?;
        let plan = live.project(command)?;
        self.last_now = now;
        Ok(plan)
    }
}

// As in quota_root_policy_guard, "" is the default root. Never trim,
// normalize, case-fold or interpret a tenant prefix in a decoded name.
fn validate_name(name: &str) -> Result<(), Error> {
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
        return Err(Error::InvalidRoot);
    }
    Ok(())
}

fn parse_limits(
    policy: Policy,
    limits: &[(&str, &str)],
) -> Result<Vec<(QuotaResource, u64)>, Error> {
    if !(1..=MAX_RESOURCES).contains(&limits.len()) {
        return Err(Error::InvalidResources);
    }
    let mut parsed = Vec::new();
    parsed
        .try_reserve_exact(limits.len())
        .map_err(|_| Error::Capacity)?;
    for &(key, digits) in limits {
        if key.len() > QuotaResource::AnnotationStorage.as_str().len() {
            return Err(Error::InvalidResources);
        }
        let resource = key
            .parse::<QuotaResource>()
            .map_err(|_| Error::InvalidResources)?;
        if parsed.iter().any(|&(r, _)| r == resource) {
            return Err(Error::InvalidResources);
        }
        if !(1..=20).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidLimit);
        }
        let limit = digits.parse::<u64>().map_err(|_| Error::Overflow)?;
        policy.check_limit(resource, limit)?;
        parsed.push((resource, limit));
    }
    Ok(parsed)
}

impl<'a> Snapshot<'a> {
    fn resolve(self, name: &str) -> Result<&'a [Quota], Error> {
        if self.roots.len() > MAX_ROOTS {
            return Err(Error::Capacity);
        }
        if self.roots.iter().any(|root| root.binding != self.binding) {
            return Err(Error::AccessDenied);
        }
        let mut found = None;
        let mut roots = self.roots;
        while let Some((row, rest)) = roots.split_first() {
            let quota = row.quota;
            validate_name(quota.name)?;
            if rest.iter().any(|other| other.quota.name == quota.name) {
                return Err(Error::AccessDenied);
            }
            if quota.name == name {
                found = Some(quota.resources);
            }
            roots = rest;
        }
        found.ok_or(Error::AccessDenied)
    }

    fn project(self, command: Command<'_>) -> Result<Plan, Error> {
        let (name, replacement) = match command {
            Command::GetQuota(name) => (name, None),
            Command::SetQuota { name, limits } => (name, Some(parse_limits(self.policy, limits)?)),
        };
        validate_name(name)?;
        let mut current = self.resolve(name)?;
        if !(1..=MAX_RESOURCES).contains(&current.len())
            || replacement
                .as_ref()
                .is_some_and(|limits| limits.len() != current.len())
        {
            return Err(Error::InvalidResources);
        }
        let mut result = Vec::new();
        result
            .try_reserve_exact(current.len())
            .map_err(|_| Error::Capacity)?;
        while let Some((existing, rest)) = current.split_first() {
            let mut quota = *existing;
            if rest.iter().any(|q| q.resource == quota.resource) {
                return Err(Error::InvalidResources);
            }
            Policy::MAX.check_limit(quota.resource, quota.limit)?;
            check_counter(quota.resource, quota.usage)?;
            // Existing overages remain visible. SETQUOTA cannot remove a
            // limit by omission or spend a future reduction in usage.
            if let Some(limits) = &replacement {
                let &(_, limit) = limits
                    .iter()
                    .find(|(r, _)| *r == quota.resource)
                    .ok_or(Error::InvalidResources)?;
                if quota.usage > limit {
                    return Err(Error::OverQuota);
                }
                quota.limit = limit;
            }
            result.push(quota);
            current = rest;
        }
        Ok(if replacement.is_some() {
            Plan::SetQuota(result)
        } else {
            Plan::Quota(result)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Command::*;
    use Error::*;
    use Permission::{Administer, Lookup, Read};
    use QuotaResource::*;

    const OWNER: Binding = Binding {
        tenant_id: 11,
        mailbox_id: 12,
        user_id: 13,
        generation: Generation(14),
    };
    const POLICY: Policy = Policy {
        storage: 10,
        messages: 20,
        annotation_storage: 30,
    };
    const fn quota(resource: QuotaResource, usage: u64, limit: u64) -> Quota {
        Quota {
            resource,
            usage,
            limit,
        }
    }
    const CURRENT: &[Quota] = &[
        quota(Storage, 1, 5),
        quota(Message, 2, 10),
        quota(AnnotationStorage, 3, 15),
    ];
    const ROOT: Root<'static> = Root {
        binding: OWNER,
        quota: QuotaRoot {
            name: "",
            resources: CURRENT,
        },
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: OWNER,
        revoked: false,
        aborted: false,
        eligible: true,
        read_only: false,
        grant: Grant::Active(&[Lookup, Read, Administer]),
        policy: POLICY,
        roots: &[ROOT],
    };
    const READ: Command<'static> = GetQuota("");
    const SET: Command<'static> = SetQuota {
        name: "",
        limits: &[
            ("message", "20"),
            ("Annotation-Storage", "30"),
            ("STORAGE", "10"),
        ],
    };

    fn check(live: Snapshot<'_>, command: Command<'_>) -> Result<Plan, Error> {
        Guard::bind_verified(OWNER, POLICY)?.admit(live, command, 0, || Ok(()))
    }

    #[test]
    fn exact_replacement_and_overage_disclosure() -> Result<(), Error> {
        let Plan::Quota(rows) = check(LIVE, READ)? else {
            return Err(InvalidResources);
        };
        assert_eq!(rows, CURRENT);
        let Plan::SetQuota(rows) = check(LIVE, SET)? else {
            return Err(InvalidResources);
        };
        assert_eq!(
            rows,
            [
                quota(Storage, 1, 10),
                quota(Message, 2, 20),
                quota(AnnotationStorage, 3, 30),
            ]
        );

        let over = [quota(Message, 11, 10)];
        let roots = [Root {
            quota: QuotaRoot {
                name: "",
                resources: &over,
            },
            ..ROOT
        }];
        let live = Snapshot {
            roots: &roots,
            ..LIVE
        };
        let Plan::Quota(rows) = check(live, READ)? else {
            return Err(InvalidResources);
        };
        assert_eq!(rows, over);
        let set = |limits| check(live, SetQuota { name: "", limits });
        assert_eq!(set(&[("MESSAGE", "10")]).err(), Some(OverQuota));
        assert!(set(&[("message", "11")]).is_ok());
        assert_eq!(set(&[("STORAGE", "10")]).err(), Some(InvalidResources));
        Ok(())
    }

    #[test]
    fn zero_signed_oversize_and_duplicate_limits_cannot_clear_caps() {
        let empty = Snapshot { roots: &[], ..LIVE };
        fn set<'a>(limits: &'a [(&'a str, &'a str)]) -> Command<'a> {
            SetQuota { name: "", limits }
        }
        for bad in [
            "",
            "0",
            "000",
            "-0",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1.0",
            "1\u{c}",
            "184467440737095516150",
        ] {
            for key in ["STORAGE", "MESSAGE", "ANNOTATION-STORAGE"] {
                assert_eq!(check(empty, set(&[(key, bad)])).err(), Some(InvalidLimit));
            }
        }
        for (key, value) in [
            ("STORAGE", "11"),
            ("MESSAGE", "21"),
            ("ANNOTATION-STORAGE", "31"),
        ] {
            assert_eq!(check(empty, set(&[(key, value)])).err(), Some(InvalidLimit));
        }
        for limits in [
            &[][..],
            &[("MESSAGE", "1"), ("message", "2")],
            &[("MAILBOX", "1")],
            &[("STORAGE-X", "1")],
            &[("MESSAGE", "1"); MAX_RESOURCES + 1],
        ] {
            assert_eq!(check(empty, set(limits)).err(), Some(InvalidResources));
        }
        assert_eq!(
            check(LIVE, set(&[("MESSAGE", "10")])).err(),
            Some(InvalidResources)
        );
        for (key, value) in [
            ("STORAGE", "18446744073709551615"),
            ("ANNOTATION-STORAGE", "9007199254740992"),
            ("MESSAGE", "9223372036854775808"),
            ("MESSAGE", "18446744073709551616"),
        ] {
            assert_eq!(check(empty, set(&[(key, value)])).err(), Some(Overflow));
        }
    }

    #[test]
    fn malformed_committed_resources_never_escape() {
        for resources in [
            &[][..],
            &[quota(Message, 0, 0)],
            &[quota(Mailbox, 1, 1)],
            &[quota(Message, 1, 1); 2],
            &[quota(Storage, u64::MAX, 1)],
            &[quota(AnnotationStorage, u64::MAX, 1)],
            &[quota(Message, u64::MAX, 1)],
            &[quota(Message, 1, 1); MAX_RESOURCES + 1],
        ] {
            let roots = [Root {
                quota: QuotaRoot {
                    name: "",
                    resources,
                },
                ..ROOT
            }];
            assert!(check(
                Snapshot {
                    roots: &roots,
                    ..LIVE
                },
                READ
            )
            .is_err());
        }
    }

    #[test]
    fn names_are_opaque_bounded_and_single_line() {
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\n',
            '\r',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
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
            assert_eq!(check(LIVE, GetQuota(&name)).err(), Some(InvalidRoot));
            let roots = [Root {
                quota: QuotaRoot {
                    name: &name,
                    resources: CURRENT,
                },
                ..ROOT
            }];
            assert_eq!(
                check(
                    Snapshot {
                        roots: &roots,
                        ..LIVE
                    },
                    READ
                )
                .err(),
                Some(InvalidRoot)
            );
        }
        assert!(validate_name(&"x".repeat(MAX_NAME_BYTES)).is_ok());
        for name in [" x", "x ", &"x".repeat(MAX_NAME_BYTES + 1)] {
            assert_eq!(validate_name(name), Err(InvalidRoot));
        }
        let roots = [Root {
            quota: QuotaRoot {
                name: "Team A",
                resources: CURRENT,
            },
            ..ROOT
        }];
        let live = Snapshot {
            roots: &roots,
            ..LIVE
        };
        assert!(check(live, GetQuota("Team A")).is_ok());
        for alias in ["", "team a", "Team", "11/Team A"] {
            assert_eq!(check(live, GetQuota(alias)).err(), Some(AccessDenied));
        }
    }

    #[test]
    fn exact_binding_precedes_root_lookup_and_terminal_disclosure() -> Result<(), Error> {
        for binding in [
            Binding {
                generation: Generation(0),
                ..OWNER
            },
            Binding {
                tenant_id: -1,
                ..OWNER
            },
            Binding {
                mailbox_id: 0,
                ..OWNER
            },
            Binding {
                user_id: 0,
                ..OWNER
            },
        ] {
            assert_eq!(
                Guard::bind_verified(binding, POLICY).err(),
                Some(AccessDenied)
            );
        }
        for binding in [
            Binding {
                tenant_id: 1,
                ..OWNER
            },
            Binding {
                mailbox_id: 1,
                ..OWNER
            },
            Binding {
                user_id: 1,
                ..OWNER
            },
            Binding {
                generation: Generation(1),
                ..OWNER
            },
        ] {
            let mut guard = Guard::bind_verified(OWNER, POLICY)?;
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(guard.observe(foreign), Err(AccessDenied));
            guard.observe(LIVE)?;
            let roots = [ROOT, Root { binding, ..ROOT }];
            for command in [READ, SET] {
                for rows in [&roots[..], &[Root { binding, ..ROOT }], &[ROOT, ROOT], &[]] {
                    assert_eq!(
                        check(
                            Snapshot {
                                roots: rows,
                                ..LIVE
                            },
                            command
                        )
                        .err(),
                        Some(AccessDenied)
                    );
                }
            }
            assert_eq!(
                guard.observe(Snapshot {
                    aborted: true,
                    ..LIVE
                }),
                Err(Aborted)
            );
            assert_eq!(guard.observe(foreign), Err(AccessDenied));
            assert_eq!(guard.observe(LIVE), Err(Aborted));
        }
        let roots = [ROOT; MAX_ROOTS + 1];
        assert_eq!(
            check(
                Snapshot {
                    roots: &roots,
                    ..LIVE
                },
                READ
            )
            .err(),
            Some(Capacity)
        );
        Ok(())
    }

    #[test]
    fn terminal_evidence_survives_bad_authority_policy_and_time() -> Result<(), Error> {
        for (event, reason) in [
            (
                Snapshot {
                    aborted: true,
                    ..LIVE
                },
                Aborted,
            ),
            (
                Snapshot {
                    revoked: true,
                    aborted: true,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..LIVE
                },
                Revoked,
            ),
        ] {
            let mut guard = Guard::bind_verified(OWNER, POLICY)?;
            let bad = Snapshot {
                eligible: false,
                policy: Policy::MAX,
                ..event
            };
            assert_eq!(
                guard
                    .admit(bad, SET, -1, || panic!("authorization reached"))
                    .err(),
                Some(reason)
            );
            assert_eq!(
                guard
                    .admit(LIVE, READ, i64::MAX, || Err(AccessDenied))
                    .err(),
                Some(reason)
            );
            assert_eq!(guard.observe(LIVE), Err(reason));
            assert_eq!(guard.last_now, 0);
        }
        Ok(())
    }

    #[test]
    fn failed_checks_do_not_advance_the_clock() -> Result<(), Error> {
        for ceiling in [
            Policy {
                storage: MAX_COUNTER,
                ..POLICY
            },
            Policy {
                messages: u64::MAX,
                ..POLICY
            },
            Policy {
                annotation_storage: 0,
                ..POLICY
            },
        ] {
            assert_eq!(
                Guard::bind_verified(OWNER, ceiling).err(),
                Some(InvalidPolicy)
            );
        }
        let mut guard = Guard::bind_verified(OWNER, POLICY)?;
        assert!(guard.admit(LIVE, READ, 4, || Ok(())).is_ok());
        for now in [-1, 3, i64::MAX] {
            assert_eq!(
                guard.admit(LIVE, READ, now, || Ok(())).err(),
                Some(InvalidTime)
            );
        }
        for policy in [
            Policy {
                storage: 0,
                ..POLICY
            },
            Policy {
                messages: 0,
                ..POLICY
            },
            Policy {
                annotation_storage: 0,
                ..POLICY
            },
            Policy {
                storage: 11,
                ..POLICY
            },
            Policy {
                messages: 21,
                ..POLICY
            },
            Policy {
                annotation_storage: 31,
                ..POLICY
            },
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(
                guard.admit(live, READ, i64::MAX - 1, || Ok(())).err(),
                Some(InvalidPolicy)
            );
        }
        let narrowed = Snapshot {
            policy: Policy {
                storage: 9,
                ..POLICY
            },
            ..LIVE
        };
        assert_eq!(
            guard.admit(narrowed, SET, 5, || Ok(())).err(),
            Some(InvalidLimit)
        );
        assert_eq!(guard.last_now, 4);
        assert!(guard.admit(LIVE, SET, 4, || Ok(())).is_ok());
        // Tightened live policy must still allow GETQUOTA and remedial lowering SETQUOTA.
        assert!(guard.admit(narrowed, READ, 5, || Ok(())).is_ok());
        assert!(guard
            .admit(
                narrowed,
                SetQuota {
                    name: "",
                    limits: &[
                        ("STORAGE", "9"),
                        ("MESSAGE", "20"),
                        ("ANNOTATION-STORAGE", "30"),
                    ],
                },
                6,
                || Ok(()),
            )
            .is_ok());
        Ok(())
    }

    #[test]
    fn eligibility_lookup_read_and_administer_are_independent() -> Result<(), Error> {
        for live in [
            Snapshot {
                eligible: false,
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Read, Administer]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Lookup, Administer]),
                ..LIVE
            },
        ] {
            for command in [READ, SET] {
                assert_eq!(check(live, command).err(), Some(AccessDenied));
            }
        }
        for live in [
            Snapshot {
                read_only: true,
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Lookup, Read]),
                ..LIVE
            },
        ] {
            assert!(check(live, READ).is_ok());
            assert_eq!(check(live, SET).err(), Some(AccessDenied));
        }
        let mut guard = Guard::bind_verified(OWNER, POLICY)?;
        for command in [READ, SET] {
            assert_eq!(
                guard.admit(LIVE, command, 8, || Err(AccessDenied)).err(),
                Some(AccessDenied)
            );
        }
        assert_eq!(guard.last_now, 0);
        Ok(())
    }

    #[test]
    fn system_permissions_match_canonical_classes() {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, source) = source.split_once("const PERM_CLASSES:").unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn setquota_requires_exact_permission_enforced_sod_and_unconfined_reach() {
        let set = |keys: &[&str]| {
            keys.iter()
                .map(|key| key.to_string())
                .collect::<BTreeSet<_>>()
        };
        let system = set(&["system"]);
        let perms = set(&[SET_QUOTA, "users.read"]);
        let admin = Admin {
            actor: OWNER.user_id,
            generation: OWNER.generation,
            admin_scope: Some(OWNER.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(&system),
            permissions: &perms,
        };
        assert!(admin.verify(OWNER, |_| false).is_ok());
        for invalid in [
            Admin { actor: 99, ..admin },
            Admin {
                generation: Generation(0),
                ..admin
            },
            Admin {
                admin_scope: Some(99),
                ..admin
            },
            Admin {
                unconfined: false,
                ..admin
            },
            Admin { roles: 0, ..admin },
            Admin {
                classes: None,
                ..admin
            },
            Admin {
                classes: Some(&set(&[])),
                ..admin
            },
            Admin {
                classes: Some(&set(&["security"])),
                ..admin
            },
            Admin {
                classes: Some(&set(&["system", "security"])),
                ..admin
            },
            Admin {
                permissions: &set(&["users.read"]),
                ..admin
            },
            Admin {
                permissions: &set(&["users.create.extra"]),
                ..admin
            },
            Admin {
                permissions: &set(&[SET_QUOTA, "users.impersonate"]),
                ..admin
            },
            Admin {
                permissions: &set(&[SET_QUOTA, "audit.read"]),
                ..admin
            },
        ] {
            assert_eq!(invalid.verify(OWNER, |_| true), Err(AccessDenied));
        }
        for restricted in [
            Admin { roles: 2, ..admin },
            Admin {
                admin_scope: None,
                ..admin
            },
        ] {
            assert_eq!(restricted.verify(OWNER, |_| false), Err(AccessDenied));
            assert!(restricted.verify(OWNER, |keys| keys == [SET_QUOTA]).is_ok());
        }
    }
}
