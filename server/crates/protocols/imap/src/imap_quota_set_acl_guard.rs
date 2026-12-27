//! RFC 2087/9208 preflight for a resolved direct owner's mailbox. Serialize
//! checks and observations on one guard per binding. Restore its protections
//! after restart or rotate the generation. Only the command is client input.
//!
//! Use fresh principals, effective ACLs and a complete, locked inventory.
//! Recheck authority, usage and policy in the committing transaction. A plan
//! neither reserves capacity nor confirms a write. Send read data only after
//! commit and map all denials to the same wire failure.
#![forbid(unsafe_code)]

use crate::quota_move::{Quota, QuotaResource};
pub use crate::quota_root_guard::{MAX_NAME_BYTES, MAX_ROOTS};
pub use crate::quota_root_policy_guard::Scope as Binding;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{AdminPrincipal, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_COUNTER: u64 = i64::MAX as u64;
const MAX_NOW: i64 = 253_402_300_799;
/// Maximum unexpired successful SETQUOTA admissions per binding.
pub const MAX_WRITES: usize = 256;
const SET_QUOTA: &str = "users.create";

// System column of admin-identity's private PERM_CLASSES, including shared
// reads. The parity test below checks the whole column.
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

/// Positive, inclusive limits. STORAGE is in 1024-octet units.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Limits {
    pub storage: u64,
    pub messages: u64,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct Usage {
    pub bytes: u64,
    pub messages: u64,
}

impl Usage {
    fn covers(self, other: Self) -> bool {
        self.bytes >= other.bytes && self.messages >= other.messages
    }

    fn raise(&mut self, other: Self) {
        self.bytes = self.bytes.max(other.bytes);
        self.messages = self.messages.max(other.messages);
    }
}

impl Limits {
    fn capacity(self) -> Result<Usage, Error> {
        if self.storage == 0 || self.messages == 0 {
            return Err(Error::InvalidLimit);
        }
        let bytes = self.storage.checked_mul(1024).ok_or(Error::Overflow)?;
        if bytes > MAX_COUNTER || self.messages > MAX_COUNTER {
            return Err(Error::Overflow);
        }
        Ok(Usage {
            bytes,
            messages: self.messages,
        })
    }

    fn validate_policy(self, ceiling: Self) -> Result<(), Error> {
        if self.storage > ceiling.storage
            || self.messages > ceiling.messages
            || self.capacity().is_err()
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

/// One independently resolved root. Held counters are a protected subset
/// of committed usage. Missing evidence must never mean zero.
#[derive(Clone, Copy)]
pub struct Root<'a> {
    pub binding: Binding,
    pub name: &'a str,
    pub limits: Limits,
    pub used: Usage,
    pub held: Option<Usage>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Unavailable,
}

/// Forward known fences even on partial reads. Some(&[]) means confirmed
/// absence of roots. Supply a fresh server-assigned write key for SETQUOTA.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: Option<bool>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub grant: Grant<'a>,
    pub read_only: bool,
    /// Both ceilings may tighten within a generation. Raising either
    /// requires a new generation, even if the other ceiling decreases.
    pub policy: Limits,
    pub roots: Option<&'a [Root<'a>]>,
    pub write_key: Option<WriteKey>,
}

/// Trusted one-use operation identity and exclusive Unix deadline. Reuse
/// the same pair for retries. Never derive it from the client's IMAP tag.
#[derive(Clone, Copy)]
pub struct WriteKey {
    pub digest: [u8; 32],
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub command: Command<'a>,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    GetQuotaRoot,
    /// Preserve both original resource/decimal pairs, including duplicates.
    SetQuota {
        name: &'a str,
        limits: &'a [(&'a str, &'a str)],
    },
}

/// Authorized wire data only. Never log names or counters.
pub struct Disclosure<'a> {
    pub name: &'a str,
    pub resources: [Quota; 2],
}

#[must_use]
pub enum Plan<'a> {
    GetQuotaRoot(Vec<Disclosure<'a>>),
    SetQuota(Limits),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Quarantined,
    Unavailable,
    InvalidPolicy,
    InvalidTime,
    InvalidRoot,
    InvalidUsage,
    InvalidLimit,
    Overflow,
    BelowFloor,
    AboveCeiling,
    Replay,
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

#[derive(Clone, Copy)]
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
    fn authorize(self, binding: Binding) -> Result<(), Error> {
        // Scope and unconfined reach must come from the same tenant role.
        let tenant = binding.tenant_id;
        if self.actor != binding.user_id
            || self.generation != binding.generation
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || self
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            || !self.permissions.contains(SET_QUOTA)
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }
}

fn authorize(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    admin: Option<&AdminPrincipal>,
    request: Request<'_>,
) -> Result<(), Error> {
    require_direct_user(user, mailbox, request.binding)?;
    if matches!(request.command, Command::SetQuota { .. }) {
        let admin = admin.ok_or(Error::AccessDenied)?;
        Admin {
            actor: admin.actor().get(),
            generation: admin.generation(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
        .authorize(request.binding)?;
    }
    Ok(())
}

impl Snapshot<'_> {
    fn require_rights(&self, command: Command<'_>) -> Result<(), Error> {
        let Grant::Active(rights) = self.grant else {
            return Err(Error::Revoked);
        };
        if rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
            || (matches!(command, Command::SetQuota { .. })
                && (self.read_only || !rights.contains(&Permission::Administer)))
        {
            return Err(Error::AccessDenied);
        }
        Ok(())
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

fn parse_limits(pairs: &[(&str, &str)]) -> Result<Limits, Error> {
    let [first, second] = pairs else {
        return Err(Error::InvalidLimit);
    };
    let decimal = |digits: &str| {
        if !(1..=20).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidLimit);
        }
        digits.parse::<u64>().map_err(|_| Error::Overflow)
    };
    let (storage, messages) = if first.0.eq_ignore_ascii_case("STORAGE") {
        (first, second)
    } else {
        (second, first)
    };
    if !storage.0.eq_ignore_ascii_case("STORAGE") || !messages.0.eq_ignore_ascii_case("MESSAGE") {
        return Err(Error::InvalidLimit);
    }
    Ok(Limits {
        storage: decimal(storage.1)?,
        messages: decimal(messages.1)?,
    })
}

type Fingerprint = CtOutput<Sha256>;

fn fingerprint(bytes: [u8; 32]) -> Result<Fingerprint, Error> {
    let digest = Fingerprint::new(bytes.into());
    if digest == Fingerprint::new([0; 32].into()) {
        return Err(Error::AccessDenied);
    }
    Ok(digest)
}

struct Replacement {
    root: Fingerprint,
    used: Usage,
    limits: Limits,
    capacity: Usage,
    digest: Fingerprint,
    expires_at: i64,
}

pub struct Guard {
    binding: Binding,
    ceiling: Limits,
    terminal: Option<Error>,
    last_now: i64,
    held_floor: Vec<(Fingerprint, Usage)>,
    spent: Vec<(Fingerprint, i64)>,
}

impl Guard {
    /// Pin the trusted mailbox binding and initial tenant ceilings.
    pub fn new(binding: Binding, ceiling: Limits) -> Result<Self, Error> {
        if binding.tenant_id <= 0
            || binding.mailbox_id <= 0
            || binding.user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        ceiling.capacity().map_err(|_| Error::InvalidPolicy)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
            held_floor: Vec::new(),
            spent: Vec::new(),
        })
    }

    /// Clockless lifecycle input, including events between commands. Only
    /// stronger evidence can replace the terminal reason for this generation.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        for (present, reason) in [
            (live.legal_hold == Some(true), Error::LegalHold),
            (live.immutable == Some(true), Error::Immutable),
            (live.locked == Some(true), Error::Locked),
            (live.state == State::Compromised, Error::Compromised),
            (
                live.state == State::Revoked || matches!(live.grant, Grant::Revoked),
                Error::Revoked,
            ),
            (live.state == State::Disabled, Error::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    pub fn check<'a>(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        admin: Option<&AdminPrincipal>,
        live: &Snapshot<'a>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Plan<'a>, Error> {
        self.admit(live, request, now, || {
            authorize(user, mailbox, admin, request)
        })
    }

    fn admit<'a>(
        &mut self,
        live: &Snapshot<'a>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Plan<'a>, Error> {
        if request.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        self.observe(live)?;
        authorize()?;
        live.require_rights(request.command)?;
        if live.state == State::Quarantined {
            return Err(Error::Quarantined);
        }
        if live.state != State::Active
            || live.legal_hold != Some(false)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Error::Unavailable);
        }
        live.policy.validate_policy(self.ceiling)?;
        if !(self.last_now..=MAX_NOW).contains(&now) {
            return Err(Error::InvalidTime);
        }
        let roots = live.roots.ok_or(Error::Unavailable)?;
        if roots.len() > MAX_ROOTS {
            return Err(Error::Capacity);
        }
        if roots.iter().any(|root| root.binding != self.binding) {
            return Err(Error::AccessDenied);
        }
        let write = self.replacement(request.command, roots, live.write_key, now)?;

        // Commit the entire trusted observation, including on a valid
        // over/under-limit refusal. Never latch a proposed replacement.
        self.observe_roots(roots)?;
        self.ceiling = live.policy;
        self.last_now = now;
        self.spent.retain(|(_, end)| *end > now);

        let Some(write) = write else {
            let mut rows = Vec::new();
            rows.try_reserve(roots.len()).map_err(|_| Error::Capacity)?;
            rows.extend(roots.iter().map(Root::disclose));
            return Ok(Plan::GetQuotaRoot(rows));
        };
        if write.limits.storage > self.ceiling.storage
            || write.limits.messages > self.ceiling.messages
        {
            return Err(Error::AboveCeiling);
        }
        if !write.capacity.covers(write.used)
            || self
                .held_floor
                .iter()
                .any(|(id, floor)| *id == write.root && !write.capacity.covers(*floor))
        {
            return Err(Error::BelowFloor);
        }
        if self.spent.len() >= MAX_WRITES {
            return Err(Error::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.spent.push((write.digest, write.expires_at));
        Ok(Plan::SetQuota(write.limits))
    }

    fn replacement(
        &self,
        command: Command<'_>,
        roots: &[Root<'_>],
        write_key: Option<WriteKey>,
        now: i64,
    ) -> Result<Option<Replacement>, Error> {
        let Command::SetQuota { name, limits } = command else {
            return Ok(None);
        };
        validate_name(name)?;
        let root = roots
            .iter()
            .find(|root| root.name == name)
            .ok_or(Error::AccessDenied)?;
        let limits = parse_limits(limits)?;
        let capacity = limits.capacity()?;
        let key = write_key.ok_or(Error::AccessDenied)?;
        let digest = fingerprint(key.digest)?;
        if key.expires_at <= now || key.expires_at > MAX_NOW {
            return Err(Error::InvalidTime);
        }
        if self
            .spent
            .iter()
            .any(|(prior, end)| now < *end && *prior == digest)
        {
            return Err(Error::Replay);
        }
        Ok(Some(Replacement {
            root: root.key()?,
            used: root.used,
            limits,
            capacity,
            digest,
            expires_at: key.expires_at,
        }))
    }

    // Stage the whole inventory so a bad later row cannot poison an earlier
    // root. Disappearance, reordering and lower counters never release a hold.
    fn observe_roots(&mut self, mut roots: &[Root<'_>]) -> Result<(), Error> {
        let mut next = Vec::new();
        next.try_reserve(self.held_floor.len())
            .map_err(|_| Error::Capacity)?;
        next.extend(self.held_floor.iter().cloned());
        while let Some((root, rest)) = roots.split_first() {
            validate_name(root.name)?;
            if rest.iter().any(|other| other.name == root.name) {
                return Err(Error::InvalidRoot);
            }
            root.limits.capacity()?;
            let held = root.held.ok_or(Error::Unavailable)?;
            if root.used.bytes > MAX_COUNTER
                || root.used.messages > MAX_COUNTER
                || !root.used.covers(held)
            {
                return Err(Error::InvalidUsage);
            }
            if held != Usage::default() {
                let key = root.key()?;
                if let Some((_, floor)) = next.iter_mut().find(|(id, _)| *id == key) {
                    floor.raise(held);
                } else {
                    if next.len() >= MAX_ROOTS {
                        return Err(Error::Capacity);
                    }
                    next.try_reserve(1).map_err(|_| Error::Capacity)?;
                    next.push((key, held));
                }
            }
            roots = rest;
        }
        self.held_floor = next;
        Ok(())
    }
}

impl<'a> Root<'a> {
    // Retain only a bounded fingerprint. Selection always uses exact names.
    fn key(&self) -> Result<Fingerprint, Error> {
        fingerprint(Sha256::digest(self.name.as_bytes()).into())
    }

    fn disclose(&self) -> Disclosure<'a> {
        Disclosure {
            name: self.name,
            resources: [
                Quota {
                    resource: QuotaResource::Storage,
                    usage: self.used.bytes.div_ceil(1024),
                    limit: self.limits.storage,
                },
                Quota {
                    resource: QuotaResource::Message,
                    usage: self.used.messages,
                    limit: self.limits.messages,
                },
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Error::*;
    use Permission::{Administer, Lookup, Read};

    const OWNER: Binding = Binding {
        tenant_id: 11,
        mailbox_id: 22,
        user_id: 33,
        generation: Generation(44),
    };
    const MAX: Limits = Limits {
        storage: 10,
        messages: 20,
    };
    const ZERO: Usage = Usage {
        bytes: 0,
        messages: 0,
    };
    const ROOT: Root<'static> = Root {
        binding: OWNER,
        name: "",
        limits: MAX,
        used: Usage {
            bytes: 1025,
            messages: 3,
        },
        held: Some(ZERO),
    };
    const KEY: WriteKey = WriteKey {
        digest: [1; 32],
        expires_at: 100,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: OWNER,
        state: State::Active,
        legal_hold: Some(false),
        immutable: Some(false),
        locked: Some(false),
        grant: Grant::Active(&[Lookup, Read, Administer]),
        read_only: false,
        policy: MAX,
        roots: Some(&[ROOT]),
        write_key: Some(KEY),
    };
    const READ: Request<'static> = Request {
        binding: OWNER,
        command: Command::GetQuotaRoot,
    };
    const fn set<'a>(name: &'a str, limits: &'a [(&'a str, &'a str)]) -> Request<'a> {
        Request {
            binding: OWNER,
            command: Command::SetQuota { name, limits },
        }
    }
    const SET: Request<'static> = set("", &[("message", "3"), ("Storage", "2")]);

    fn check<'a>(
        guard: &mut Guard,
        live: &Snapshot<'a>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Plan<'a>, Error> {
        guard.admit(live, request, now, || Ok(()))
    }

    #[test]
    fn foreign_requests_cannot_read_or_install_fences() -> Result<(), Error> {
        for binding in [
            Binding {
                tenant_id: 7,
                ..OWNER
            },
            Binding {
                mailbox_id: 7,
                ..OWNER
            },
            Binding {
                user_id: 7,
                ..OWNER
            },
            Binding {
                generation: Generation(7),
                ..OWNER
            },
        ] {
            let mut g = Guard::new(OWNER, MAX)?;
            let revoked = Snapshot {
                state: State::Revoked,
                ..LIVE
            };
            let foreign = Request { binding, ..SET };
            assert_eq!(
                check(&mut g, &revoked, foreign, 1).err(),
                Some(AccessDenied)
            );
            assert_eq!(
                g.observe(&Snapshot { binding, ..revoked }),
                Err(AccessDenied)
            );
            assert_eq!(g.observe(&LIVE), Ok(()));
            let quarantine = Snapshot {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(
                check(&mut g, &quarantine, foreign, 1).err(),
                Some(AccessDenied)
            );
            assert_eq!(g.observe(&revoked), Err(Revoked));
            assert_eq!(check(&mut g, &LIVE, foreign, 1).err(), Some(AccessDenied));
            let held = Snapshot {
                binding,
                legal_hold: Some(true),
                ..LIVE
            };
            assert_eq!(check(&mut g, &held, READ, 1).err(), Some(AccessDenied));
            assert_eq!(g.observe(&LIVE), Err(Revoked));
        }
        for binding in [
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
            Binding {
                generation: Generation(0),
                ..OWNER
            },
        ] {
            assert_eq!(Guard::new(binding, MAX).err(), Some(AccessDenied));
        }
        Ok(())
    }

    #[test]
    fn terminal_priority_survives_clearance_and_failed_authorization() -> Result<(), Error> {
        let mut g = Guard::new(OWNER, MAX)?;
        for (live, reason) in [
            (
                Snapshot {
                    state: State::Disabled,
                    ..LIVE
                },
                Disabled,
            ),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    state: State::Compromised,
                    grant: Grant::Revoked,
                    ..LIVE
                },
                Compromised,
            ),
            (
                Snapshot {
                    locked: Some(true),
                    ..LIVE
                },
                Locked,
            ),
            (
                Snapshot {
                    immutable: Some(true),
                    ..LIVE
                },
                Immutable,
            ),
            (
                Snapshot {
                    legal_hold: Some(true),
                    state: State::Revoked,
                    ..LIVE
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.admit(&live, SET, -1, || Err(AccessDenied)).err(),
                Some(reason)
            );
            assert_eq!(g.observe(&LIVE), Err(reason));
        }
        assert_eq!(
            g.observe(&Snapshot {
                state: State::Revoked,
                ..LIVE
            }),
            Err(LegalHold)
        );
        Ok(())
    }

    #[test]
    fn authority_precedes_quarantine_clock_policy_and_inventory() -> Result<(), Error> {
        let mut g = Guard::new(OWNER, MAX)?;
        let broken = Snapshot {
            roots: None,
            policy: Limits { storage: 0, ..MAX },
            ..LIVE
        };
        let quarantined = Snapshot {
            state: State::Quarantined,
            ..broken
        };
        for request in [READ, SET] {
            for live in [quarantined, broken, LIVE] {
                assert_eq!(
                    g.admit(&live, request, i64::MAX, || Err(AccessDenied))
                        .err(),
                    Some(AccessDenied)
                );
            }
            for grant in [
                Grant::Active(&[Read, Administer]),
                Grant::Active(&[Lookup, Administer]),
                Grant::Active(&[Lookup; 12]),
            ] {
                let live = Snapshot {
                    grant,
                    ..quarantined
                };
                assert_eq!(check(&mut g, &live, request, -1).err(), Some(AccessDenied));
            }
            assert_eq!(
                check(&mut g, &quarantined, request, -1).err(),
                Some(Quarantined)
            );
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
            assert_eq!(check(&mut g, &live, SET, 1).err(), Some(AccessDenied));
            assert!(check(&mut g, &live, READ, 0).is_ok());
        }
        for live in [
            Snapshot {
                state: State::Unavailable,
                ..LIVE
            },
            Snapshot {
                legal_hold: None,
                ..LIVE
            },
            Snapshot {
                immutable: None,
                ..LIVE
            },
            Snapshot {
                locked: None,
                ..LIVE
            },
            Snapshot {
                roots: None,
                ..LIVE
            },
        ] {
            assert_eq!(check(&mut g, &live, SET, 100).err(), Some(Unavailable));
        }
        assert!(check(&mut g, &LIVE, SET, 0).is_ok());
        Ok(())
    }

    #[test]
    fn tenant_writer_requires_one_unconfined_system_role() {
        fn set_of(keys: &[&str]) -> BTreeSet<String> {
            keys.iter().map(|s| s.to_string()).collect()
        }
        let admin = Admin {
            actor: OWNER.user_id,
            generation: OWNER.generation,
            admin_scope: Some(OWNER.tenant_id),
            unconfined: true,
            roles: 1,
            classes: Some(&set_of(&["system"])),
            permissions: &set_of(SYSTEM_PERMISSIONS),
        };
        assert_eq!(admin.authorize(OWNER), Ok(()));
        for invalid in [
            Admin { actor: 7, ..admin },
            Admin {
                generation: Generation(7),
                ..admin
            },
            Admin {
                admin_scope: None,
                ..admin
            },
            Admin {
                admin_scope: Some(7),
                ..admin
            },
            Admin {
                unconfined: false,
                ..admin
            },
            Admin { roles: 0, ..admin },
            Admin { roles: 2, ..admin },
            Admin {
                classes: None,
                ..admin
            },
            Admin {
                classes: Some(&set_of(&[])),
                ..admin
            },
            Admin {
                classes: Some(&set_of(&["security"])),
                ..admin
            },
            Admin {
                classes: Some(&set_of(&["system", "audit"])),
                ..admin
            },
            Admin {
                permissions: &set_of(&["users.read"]),
                ..admin
            },
            Admin {
                permissions: &set_of(&["users.create.extra"]),
                ..admin
            },
            Admin {
                permissions: &set_of(&[SET_QUOTA, "users.impersonate"]),
                ..admin
            },
            Admin {
                permissions: &set_of(&[SET_QUOTA, "audit.read"]),
                ..admin
            },
            Admin {
                permissions: &set_of(&[SET_QUOTA, "users.unknown"]),
                ..admin
            },
        ] {
            assert_eq!(invalid.authorize(OWNER), Err(AccessDenied));
        }
    }

    #[test]
    fn exact_system_permission_catalog() -> Result<(), Error> {
        let source = include_str!("../../../domains/admin-identity/src/roles.rs");
        let (_, source) = source
            .split_once("const PERM_CLASSES:")
            .ok_or(AccessDenied)?;
        let (table, _) = source.split_once("];").ok_or(AccessDenied)?;
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .filter_map(|(key, _)| key.split('"').nth(1))
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
        Ok(())
    }

    #[test]
    fn exact_units_and_inclusive_ceiling_preserve_overage_reads() -> Result<(), Error> {
        let mut g = Guard::new(OWNER, MAX)?;
        let roots = [Root {
            limits: Limits {
                storage: 1,
                messages: 1,
            },
            ..ROOT
        }];
        let live = Snapshot {
            roots: Some(&roots),
            write_key: None,
            ..LIVE
        };
        let Plan::GetQuotaRoot(rows) = check(&mut g, &live, READ, 0)? else {
            return Err(AccessDenied);
        };
        assert_eq!(rows.len(), 1);
        let [storage, messages] = rows[0].resources;
        assert_eq!((storage.usage, storage.limit), (2, 1));
        assert_eq!((messages.usage, messages.limit), (3, 1));
        assert_eq!(check(&mut g, &live, SET, 0).err(), Some(AccessDenied));
        for (storage, messages, error) in [
            ("1", "3", BelowFloor),
            ("2", "2", BelowFloor),
            ("11", "3", AboveCeiling),
            ("2", "21", AboveCeiling),
            ("9007199254740992", "3", Overflow),
            ("18446744073709551615", "3", Overflow),
            ("2", "9223372036854775808", Overflow),
            ("2", "18446744073709551616", Overflow),
        ] {
            let limits = [("STORAGE", storage), ("MESSAGE", messages)];
            assert_eq!(check(&mut g, &LIVE, set("", &limits), 0).err(), Some(error));
        }
        let Plan::SetQuota(limits) = check(&mut g, &LIVE, SET, 0)? else {
            return Err(AccessDenied);
        };
        assert!(
            limits
                == Limits {
                    storage: 2,
                    messages: 3
                }
        );
        let at_max = set("", &[("STORAGE", "10"), ("MESSAGE", "20")]);
        assert!(check(&mut Guard::new(OWNER, MAX)?, &LIVE, at_max, 0).is_ok());
        Ok(())
    }

    #[test]
    fn held_floor_survives_refusal_disappearance_and_reordering_per_root() -> Result<(), Error> {
        let mut g = Guard::new(OWNER, MAX)?;
        let high = Usage {
            bytes: 4097,
            messages: 7,
        };
        let protected = Root {
            used: high,
            held: Some(high),
            ..ROOT
        };
        let other = Root {
            name: "Team A",
            ..ROOT
        };
        let initial = [protected, other];
        let live = Snapshot {
            roots: Some(&initial),
            ..LIVE
        };
        assert_eq!(check(&mut g, &live, SET, 3).err(), Some(BelowFloor));
        assert_eq!(check(&mut g, &LIVE, SET, 2).err(), Some(InvalidTime));
        let empty = Snapshot {
            roots: Some(&[]),
            ..LIVE
        };
        assert!(
            matches!(check(&mut g, &empty, READ, 3)?, Plan::GetQuotaRoot(rows) if rows.is_empty())
        );
        assert_eq!(check(&mut g, &empty, SET, 3).err(), Some(AccessDenied));
        let reordered = [other, ROOT];
        let live = Snapshot {
            roots: Some(&reordered),
            ..LIVE
        };
        for (storage, messages) in [("4", "7"), ("5", "6")] {
            let limits = [("STORAGE", storage), ("MESSAGE", messages)];
            assert_eq!(
                check(&mut g, &live, set("", &limits), 4).err(),
                Some(BelowFloor)
            );
        }
        let limits = [("storage", "2"), ("message", "3")];
        assert_eq!(
            check(&mut g, &live, set("team a", &limits), 4).err(),
            Some(AccessDenied)
        );
        assert!(check(&mut g, &live, set("Team A", &limits), 4).is_ok());
        let exact = set("", &[("storage", "5"), ("message", "7")]);
        let live = Snapshot {
            write_key: Some(WriteKey {
                digest: [2; 32],
                ..KEY
            }),
            ..live
        };
        assert!(check(&mut g, &live, exact, 4).is_ok());
        Ok(())
    }

    #[test]
    fn reads_raise_storage_and_message_floors_independently() -> Result<(), Error> {
        let mut g = Guard::new(OWNER, MAX)?;
        for held in [
            Usage {
                bytes: 4096,
                messages: 1,
            },
            Usage {
                bytes: 1024,
                messages: 6,
            },
        ] {
            let rows = [Root {
                used: held,
                held: Some(held),
                ..ROOT
            }];
            let live = Snapshot {
                roots: Some(&rows),
                ..LIVE
            };
            assert!(check(&mut g, &live, READ, 0).is_ok());
        }
        for (storage, messages) in [("3", "6"), ("4", "5")] {
            let limits = [("STORAGE", storage), ("MESSAGE", messages)];
            assert_eq!(
                check(&mut g, &LIVE, set("", &limits), 0).err(),
                Some(BelowFloor)
            );
        }
        let exact = set("", &[("STORAGE", "4"), ("MESSAGE", "6")]);
        assert!(check(&mut g, &LIVE, exact, 0).is_ok());
        Ok(())
    }

    #[test]
    fn invalid_evidence_never_poisons_clocks_floors_or_ceiling() -> Result<(), Error> {
        let mut g = Guard::new(OWNER, MAX)?;
        let usage = Usage {
            bytes: 9000,
            messages: 20,
        };
        let first = Root {
            used: usage,
            held: Some(usage),
            ..ROOT
        };
        let roots = [first];
        let high = Snapshot {
            roots: Some(&roots),
            ..LIVE
        };
        for policy in [
            Limits { storage: 0, ..MAX },
            Limits { messages: 0, ..MAX },
            Limits { storage: 11, ..MAX },
            Limits {
                messages: 21,
                ..MAX
            },
            Limits {
                storage: u64::MAX,
                ..MAX
            },
        ] {
            let live = Snapshot { policy, ..high };
            assert_eq!(check(&mut g, &live, READ, 99).err(), Some(InvalidPolicy));
        }
        for now in [-1, i64::MAX, MAX_NOW + 1] {
            assert_eq!(check(&mut g, &high, READ, now).err(), Some(InvalidTime));
        }
        let tight = Limits {
            storage: 2,
            messages: 3,
        };
        let second = Root {
            name: "second",
            ..ROOT
        };
        for (bad, reason) in [
            (ROOT, InvalidRoot),
            (
                Root {
                    binding: Binding {
                        user_id: 8,
                        ..OWNER
                    },
                    ..second
                },
                AccessDenied,
            ),
            (
                Root {
                    held: None,
                    ..second
                },
                Unavailable,
            ),
            (
                Root {
                    held: Some(usage),
                    ..second
                },
                InvalidUsage,
            ),
            (
                Root {
                    used: Usage {
                        bytes: u64::MAX,
                        ..ZERO
                    },
                    ..second
                },
                InvalidUsage,
            ),
            (
                Root {
                    used: Usage {
                        messages: u64::MAX,
                        ..ZERO
                    },
                    ..second
                },
                InvalidUsage,
            ),
            (
                Root {
                    limits: Limits {
                        storage: u64::MAX,
                        ..MAX
                    },
                    ..second
                },
                Overflow,
            ),
        ] {
            let rows = [first, bad];
            let live = Snapshot {
                roots: Some(&rows),
                policy: tight,
                ..LIVE
            };
            for request in [READ, SET] {
                assert_eq!(check(&mut g, &live, request, 99).err(), Some(reason));
            }
        }
        let oversized = Snapshot {
            roots: Some(&[ROOT; MAX_ROOTS + 1]),
            ..LIVE
        };
        assert_eq!(check(&mut g, &oversized, READ, 99).err(), Some(Capacity));
        assert!(g.held_floor.is_empty() && g.ceiling == MAX && g.last_now == 0);
        let narrowed = Snapshot {
            policy: tight,
            ..LIVE
        };
        assert!(check(&mut g, &narrowed, READ, 1).is_ok());
        assert_eq!(check(&mut g, &high, READ, 99).err(), Some(InvalidPolicy));
        assert!(check(&mut g, &narrowed, SET, 1).is_ok());
        Ok(())
    }

    #[test]
    fn refuse_ambiguous_replacements_and_invisible_names() -> Result<(), Error> {
        let mut g = Guard::new(OWNER, MAX)?;
        for pairs in [
            &[][..],
            &[("STORAGE", "2")],
            &[("MESSAGE", "3"), ("message", "2")],
            &[("STORAGE", "2"), ("MAILBOX", "3")],
            &[("STORAGE", "2"), ("MESSAGE", "3"), ("MESSAGE", "4")],
        ] {
            assert_eq!(
                check(&mut g, &LIVE, set("", pairs), 0).err(),
                Some(InvalidLimit)
            );
        }
        for value in [
            "",
            "0",
            "-0",
            "-0.0",
            "+2",
            " 2",
            "2 ",
            "2.0",
            "2\u{c}",
            "２",
            "123456789012345678901",
        ] {
            let pairs = [("STORAGE", value), ("MESSAGE", "3")];
            assert_eq!(
                check(&mut g, &LIVE, set("", &pairs), 0).err(),
                Some(InvalidLimit)
            );
        }
        for c in [
            '\r',
            '\n',
            '\u{c}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{3000}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("a{c}b");
            let roots = [Root {
                name: &name,
                ..ROOT
            }];
            let live = Snapshot {
                roots: Some(&roots),
                ..LIVE
            };
            let request = set(&name, &[("STORAGE", "2"), ("MESSAGE", "3")]);
            assert_eq!(check(&mut g, &live, READ, 0).err(), Some(InvalidRoot));
            assert_eq!(check(&mut g, &LIVE, request, 0).err(), Some(InvalidRoot));
        }
        assert!(validate_name(&"a".repeat(MAX_NAME_BYTES)).is_ok());
        assert_eq!(
            validate_name(&"a".repeat(MAX_NAME_BYTES + 1)),
            Err(InvalidRoot)
        );
        Ok(())
    }

    #[test]
    fn replay_is_local_bounded_and_reclaimed_only_at_expiry() -> Result<(), Error> {
        let mut g = Guard::new(OWNER, MAX)?;
        let with = |key| Snapshot {
            write_key: Some(key),
            ..LIVE
        };
        let zero = WriteKey {
            digest: [0; 32],
            ..KEY
        };
        assert_eq!(check(&mut g, &with(zero), SET, 0).err(), Some(AccessDenied));
        assert_eq!(
            check(&mut g, &LIVE, SET, KEY.expires_at).err(),
            Some(InvalidTime)
        );
        for n in 0..MAX_WRITES {
            let mut key = KEY;
            key.digest[0] = u8::try_from(n).map_err(|_| Capacity)?;
            assert!(check(&mut g, &with(key), SET, 1).is_ok());
        }
        assert_eq!(check(&mut g, &LIVE, SET, 1).err(), Some(Replay));
        let other = with(WriteKey {
            digest: [2; 32],
            expires_at: 200,
        });
        assert_eq!(check(&mut g, &other, SET, 99).err(), Some(Capacity));
        assert!(check(&mut g, &other, SET, 100).is_ok());
        assert_eq!(g.spent.len(), 1);
        assert_eq!(check(&mut g, &LIVE, SET, 99).err(), Some(InvalidTime));
        assert!(check(&mut g, &LIVE, READ, 200).is_ok());
        assert!(g.spent.is_empty());
        Ok(())
    }
}
