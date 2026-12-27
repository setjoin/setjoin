//! Serialize all guest file releases and lifecycle events through one guard
//! per tenant, guest and generation. Enroll only with verified empty history.
//! After state loss require a fresh generation or restore durable fences and
//! usage first. The writer owns durable quota, revocation and audit.
//!
//! Charge the exact server-resolved inventory before releasing any bytes.
//! Keep it pinned through dispatch, including for retries and range reads.
//! A view is a rendered derivative only. Never use it to release originals,
//! issue bearer links or forward content to an external destination.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};

pub const MAX_WINDOW_SECS: i64 = 86_400;
pub const MAX_FILES: usize = 1_024;
pub const MAX_BYTES: u64 = i64::MAX as u64;
pub const MAX_EXTENSIONS: usize = u64::BITS as usize;
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    /// Canonical lowercase ASCII suffixes without a leading dot.
    pub allowed_extensions: &'a [&'a str],
    pub max_bytes: u64,
    pub max_files: usize,
    pub window_secs: i64,
    pub require_watermark: bool,
    /// When false only single, watermarked, view-only renders qualify.
    pub allow_bulk_downloads: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Locked,
    Immutable,
    LegalHold,
}

/// Committed lifecycle evidence independent of policy availability.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    ViewOnly,
    Download,
    BulkDownload,
    ExternalExport,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub operation: Operation,
    /// Server-verified SHA-256 operation digest, stable across retries.
    pub replay_key: [u8; 32],
}

/// Trusted metadata for one authorized output. Derive the extension from
/// verified source metadata and the watermark from the actual rendition.
/// Count all bytes released, including any packaging overhead.
#[derive(Clone, Copy)]
pub struct File<'a> {
    pub binding: Binding,
    pub extension: &'a str,
    pub bytes: u64,
    pub watermarked: bool,
    pub allow_download: bool,
}

/// Internal only. Expose a uniform refusal to callers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    Quarantined,
    Disabled,
    Revoked,
    Compromised,
    Locked,
    Immutable,
    LegalHold,
    Replay,
    RateLimited,
    Capacity,
}

use Denial::{Forbidden, InvalidPolicy, InvalidTime, RateLimited};

fn valid_generation(generation: Generation) -> bool {
    generation != Generation(0) && i64::try_from(generation.0).is_ok()
}

#[derive(Clone, Copy)]
struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if self.domain != Some(binding.tenant_id)
            || self.delegated
            || !valid_generation(self.generation)
        {
            return Err(Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding) -> Result<(), Denial> {
        self.require_direct_user(binding)?;
        if !self.guest || self.id != binding.guest_id || self.generation != binding.generation {
            return Err(Forbidden);
        }
        Ok(())
    }
}

// The issuer's PERM_CLASSES is private. Check this security column against
// the catalog in tests, including permissions shared with other classes.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

struct Grant<'a> {
    principal: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    global: bool,
    unconfined: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Grant<'_> {
    fn authorize(&self, actor: Actor, binding: Binding) -> Result<(), Denial> {
        actor.require_direct_user(binding)?;
        if actor.guest
            || actor.id == binding.guest_id
            || self.principal != (actor.id, actor.generation)
            || self.admin_scope != Some(binding.tenant_id)
            || self.roles != 1
            || self.global
            || !self.unconfined
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("security.write")
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Floor {
    extensions: u64,
    max_bytes: u64,
    max_files: usize,
    window_secs: i64,
    require_watermark: bool,
    allow_bulk_downloads: bool,
}

fn extension_bit(approved: &[&str], ext: &str) -> Option<u64> {
    if !(1..=16).contains(&ext.len())
        || !ext
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return None;
    }
    let index = approved.iter().position(|&name| name == ext)?;
    1u64.checked_shl(u32::try_from(index).ok()?)
}

impl Policy<'_> {
    fn validate(self, binding: Binding, approved: &[&str]) -> Result<Floor, Denial> {
        if self.binding != binding
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(1..=MAX_FILES).contains(&self.max_files)
            || !(1..=MAX_BYTES).contains(&self.max_bytes)
            || self.allowed_extensions.is_empty()
            || self.allowed_extensions.len() > approved.len()
            || approved.len() > MAX_EXTENSIONS
        {
            return Err(InvalidPolicy);
        }
        let mut extensions = 0;
        for &ext in self.allowed_extensions {
            let bit = extension_bit(approved, ext).ok_or(InvalidPolicy)?;
            if extensions & bit != 0 {
                return Err(InvalidPolicy);
            }
            extensions |= bit;
        }
        Ok(Floor {
            extensions,
            max_bytes: self.max_bytes,
            max_files: self.max_files,
            window_secs: self.window_secs,
            require_watermark: self.require_watermark,
            allow_bulk_downloads: self.allow_bulk_downloads,
        })
    }
}

impl Floor {
    fn intersect(self, live: Self) -> Result<Self, Denial> {
        let extensions = self.extensions & live.extensions;
        if extensions == 0 {
            return Err(InvalidPolicy);
        }
        Ok(Self {
            extensions,
            max_bytes: self.max_bytes.min(live.max_bytes),
            max_files: self.max_files.min(live.max_files),
            window_secs: self.window_secs.max(live.window_secs),
            require_watermark: self.require_watermark || live.require_watermark,
            allow_bulk_downloads: self.allow_bulk_downloads && live.allow_bulk_downloads,
        })
    }
}

#[derive(Default)]
struct Usage {
    bytes: u64,
    files: usize,
}

impl Usage {
    fn add(&mut self, bytes: u64, files: usize, floor: Floor) -> Result<(), Denial> {
        self.bytes = self.bytes.checked_add(bytes).ok_or(RateLimited)?;
        self.files = self.files.checked_add(files).ok_or(RateLimited)?;
        if self.bytes > floor.max_bytes || self.files > floor.max_files {
            return Err(RateLimited);
        }
        Ok(())
    }
}

struct Charge {
    at: i64,
    key: CtOutput<Sha256>,
    usage: Usage,
}

pub struct GuestFileDownloadCapGuard<'a> {
    binding: Binding,
    approved: &'a [&'a str],
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl<'a> GuestFileDownloadCapGuard<'a> {
    /// Enroll once from a direct tenant security administrator's session.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        approved: Policy<'a>,
    ) -> Result<Self, Denial> {
        Self::enroll(binding, approved, || {
            Grant {
                principal: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                global: !admin.global_permissions().is_empty(),
                unconfined: admin.is_unconfined(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .authorize(user.into(), binding)
        })
    }

    fn enroll(
        binding: Binding,
        approved: Policy<'a>,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || !valid_generation(binding.generation) {
            return Err(Forbidden);
        }
        authorize()?;
        let held_floor = approved.validate(binding, approved.allowed_extensions)?;
        Ok(Self {
            binding,
            approved: approved.allowed_extensions,
            held_floor,
            terminal: None,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    /// Clockless delivery of terminal facts. Quarantine is transient and
    /// checked only after direct guest authorization at dispatch.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
        }
        use Denial::{Compromised, Disabled, Immutable, LegalHold, Locked, Revoked};
        let held = self.terminal;
        self.terminal = if live.state == State::LegalHold || held == Some(LegalHold) {
            Some(LegalHold)
        } else if live.state == State::Immutable || held == Some(Immutable) {
            Some(Immutable)
        } else if live.state == State::Locked || held == Some(Locked) {
            Some(Locked)
        } else if live.compromised || held == Some(Compromised) {
            Some(Compromised)
        } else if live.revoked || held == Some(Revoked) {
            Some(Revoked)
        } else if live.state == State::Disabled {
            Some(Disabled)
        } else {
            held
        };
        self.terminal.map_or(Ok(()), Err)
    }

    /// Reserve one release using trusted UTC Unix seconds. Resolve only the
    /// exact, complete inventory under live file grants for this operation.
    /// Supply None if any access, size or rendition evidence is uncertain.
    pub fn authorize<'f>(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request,
        now: i64,
        resolve: impl FnOnce(Binding, Operation) -> Option<&'f [File<'f>]>,
    ) -> Result<(), Denial> {
        self.check(
            live,
            request,
            now,
            |b| Actor::from(user).authorize(b),
            resolve,
        )
    }

    fn check<'f>(
        &mut self,
        live: Live<'_>,
        request: Request,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
        resolve: impl FnOnce(Binding, Operation) -> Option<&'f [File<'f>]>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Forbidden),
        }

        let policy = live
            .policy
            .ok_or(InvalidPolicy)?
            .validate(self.binding, self.approved)?;
        let next = self.held_floor.intersect(policy)?;
        if !(0..=MAX_UTC_SECS).contains(&now) || now < self.last_now {
            return Err(InvalidTime);
        }
        let cutoff = now.checked_sub(next.window_secs).ok_or(InvalidTime)?;
        let oldest = now.checked_sub(MAX_WINDOW_SECS).ok_or(InvalidTime)?;

        // A valid tightening survives even a refused release. A disjoint
        // policy or invalid clock must leave all three state components alone.
        self.held_floor = next;
        self.last_now = now;
        while self.charges.front().is_some_and(|c| c.at <= oldest) {
            self.charges.pop_front();
        }

        let view = match request.operation {
            Operation::ViewOnly => true,
            Operation::Download | Operation::BulkDownload if next.allow_bulk_downloads => false,
            _ => return Err(Forbidden),
        };
        let key = CtOutput::<Sha256>::new(request.replay_key.into());
        if key == CtOutput::new(Default::default()) {
            return Err(Forbidden);
        }
        let mut used = Usage::default();
        let mut replay = false;
        for charge in self.charges.iter().rev().take_while(|c| c.at > cutoff) {
            replay |= charge.key == key;
            used.add(charge.usage.bytes, charge.usage.files, next)?;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if used.files >= next.max_files || used.bytes >= next.max_bytes {
            return Err(RateLimited);
        }

        let files = resolve(self.binding, request.operation).ok_or(Forbidden)?;
        if files.is_empty() || (request.operation != Operation::BulkDownload && files.len() != 1) {
            return Err(Forbidden);
        }
        if files.len() > next.max_files {
            return Err(RateLimited);
        }
        let mut usage = Usage::default();
        for file in files {
            if file.binding != self.binding
                || file.bytes == 0
                || (!view && !file.allow_download)
                || ((next.require_watermark || !next.allow_bulk_downloads) && !file.watermarked)
                || !extension_bit(self.approved, file.extension)
                    .is_some_and(|bit| next.extensions & bit != 0)
            {
                return Err(Forbidden);
            }
            usage.add(file.bytes, 1, next)?;
        }
        used.add(usage.bytes, usage.files, next)?;

        // Keep recent history even outside the current interval in case it
        // lengthens. Any future interval containing an evicted charge would
        // contain at least max_files newer files, already exhausting the cap.
        while self.charges.len() >= next.max_files {
            self.charges.pop_front();
        }
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.charges.push_back(Charge {
            at: now,
            key,
            usage,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::{
        Compromised, Disabled, Immutable, LegalHold, Locked, Quarantined, Replay, Revoked,
    };

    type Guard = GuestFileDownloadCapGuard<'static>;

    fn id(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: id(11),
            generation: Generation(3),
        }
    }

    fn guest() -> Actor {
        let b = binding();
        Actor {
            id: b.guest_id,
            generation: b.generation,
            domain: Some(b.tenant_id),
            guest: true,
            delegated: false,
        }
    }

    fn direct(b: Binding) -> Result<(), Denial> {
        guest().authorize(b)
    }

    fn policy() -> Policy<'static> {
        Policy {
            binding: binding(),
            allowed_extensions: &["pdf", "txt", "png"],
            max_bytes: 100,
            max_files: 4,
            window_secs: 10,
            require_watermark: false,
            allow_bulk_downloads: true,
        }
    }

    fn live() -> Live<'static> {
        Live {
            binding: binding(),
            state: State::Active,
            compromised: false,
            revoked: false,
            policy: Some(policy()),
        }
    }

    fn guard() -> Guard {
        Guard::enroll(binding(), policy(), || Ok(())).unwrap()
    }

    fn request(key: u8) -> Request {
        Request {
            binding: binding(),
            operation: Operation::Download,
            replay_key: [key; 32],
        }
    }

    fn file(bytes: u64) -> File<'static> {
        File {
            binding: binding(),
            bytes,
            extension: "pdf",
            allow_download: true,
            watermarked: true,
        }
    }

    fn no_read(_: Binding, _: Operation) -> Option<&'static [File<'static>]> {
        panic!("unexpected inventory lookup")
    }

    fn release(
        guard: &mut Guard,
        policy: Policy<'_>,
        request: Request,
        now: i64,
        files: &[File<'_>],
    ) -> Result<(), Denial> {
        guard.check(
            Live {
                policy: Some(policy),
                ..live()
            },
            request,
            now,
            direct,
            |b, op| {
                assert!(b == binding() && op == request.operation);
                Some(files)
            },
        )
    }

    #[test]
    fn security_permissions_match_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn enrollment_requires_direct_single_role_local_security_writer() {
        let b = binding();
        for bad in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(u64::MAX),
                ..b
            },
        ] {
            assert!(matches!(
                Guard::enroll(bad, policy(), || panic!()),
                Err(Forbidden)
            ));
        }
        let actor = Actor {
            id: id(14),
            guest: false,
            generation: Generation(2),
            ..guest()
        };
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["security.write".into(), "users.read".into()]);
        let grant = Grant {
            principal: (actor.id, actor.generation),
            admin_scope: Some(b.tenant_id),
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(grant.authorize(actor, b), Ok(()));
        for bad in [
            Grant {
                admin_scope: None,
                ..grant
            },
            Grant {
                admin_scope: Some(8),
                ..grant
            },
            Grant { roles: 0, ..grant },
            Grant { roles: 2, ..grant },
            Grant {
                global: true,
                ..grant
            },
            Grant {
                unconfined: false,
                ..grant
            },
            Grant {
                classes: None,
                ..grant
            },
            Grant {
                classes: Some(&BTreeSet::from(["security".into(), "audit".into()])),
                ..grant
            },
            Grant {
                classes: Some(&BTreeSet::from(["system".into()])),
                ..grant
            },
            Grant {
                principal: (id(15), actor.generation),
                ..grant
            },
            Grant {
                principal: (actor.id, Generation(3)),
                ..grant
            },
            Grant {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..grant
            },
        ] {
            let invalid = Policy {
                max_bytes: 0,
                ..policy()
            };
            assert!(matches!(
                Guard::enroll(b, invalid, || bad.authorize(actor, b)),
                Err(Forbidden)
            ));
        }
        for extra in [
            "users.impersonate",
            "audit.export",
            "users.create",
            "guests.manage",
            "*",
        ] {
            let mut mixed = permissions.clone();
            mixed.insert(extra.into());
            assert_eq!(
                Grant {
                    permissions: &mixed,
                    ..grant
                }
                .authorize(actor, b),
                Err(Forbidden)
            );
        }
        for bad in [
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(8),
                ..actor
            },
            Actor {
                delegated: true,
                ..actor
            },
            Actor {
                guest: true,
                ..actor
            },
            Actor {
                id: b.guest_id,
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
        ] {
            assert_eq!(
                Grant {
                    principal: (bad.id, bad.generation),
                    ..grant
                }
                .authorize(bad, b),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn binding_precedes_latches_and_terminal_evidence_precedes_authority() {
        let mut g = guard();
        let b = binding();
        let foreign = [
            Binding { tenant_id: 8, ..b },
            Binding {
                guest_id: id(12),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ];
        let blocked = Live {
            state: State::LegalHold,
            policy: None,
            ..live()
        };
        for other in foreign {
            assert_eq!(
                g.check(
                    blocked,
                    Request {
                        binding: other,
                        ..request(1)
                    },
                    -1,
                    |_| panic!(),
                    no_read
                ),
                Err(Forbidden)
            );
            assert_eq!(
                g.observe(Live {
                    binding: other,
                    ..blocked
                }),
                Err(Forbidden)
            );
            assert_eq!(g.observe(live()), Ok(()));
        }
        for (state, compromised, revoked, reason) in [
            (State::Disabled, false, false, Disabled),
            (State::Active, false, true, Revoked),
            (State::Quarantined, true, true, Compromised),
            (State::Locked, true, true, Locked),
            (State::Immutable, true, true, Immutable),
            (State::LegalHold, true, true, LegalHold),
        ] {
            let evidence = Live {
                state,
                compromised,
                revoked,
                policy: None,
                ..live()
            };
            assert_eq!(
                g.check(evidence, request(1), i64::MAX, |_| panic!(), no_read),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            for other in foreign {
                assert_eq!(
                    g.observe(Live {
                        binding: other,
                        ..evidence
                    }),
                    Err(Forbidden)
                );
                assert_eq!(
                    g.check(
                        live(),
                        Request {
                            binding: other,
                            ..request(1)
                        },
                        1,
                        direct,
                        no_read
                    ),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            g.observe(Live {
                state: State::Disabled,
                ..live()
            }),
            Err(LegalHold)
        );
    }

    #[test]
    fn unauthorized_guests_cannot_probe_quarantine_policy_clock_or_inventory() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            policy: None,
            ..live()
        };
        for bad in [
            Actor {
                domain: None,
                ..guest()
            },
            Actor {
                domain: Some(8),
                ..guest()
            },
            Actor {
                delegated: true,
                ..guest()
            },
            Actor {
                guest: false,
                ..guest()
            },
            Actor {
                id: id(12),
                ..guest()
            },
            Actor {
                generation: Generation(0),
                ..guest()
            },
            Actor {
                generation: Generation(4),
                ..guest()
            },
        ] {
            for evidence in [
                quarantine,
                Live {
                    policy: None,
                    ..live()
                },
                live(),
            ] {
                assert_eq!(
                    g.check(evidence, request(1), -1, |b| bad.authorize(b), no_read),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(
            g.check(quarantine, request(1), -1, direct, no_read),
            Err(Quarantined)
        );
        assert_eq!(
            g.check(
                Live {
                    policy: None,
                    ..live()
                },
                request(1),
                1,
                direct,
                no_read
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(release(&mut g, policy(), request(1), 0, &[file(1)]), Ok(()));
    }

    #[test]
    fn first_live_policy_cannot_expand_enrollment() {
        let approved = Policy {
            allowed_extensions: &["pdf"],
            window_secs: 30,
            max_bytes: 5,
            max_files: 1,
            require_watermark: true,
            allow_bulk_downloads: false,
            ..policy()
        };
        let mut g = Guard::enroll(binding(), approved, || Ok(())).unwrap();
        let view = Request {
            operation: Operation::ViewOnly,
            ..request(1)
        };
        assert_eq!(
            release(&mut g, policy(), view, 0, &[file(1)]),
            Err(InvalidPolicy)
        );
        let loose = Policy {
            allowed_extensions: &["pdf"],
            ..policy()
        };
        assert_eq!(
            release(&mut g, loose, request(1), 0, &[file(1)]),
            Err(Forbidden)
        );
        assert_eq!(
            release(&mut g, loose, view, 0, &[file(6)]),
            Err(RateLimited)
        );
        assert_eq!(release(&mut g, loose, view, 0, &[file(5)]), Ok(()));
        assert_eq!(release(&mut g, loose, view, 29, &[file(1)]), Err(Replay));
        assert_eq!(release(&mut g, loose, view, 30, &[file(1)]), Ok(()));
        assert!(
            g.held_floor
                == approved
                    .validate(binding(), approved.allowed_extensions)
                    .unwrap()
        );
    }

    #[test]
    fn denied_release_still_latches_every_floor_against_stale_policy() {
        let mut g = guard();
        let tight = Policy {
            allowed_extensions: &["pdf"],
            max_files: 2,
            max_bytes: 10,
            window_secs: 20,
            allow_bulk_downloads: false,
            require_watermark: true,
            ..policy()
        };
        assert_eq!(
            release(&mut g, tight, request(1), 1, &[file(1)]),
            Err(Forbidden)
        );
        let view = Request {
            operation: Operation::ViewOnly,
            ..request(1)
        };
        let second = Request {
            operation: Operation::ViewOnly,
            ..request(2)
        };
        let third = Request {
            operation: Operation::ViewOnly,
            ..request(3)
        };
        assert_eq!(
            release(&mut g, policy(), request(1), 1, &[file(1)]),
            Err(Forbidden)
        );
        for bad in [
            File {
                extension: "txt",
                ..file(1)
            },
            File {
                watermarked: false,
                ..file(1)
            },
        ] {
            assert_eq!(release(&mut g, policy(), view, 1, &[bad]), Err(Forbidden));
        }
        assert_eq!(release(&mut g, policy(), view, 1, &[file(6)]), Ok(()));
        assert_eq!(
            release(&mut g, policy(), second, 11, &[file(5)]),
            Err(RateLimited)
        );
        assert_eq!(release(&mut g, policy(), second, 11, &[file(1)]), Ok(()));
        assert_eq!(
            release(&mut g, policy(), third, 20, &[file(1)]),
            Err(RateLimited)
        );
        assert_eq!(release(&mut g, policy(), third, 21, &[file(1)]), Ok(()));
        assert!(
            g.held_floor
                == tight
                    .validate(binding(), policy().allowed_extensions)
                    .unwrap()
        );
    }

    #[test]
    fn disjoint_or_malformed_policy_and_bad_clock_preserve_floor_time_and_replay() {
        let mut g = guard();
        let narrow = Policy {
            allowed_extensions: &["pdf", "txt"],
            ..policy()
        };
        assert_eq!(release(&mut g, narrow, request(1), 5, &[file(20)]), Ok(()));
        let before = g.held_floor;
        let tight = Policy {
            require_watermark: true,
            max_bytes: 1,
            ..policy()
        };
        for invalid in [
            Policy {
                allowed_extensions: &["png"],
                ..tight
            },
            Policy {
                allowed_extensions: &["unknown"],
                ..tight
            },
            Policy {
                allowed_extensions: &["pdf", "pdf"],
                ..tight
            },
            Policy {
                allowed_extensions: &[],
                ..tight
            },
            Policy {
                allowed_extensions: &["pdf", "txt", "png", "zip"],
                ..tight
            },
            Policy {
                binding: Binding {
                    tenant_id: 9,
                    ..binding()
                },
                ..tight
            },
            Policy {
                window_secs: 0,
                ..tight
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..tight
            },
            Policy {
                max_bytes: 0,
                ..tight
            },
            Policy {
                max_bytes: u64::MAX,
                ..tight
            },
            Policy {
                max_files: 0,
                ..tight
            },
            Policy {
                max_files: MAX_FILES + 1,
                ..tight
            },
        ] {
            let evidence = Live {
                policy: Some(invalid),
                ..live()
            };
            assert_eq!(
                g.check(evidence, request(2), MAX_UTC_SECS, direct, no_read),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, 4, MAX_UTC_SECS + 1, i64::MAX] {
            let evidence = Live {
                policy: Some(tight),
                ..live()
            };
            assert_eq!(
                g.check(evidence, request(2), now, direct, no_read),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == before);
        assert_eq!((g.last_now, g.charges.len()), (5, 1));
        assert_eq!(g.check(live(), request(1), 5, direct, no_read), Err(Replay));
        let overlap = Policy {
            allowed_extensions: &["png", "txt"],
            ..policy()
        };
        assert_eq!(
            release(&mut g, overlap, request(2), 5, &[file(1)]),
            Err(Forbidden)
        );
        let txt = File {
            extension: "txt",
            ..file(1)
        };
        assert_eq!(release(&mut g, policy(), request(2), 5, &[txt]), Ok(()));
    }

    #[test]
    fn only_complete_authorized_inventory_is_charged_atomically() {
        let mut g = guard();
        let bulk = Request {
            operation: Operation::BulkDownload,
            ..request(1)
        };
        assert_eq!(
            g.check(live(), bulk, 0, direct, |_, _| None),
            Err(Forbidden)
        );
        assert_eq!(release(&mut g, policy(), bulk, 0, &[]), Err(Forbidden));
        for bad in [
            file(0),
            File {
                binding: Binding {
                    guest_id: id(12),
                    ..binding()
                },
                ..file(2)
            },
            File {
                allow_download: false,
                ..file(2)
            },
            File {
                extension: "exe",
                ..file(2)
            },
        ] {
            assert_eq!(
                release(&mut g, policy(), bulk, 0, &[file(3), bad]),
                Err(Forbidden)
            );
        }
        for files in [
            &[file(5), file(u64::MAX)][..],
            &[file(1); 5],
            &[file(50), file(51)],
        ] {
            assert_eq!(release(&mut g, policy(), bulk, 0, files), Err(RateLimited));
        }
        assert!(g.charges.is_empty());
        assert_eq!(
            release(&mut g, policy(), bulk, 0, &[file(40), file(20)]),
            Ok(())
        );
        let batch = Request {
            replay_key: [2; 32],
            ..bulk
        };
        assert_eq!(
            release(&mut g, policy(), batch, 0, &[file(1); 3]),
            Err(RateLimited)
        );
        assert_eq!(release(&mut g, policy(), batch, 0, &[file(20); 2]), Ok(()));
        assert_eq!(
            g.check(live(), request(3), 9, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(
            release(&mut g, policy(), request(3), 10, &[file(100)]),
            Ok(())
        );
        assert_eq!(
            g.check(live(), request(4), 10, direct, no_read),
            Err(RateLimited)
        );
    }

    #[test]
    fn replay_is_per_key_expires_and_cannot_erase_history_on_window_growth() {
        let mut g = guard();
        assert_eq!(
            g.check(live(), request(0), 0, direct, no_read),
            Err(Forbidden)
        );
        assert_eq!(
            release(&mut g, policy(), request(1), 0, &[file(50)]),
            Ok(())
        );
        assert_eq!(g.check(live(), request(1), 1, direct, no_read), Err(Replay));
        assert_eq!(
            release(&mut g, policy(), request(2), 1, &[file(20)]),
            Ok(())
        );
        assert_eq!(
            release(&mut g, policy(), request(1), 10, &[file(10)]),
            Ok(())
        );
        assert_eq!(
            g.check(live(), request(2), 10, direct, no_read),
            Err(Replay)
        );
        let longer = Policy {
            window_secs: 20,
            ..policy()
        };
        assert_eq!(
            release(&mut g, longer, request(3), 12, &[file(21)]),
            Err(RateLimited)
        );
        assert_eq!(
            release(&mut g, policy(), request(3), 12, &[file(20)]),
            Ok(())
        );
        for now in 20..100 {
            assert_eq!(
                release(&mut g, policy(), request(1), now * 20, &[file(100)]),
                Ok(())
            );
            assert!(g.charges.len() <= policy().max_files);
        }
        assert_eq!(
            release(&mut g, policy(), request(1), MAX_UTC_SECS, &[file(100)]),
            Ok(())
        );
        assert_eq!(g.charges.len(), 1);
    }

    #[test]
    fn no_export_or_bulk_bypass_and_watermark_is_independent() {
        let mut g = guard();
        let export = Request {
            operation: Operation::ExternalExport,
            ..request(1)
        };
        assert_eq!(g.check(live(), export, 0, direct, no_read), Err(Forbidden));
        let raw = File {
            watermarked: false,
            ..file(1)
        };
        let marked = Policy {
            require_watermark: true,
            ..policy()
        };
        assert_eq!(
            release(&mut g, marked, request(1), 0, &[raw]),
            Err(Forbidden)
        );
        assert_eq!(
            release(&mut g, policy(), request(1), 0, &[raw]),
            Err(Forbidden)
        );
        assert_eq!(release(&mut g, policy(), request(1), 0, &[file(1)]), Ok(()));

        let mut g = guard();
        let locked = Policy {
            allow_bulk_downloads: false,
            ..policy()
        };
        let bulk = Request {
            operation: Operation::BulkDownload,
            ..request(1)
        };
        let view = Request {
            operation: Operation::ViewOnly,
            ..request(1)
        };
        assert_eq!(release(&mut g, locked, bulk, 0, &[file(1)]), Err(Forbidden));
        assert_eq!(release(&mut g, policy(), view, 0, &[raw]), Err(Forbidden));
        assert_eq!(
            release(&mut g, policy(), view, 0, &[file(1); 2]),
            Err(Forbidden)
        );
        assert_eq!(
            release(
                &mut g,
                policy(),
                view,
                0,
                &[File {
                    allow_download: false,
                    ..file(1)
                }]
            ),
            Ok(())
        );
    }

    #[test]
    fn suffixes_are_bounded_literal_ascii_only() {
        for bad in [
            "",
            "PDF",
            ".pdf",
            "a.pdf",
            "pdf/",
            "pdf%00",
            "pdf ",
            "01234567890123456",
            "p\u{c}df",
            "p\u{a0}df",
            "p\u{034f}df",
            "p\u{115f}df",
            "p\u{1160}df",
            "p\u{3164}df",
            "p\u{ffa0}df",
            "p\u{fe00}df",
            "p\u{fe0f}df",
            "p\u{e0100}df",
            "p\u{e01ef}df",
        ] {
            let names = [bad];
            let invalid = Policy {
                allowed_extensions: &names,
                ..policy()
            };
            assert!(matches!(
                invalid.validate(binding(), &names),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                release(
                    &mut guard(),
                    policy(),
                    request(1),
                    0,
                    &[File {
                        extension: bad,
                        ..file(1)
                    }]
                ),
                Err(Forbidden)
            );
        }
    }
}
