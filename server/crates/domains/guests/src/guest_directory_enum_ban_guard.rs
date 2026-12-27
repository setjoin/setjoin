//! Serialize all directory routes and lifecycle events through one guard per
//! guest generation. Enroll once with empty usage. State loss requires a fresh
//! generation. The host supplies committed evidence and enforces live access
//! at the read. Success covers only the single exact lookup checked here.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{BTreeSet, VecDeque};

pub const MAX_MEMBERS: usize = u64::BITS as usize;
pub const MAX_LOOKUPS: usize = 64;
pub const MAX_WINDOW_SECS: i64 = 86_400;
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub generation: Generation,
}

/// Approved member IDs are stable within the host tenant. Live policy can
/// reduce the set and quota. Keep the rolling period fixed for this generation.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub allowed_members: &'a [ActorId],
    pub max_lookups: usize,
    pub window_secs: i64,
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

/// Independent lifecycle facts can coincide. Policy may be absent on events.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub policy: Option<Policy<'a>>,
}

/// Classify the actual dispatch operation before calling the guard.
#[derive(Clone, Copy)]
pub enum Operation<'a> {
    ExactMember { tenant_id: i64, email: &'a str },
    Prefix,
    Wildcard,
    EnumerateGal,
    ListUsers,
    ExpandGroup,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub operation: Operation<'a>,
    /// Server-verified operation digest, stable across retries.
    pub replay_key: [u8; 32],
}

/// Return evidence only for a unique active member visible to this guest.
/// Missing, ambiguous, group and unverifiable results must resolve to None.
pub struct Member<'a> {
    pub tenant_id: i64,
    pub id: ActorId,
    pub email: &'a str,
}

/// Internal only. Map every failure to the same external refusal.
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

use Denial::{Forbidden, InvalidPolicy, InvalidTime};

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

// Exact security column of admin-identity's private PERM_CLASSES, including
// shared reads. The catalog parity test detects drift.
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
        // Role IDs are deduplicated. Reject global reach even if a local
        // assignment of the same role also supplies an enforced domain.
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
    members: u64,
    max_lookups: usize,
}

impl Policy<'_> {
    fn validate(
        self,
        binding: Binding,
        approved: &[ActorId],
        ceiling: usize,
    ) -> Result<Floor, Denial> {
        if self.binding != binding
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || !(1..=ceiling).contains(&self.max_lookups)
            || self.allowed_members.is_empty()
            || self.allowed_members.len() > approved.len()
            || approved.len() > MAX_MEMBERS
        {
            return Err(InvalidPolicy);
        }
        let mut members = 0;
        for &id in self.allowed_members {
            let bit = member_bit(approved, id).ok_or(InvalidPolicy)?;
            if id == binding.guest_id || members & bit != 0 {
                return Err(InvalidPolicy);
            }
            members |= bit;
        }
        Ok(Floor {
            members,
            max_lookups: self.max_lookups,
        })
    }
}

fn member_bit(approved: &[ActorId], id: ActorId) -> Option<u64> {
    let index = approved.iter().position(|&known| known == id)?;
    1u64.checked_shl(u32::try_from(index).ok()?)
}

// Narrow ASCII dot-atoms only. Reject query syntax, escapes, wildcards,
// invisible characters and IP literals before any directory access.
fn exact_email(email: &str) -> bool {
    if email.len() > 254 {
        return false;
    }
    let Some((local, host)) = email.split_once('@') else {
        return false;
    };
    local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-'))
        })
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(host), Ok(url::Host::Domain(name)) if name.eq_ignore_ascii_case(host))
}

struct Charge {
    at: i64,
    key: CtOutput<Sha256>,
}

pub struct GuestDirectoryEnumBanGuard {
    binding: Binding,
    approved: Vec<ActorId>,
    ceiling: usize,
    window_secs: i64,
    held_floor: Floor,
    terminal: Option<Denial>,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl GuestDirectoryEnumBanGuard {
    /// Only a direct, single-role tenant security administrator may enroll.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        approved: Policy<'_>,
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
        approved: Policy<'_>,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || !valid_generation(binding.generation) {
            return Err(Forbidden);
        }
        authorize()?;
        let held_floor = approved.validate(binding, approved.allowed_members, MAX_LOOKUPS)?;
        let mut members = Vec::new();
        members
            .try_reserve_exact(approved.allowed_members.len())
            .map_err(|_| Denial::Capacity)?;
        members.extend_from_slice(approved.allowed_members);
        Ok(Self {
            binding,
            approved: members,
            ceiling: approved.max_lookups,
            window_secs: approved.window_secs,
            held_floor,
            terminal: None,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    /// Clockless terminal evidence only. Quarantine is transient and checked
    /// at dispatch after authenticating the guest. Observation grants no access.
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

    /// Use trusted UTC Unix seconds. Resolve by tenant and literal equality
    /// only, under the same serialization as the guarded read. Charge misses.
    pub fn authorize<'a>(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        resolve: impl FnOnce(Binding, &str) -> Option<Member<'a>>,
    ) -> Result<(), Denial> {
        self.check(
            live,
            request,
            now,
            |binding| Actor::from(user).authorize(binding),
            resolve,
        )
    }

    fn check<'a>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(Binding) -> Result<(), Denial>,
        resolve: impl FnOnce(Binding, &str) -> Option<Member<'a>>,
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

        let policy = live.policy.ok_or(InvalidPolicy)?;
        let mut next = policy.validate(self.binding, &self.approved, self.ceiling)?;
        next.members &= self.held_floor.members;
        if next.members == 0 || policy.window_secs != self.window_secs {
            return Err(InvalidPolicy);
        }
        next.max_lookups = next.max_lookups.min(self.held_floor.max_lookups);
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(InvalidTime);
        }
        let cutoff = now.checked_sub(self.window_secs).ok_or(InvalidTime)?;
        // Commit valid tightening even if this operation will be refused.
        self.held_floor = next;
        self.last_now = now;
        while self.charges.front().is_some_and(|c| c.at <= cutoff) {
            self.charges.pop_front();
        }

        let Operation::ExactMember { tenant_id, email } = request.operation else {
            return Err(Forbidden);
        };
        if tenant_id != self.binding.tenant_id || !exact_email(email) {
            return Err(Forbidden);
        }
        let key = CtOutput::<Sha256>::new(request.replay_key.into());
        if key == CtOutput::new(Default::default()) {
            return Err(Forbidden);
        }
        if self.charges.iter().any(|c| c.key == key) {
            return Err(Denial::Replay);
        }
        if self.charges.len() >= next.max_lookups {
            return Err(Denial::RateLimited);
        }
        self.charges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.charges.push_back(Charge { at: now, key });

        let member = resolve(self.binding, email).ok_or(Forbidden)?;
        if member.tenant_id != self.binding.tenant_id
            || member.email != email
            || !member_bit(&self.approved, member.id).is_some_and(|bit| next.members & bit != 0)
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const EMAIL: &str = "member+one@host.example";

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
        Actor {
            id: binding().guest_id,
            generation: binding().generation,
            domain: Some(binding().tenant_id),
            guest: true,
            delegated: false,
        }
    }

    fn direct(b: Binding) -> Result<(), Denial> {
        guest().authorize(b)
    }

    fn policy(ids: &[ActorId]) -> Policy<'_> {
        Policy {
            binding: binding(),
            allowed_members: ids,
            max_lookups: 2,
            window_secs: 10,
        }
    }

    fn live(ids: &[ActorId]) -> Live<'_> {
        Live {
            binding: binding(),
            state: State::Active,
            revoked: false,
            compromised: false,
            policy: Some(policy(ids)),
        }
    }

    fn guard() -> GuestDirectoryEnumBanGuard {
        GuestDirectoryEnumBanGuard::enroll(binding(), policy(&[id(21), id(22)]), || Ok(())).unwrap()
    }

    fn request(key: u8) -> Request<'static> {
        Request {
            binding: binding(),
            operation: Operation::ExactMember {
                tenant_id: 7,
                email: EMAIL,
            },
            replay_key: [key; 32],
        }
    }

    fn member() -> Member<'static> {
        Member {
            tenant_id: 7,
            id: id(21),
            email: EMAIL,
        }
    }

    fn resolve(b: Binding, email: &str) -> Option<Member<'static>> {
        assert!(b == binding() && email == EMAIL);
        Some(member())
    }

    fn no_read(_: Binding, _: &str) -> Option<Member<'static>> {
        panic!("unexpected directory read")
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
    fn enrollment_requires_single_local_security_assignment_before_policy() {
        let actor = Actor {
            id: id(4),
            guest: false,
            generation: Generation(8),
            ..guest()
        };
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["security.write".into(), "users.read".into()]);
        let grant = Grant {
            principal: (actor.id, actor.generation),
            admin_scope: Some(7),
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(&classes),
            permissions: &permissions,
        };
        assert_eq!(grant.authorize(actor, binding()), Ok(()));
        for invalid in [
            Grant {
                principal: (id(5), actor.generation),
                ..grant
            },
            Grant {
                principal: (actor.id, Generation(1)),
                ..grant
            },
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
                classes: Some(&BTreeSet::from(["audit".into()])),
                ..grant
            },
            Grant {
                classes: Some(&BTreeSet::from(["security".into(), "system".into()])),
                ..grant
            },
            Grant {
                permissions: &BTreeSet::from(["users.read".into()]),
                ..grant
            },
        ] {
            assert!(matches!(
                GuestDirectoryEnumBanGuard::enroll(binding(), policy(&[]), || invalid
                    .authorize(actor, binding())),
                Err(Forbidden)
            ));
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "security.write.extra",
        ] {
            let mut bad = permissions.clone();
            bad.insert(extra.into());
            assert_eq!(
                Grant {
                    permissions: &bad,
                    ..grant
                }
                .authorize(actor, binding()),
                Err(Forbidden)
            );
        }
        for invalid in [
            Actor {
                domain: None,
                ..actor
            },
            Actor {
                domain: Some(8),
                ..actor
            },
            Actor {
                guest: true,
                ..actor
            },
            Actor {
                id: binding().guest_id,
                ..actor
            },
            Actor {
                generation: Generation(0),
                ..actor
            },
            Actor {
                delegated: true,
                ..actor
            },
        ] {
            assert_eq!(
                Grant {
                    principal: (invalid.id, invalid.generation),
                    ..grant
                }
                .authorize(invalid, binding()),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn generation_and_policy_boundaries() {
        for bad in [
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(u64::MAX),
                ..binding()
            },
            Binding {
                tenant_id: 0,
                ..binding()
            },
        ] {
            assert!(matches!(
                GuestDirectoryEnumBanGuard::enroll(bad, policy(&[]), || panic!()),
                Err(Forbidden)
            ));
        }
        let ids: Vec<_> = (101..=164).map(id).collect();
        let full = policy(&ids);
        let floor = full.validate(binding(), &ids, MAX_LOOKUPS).unwrap();
        assert_eq!(floor.members, u64::MAX);
        let mut oversized = ids.clone();
        oversized.push(id(165));
        for invalid in [
            policy(&[]),
            policy(&[binding().guest_id]),
            policy(&[id(21), id(21)]),
            policy(&oversized),
            Policy {
                max_lookups: 0,
                ..full
            },
            Policy {
                max_lookups: MAX_LOOKUPS + 1,
                ..full
            },
            Policy {
                window_secs: 0,
                ..full
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..full
            },
        ] {
            assert!(matches!(
                GuestDirectoryEnumBanGuard::enroll(binding(), invalid, || Ok(())),
                Err(InvalidPolicy)
            ));
        }
    }

    #[test]
    fn foreign_bindings_cannot_probe_or_set_fences() {
        let mut g = guard();
        let event = Live {
            state: State::LegalHold,
            ..live(&[])
        };
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                guest_id: id(12),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let wrong = Request {
                binding: foreign,
                ..request(1)
            };
            assert_eq!(
                g.check(event, wrong, 0, |_| panic!(), no_read),
                Err(Forbidden)
            );
            assert_eq!(
                g.observe(Live {
                    binding: foreign,
                    ..event
                }),
                Err(Forbidden)
            );
            assert_eq!(g.observe(live(&[])), Ok(()));
            let quarantined = Live {
                state: State::Quarantined,
                ..event
            };
            assert_eq!(
                g.check(quarantined, wrong, 0, |_| panic!(), no_read),
                Err(Forbidden)
            );
            let mut closed = guard();
            assert_eq!(closed.observe(event), Err(LegalHold));
            assert_eq!(
                closed.check(live(&[]), wrong, 0, |_| panic!(), no_read),
                Err(Forbidden)
            );
            assert_eq!(
                closed.observe(Live {
                    binding: foreign,
                    ..event
                }),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_auth_and_only_escalates() {
        let mut g = guard();
        let clean = Live {
            policy: None,
            ..live(&[])
        };
        for (event, denial) in [
            (
                Live {
                    state: State::Disabled,
                    ..clean
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..clean
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..clean
                },
                Compromised,
            ),
            (
                Live {
                    state: State::Locked,
                    ..clean
                },
                Locked,
            ),
            (
                Live {
                    state: State::Immutable,
                    ..clean
                },
                Immutable,
            ),
            (
                Live {
                    state: State::LegalHold,
                    ..clean
                },
                LegalHold,
            ),
        ] {
            assert_eq!(
                g.check(event, request(1), i64::MAX, |_| panic!(), no_read),
                Err(denial)
            );
            assert_eq!(g.observe(clean), Err(denial));
            assert_eq!(
                g.observe(Live {
                    state: State::Disabled,
                    ..clean
                }),
                Err(denial)
            );
        }
        let mut g = guard();
        assert_eq!(
            g.observe(Live {
                compromised: true,
                ..clean
            }),
            Err(Compromised)
        );
        assert_eq!(
            g.observe(Live {
                revoked: true,
                ..clean
            }),
            Err(Compromised)
        );
    }

    #[test]
    fn direct_guest_precedes_quarantine_policy_clock_and_inventory() {
        let mut g = guard();
        let missing = Live {
            policy: None,
            ..live(&[])
        };
        let quarantine = Live {
            state: State::Quarantined,
            ..missing
        };
        for bad in [
            Actor {
                guest: false,
                ..guest()
            },
            Actor {
                delegated: true,
                ..guest()
            },
            Actor {
                domain: None,
                ..guest()
            },
            Actor {
                domain: Some(8),
                ..guest()
            },
            Actor {
                id: id(12),
                ..guest()
            },
            Actor {
                generation: Generation(4),
                ..guest()
            },
        ] {
            for evidence in [missing, quarantine] {
                assert_eq!(
                    g.check(evidence, request(1), -1, |b| bad.authorize(b), no_read),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            g.check(quarantine, request(1), -1, direct, no_read),
            Err(Quarantined)
        );
        assert_eq!(
            g.check(missing, request(1), 0, direct, no_read),
            Err(InvalidPolicy)
        );
        assert_eq!(
            g.check(live(&[id(21)]), request(1), 0, direct, resolve),
            Ok(())
        );
    }

    #[test]
    fn sweeps_and_invalid_addresses_never_reach_the_directory() {
        let mut g = guard();
        let ids = [id(21)];
        let evidence = live(&ids);
        for operation in [
            Operation::Prefix,
            Operation::Wildcard,
            Operation::EnumerateGal,
            Operation::ListUsers,
            Operation::ExpandGroup,
            Operation::ExactMember {
                tenant_id: 8,
                email: EMAIL,
            },
        ] {
            assert_eq!(
                g.check(
                    evidence,
                    Request {
                        operation,
                        ..request(1)
                    },
                    0,
                    direct,
                    no_read
                ),
                Err(Forbidden)
            );
        }
        for email in [
            "",
            "-0.0",
            "prefix",
            "@host.example",
            "a@host",
            "a@.host.example",
            "a@host.example.",
            "a@-host.example",
            "a@@host.example",
            "a..b@host.example",
            "a@127.1",
            "a@[::1]",
            "a@0x7f000001",
            "a@*.example",
            "a@host.example,b@host.example",
            "a%2a@host.example",
            "*@host.example",
            "a?@host.example",
            "a_@host.example",
            &format!("{}@host.example", "a".repeat(65)),
            &format!("a@{}.example", "b".repeat(64)),
            &"a".repeat(255),
        ] {
            let operation = Operation::ExactMember {
                tenant_id: 7,
                email,
            };
            assert_eq!(
                g.check(
                    evidence,
                    Request {
                        operation,
                        ..request(1)
                    },
                    0,
                    direct,
                    no_read
                ),
                Err(Forbidden)
            );
        }
        for ch in [
            ' ',
            '\n',
            '\t',
            '\u{c}',
            '\u{a0}',
            '\u{34f}',
            '\u{200b}',
            '\u{3000}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(!exact_email(&format!("a{ch}b@host.example")));
            assert!(!exact_email(&format!("a@ho{ch}st.example")));
        }
        assert_eq!(
            g.check(evidence, request(0), 0, direct, no_read),
            Err(Forbidden)
        );
        assert!(g.charges.is_empty());
    }

    #[test]
    fn misses_and_wrong_directory_results_consume_the_same_budget() {
        let ids = [id(21)];
        for result in [
            None,
            Some(Member {
                tenant_id: 8,
                ..member()
            }),
            Some(Member {
                id: id(22),
                ..member()
            }),
            Some(Member {
                id: id(23),
                ..member()
            }),
            Some(Member {
                email: "other@host.example",
                ..member()
            }),
        ] {
            let mut g = guard();
            assert_eq!(
                g.check(live(&ids), request(1), 0, direct, |_, _| result),
                Err(Forbidden)
            );
            assert_eq!(
                g.check(live(&ids), request(1), 1, direct, no_read),
                Err(Replay)
            );
            assert_eq!(g.check(live(&ids), request(2), 1, direct, resolve), Ok(()));
            assert_eq!(
                g.check(live(&ids), request(3), 2, direct, no_read),
                Err(RateLimited)
            );
        }
    }

    #[test]
    fn rolling_expiry_reclaims_only_expired_keys_and_never_resets_the_budget() {
        let mut g = guard();
        let ids = [id(21)];
        let evidence = live(&ids);
        assert_eq!(g.check(evidence, request(1), 0, direct, resolve), Ok(()));
        assert_eq!(g.check(evidence, request(2), 4, direct, resolve), Ok(()));
        assert_eq!(
            g.check(evidence, request(3), 9, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(
            g.check(evidence, request(3), 8, direct, no_read),
            Err(InvalidTime)
        );
        assert_eq!(g.check(evidence, request(1), 10, direct, resolve), Ok(()));
        assert_eq!(
            g.check(evidence, request(2), 13, direct, no_read),
            Err(Replay)
        );
        assert_eq!(
            g.check(evidence, request(3), 13, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(g.check(evidence, request(2), 14, direct, resolve), Ok(()));
        assert_eq!(g.check(evidence, request(2), 24, direct, resolve), Ok(()));
        assert_eq!(g.charges.len(), 1);
    }

    #[test]
    fn disjoint_live_policy_cannot_wedge_the_floor_clock_or_replay_cache() {
        let mut g = guard();
        let first = [id(21)];
        let second = [id(22)];
        assert_eq!(
            g.check(live(&first), request(1), 5, direct, resolve),
            Ok(())
        );
        let held = g.held_floor;
        let disjoint = Live {
            policy: Some(Policy {
                max_lookups: 1,
                ..policy(&second)
            }),
            ..live(&second)
        };
        assert_eq!(
            g.check(disjoint, request(2), 100, direct, no_read),
            Err(InvalidPolicy)
        );
        assert!(g.held_floor == held);
        assert_eq!(g.last_now, 5);
        assert_eq!(g.charges.len(), 1);
        assert_eq!(
            g.check(live(&first), request(1), 6, direct, no_read),
            Err(Replay)
        );
        assert_eq!(
            g.check(live(&first), request(2), 6, direct, resolve),
            Ok(())
        );
    }

    #[test]
    fn invalid_policy_and_clocks_never_commit_partial_tightening() {
        let mut g = guard();
        let ids = [id(21), id(22)];
        let narrow = [id(22)];
        let tight = Policy {
            max_lookups: 1,
            ..policy(&narrow)
        };
        let initial = g.held_floor;
        for invalid in [
            Policy {
                binding: Binding {
                    tenant_id: 8,
                    ..binding()
                },
                ..tight
            },
            Policy {
                window_secs: 1,
                ..tight
            },
            Policy {
                max_lookups: 3,
                ..tight
            },
            policy(&[id(23)]),
            policy(&[id(21), id(21)]),
        ] {
            let bad = Live {
                policy: Some(invalid),
                ..live(&ids)
            };
            assert_eq!(
                g.check(bad, request(1), 90, direct, no_read),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            let evidence = Live {
                policy: Some(tight),
                ..live(&ids)
            };
            assert_eq!(
                g.check(evidence, request(1), now, direct, no_read),
                Err(InvalidTime)
            );
        }
        assert!(g.held_floor == initial);
        assert_eq!(g.last_now, 0);
        assert!(g.charges.is_empty());
        assert_eq!(g.check(live(&ids), request(1), 0, direct, resolve), Ok(()));
    }

    #[test]
    fn valid_tightening_survives_denial_expiry_and_policy_rollback() {
        let mut g = guard();
        let ids = [id(22), id(21)];
        let narrow = [id(21)];
        let tight = Live {
            policy: Some(Policy {
                max_lookups: 1,
                ..policy(&narrow)
            }),
            ..live(&ids)
        };
        assert_eq!(g.check(live(&ids), request(1), 0, direct, resolve), Ok(()));
        assert_eq!(
            g.check(tight, request(2), 1, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(
            g.check(live(&ids), request(2), 2, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(
            g.check(live(&ids), request(2), 10, direct, |_, _| Some(Member {
                id: id(22),
                ..member()
            })),
            Err(Forbidden)
        );
        assert_eq!(
            g.check(live(&ids), request(3), 11, direct, no_read),
            Err(RateLimited)
        );
        assert_eq!(g.check(live(&ids), request(3), 20, direct, resolve), Ok(()));
    }
}
