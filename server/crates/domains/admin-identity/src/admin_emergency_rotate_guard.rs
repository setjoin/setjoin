//! Serialize one guard per used emergency account generation. Construct it
//! from committed use and credential history. Never reopen a consumed binding.
//! The writer supplies fresh principals, verified affirmative decisions and
//! locked account facts. Persist tighter deadlines and terminal observations
//! even on refusal. At the exclusive deadline lock the account. On success
//! consume the decisions, replace the credential, revoke old sessions and
//! audit atomically. Times are Unix seconds. Keep all denials internal.
#![forbid(unsafe_code)]

pub use crate::break_glass_account_guard::MAX_TTL_SECS;
use crate::{just_in_time_approval_guard::Role, lifecycle::USERS_PASSWORD_RESET, roles};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const APPROVE: &str = "approvals.manage";

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ttl_secs: i64,
}

#[derive(Clone, Copy)]
pub enum State {
    RotationRequired,
    Ineligible,
    Quarantined,
    Disabled,
    Revoked,
}

/// Trusted signals available independently of the policy and clock.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub binding: Binding,
    pub state: State,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub evidence: Evidence,
    pub policy: Policy,
}

/// Exact proposal covered by each decision. Only the credential verifier
/// supplies digests, using the same stable fingerprint for both generations.
#[derive(PartialEq, Eq)]
pub struct Request {
    pub binding: Binding,
    pub requester: ActorId,
    pub next_generation: Generation,
    pub credential_digest: CtOutput<Sha256>,
}

pub struct Signer<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
}

/// Read each signer's approved proposal independently from the approval store.
pub struct Approval<'a> {
    pub signer: Signer<'a>,
    pub request: &'a Request,
}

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
    AlreadyRotated,
    SelfApproval,
    DuplicateApproval,
    RequestMismatch,
    InvalidGeneration,
    InvalidCredential,
    InvalidPolicy,
    InvalidTime,
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum AuditDescriptor {
    Rotated,
}

struct Authority<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
    has_global: bool,
}

impl Signer<'_> {
    fn authority(&self) -> Authority<'_> {
        let Self { user, admin } = self;
        Authority {
            user: (user.user(), user.generation()),
            admin: (admin.actor(), admin.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin_scope: admin.enforced_domain_scope(),
            unconfined: admin.is_unconfined(),
            roles: admin.role_group_ids().len(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
            has_global: !admin.global_permissions().is_empty(),
        }
    }
}

impl Authority<'_> {
    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user != self.admin
            || self.user.1 == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, tenant: i64, required: &str) -> Result<ActorId, Denial> {
        self.require_direct_user(tenant)?;
        // Scope and OU reach are aggregated across grants. Only a single
        // tenant role can prove that this permission itself is unrestricted.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.has_global
            || self.classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || self.permissions.len() > roles::ALL_PERMISSIONS.len()
            || !self.permissions.contains(required)
            || self.permissions.contains("users.impersonate")
            // Role::new checks the parity-tested mirror of roles::PERM_CLASSES.
            || self.permissions.iter().any(|p| Role::new("security", &[p.as_str()]).is_err())
        {
            return Err(Denial::Forbidden);
        }
        Ok(self.user.0)
    }
}

fn authorize(
    request: &Request,
    requester: Authority<'_>,
    approvers: [Authority<'_>; 2],
) -> Result<(), Denial> {
    let Binding {
        tenant_id,
        account_id,
        ..
    } = request.binding;
    let [reset] = USERS_PASSWORD_RESET;
    let actor = requester.authorize(tenant_id, reset)?;
    let [first, second] = approvers;
    let a = first.authorize(tenant_id, APPROVE)?;
    let b = second.authorize(tenant_id, APPROVE)?;
    if actor != request.requester || actor == account_id {
        return Err(Denial::Forbidden);
    }
    if [a, b].contains(&actor) || [a, b].contains(&account_id) {
        return Err(Denial::SelfApproval);
    }
    if a == b {
        return Err(Denial::DuplicateApproval);
    }
    Ok(())
}

fn deadline(used_at: i64, ttl: i64) -> Result<i64, Denial> {
    used_at
        .checked_add(ttl)
        .filter(|&end| used_at >= 0 && end <= MAX_UNIX_SECONDS)
        .ok_or(Denial::InvalidTime)
}

/// A single fixed-size replay fence, scoped to the original binding.
pub struct Guard {
    binding: Binding,
    old_digest: CtOutput<Sha256>,
    used_at: i64,
    ceiling: i64,
    held_floor: i64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl Guard {
    pub fn new(
        binding: Binding,
        old_digest: CtOutput<Sha256>,
        used_at: i64,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        if old_digest == CtOutput::new([0; 32].into()) {
            return Err(Denial::InvalidCredential);
        }
        let ceiling = ceiling.max_ttl_secs;
        if !(1..=MAX_TTL_SECS).contains(&ceiling) {
            return Err(Denial::InvalidPolicy);
        }
        deadline(used_at, ceiling)?;
        Ok(Self {
            binding,
            old_digest,
            used_at,
            ceiling,
            held_floor: ceiling,
            last_now: used_at,
            terminal: None,
        })
    }

    /// Clockless event hook. Only stronger evidence can change a terminal
    /// result. Quarantine is checked separately after authorization.
    pub fn observe(&mut self, evidence: Evidence) -> Result<(), Denial> {
        if evidence.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        for (present, reason) in [
            (evidence.legal_hold, Denial::LegalHold),
            (evidence.immutable, Denial::Immutable),
            (evidence.locked, Denial::Locked),
            (evidence.compromised, Denial::Compromised),
            (matches!(evidence.state, State::Revoked), Denial::Revoked),
            (matches!(evidence.state, State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        match self.terminal {
            Some(reason) => Err(reason),
            None => Ok(()),
        }
    }

    pub fn apply(
        &mut self,
        live: Live,
        request: &Request,
        requester: Signer<'_>,
        approvals: [Approval<'_>; 2],
        now: i64,
    ) -> Result<AuditDescriptor, Denial> {
        let [first, second] = approvals;
        self.attempt(live, request, [first.request, second.request], now, || {
            authorize(
                request,
                requester.authority(),
                [first.signer.authority(), second.signer.authority()],
            )
        })
    }

    fn attempt(
        &mut self,
        live: Live,
        request: &Request,
        approvals: [&Request; 2],
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<AuditDescriptor, Denial> {
        if request.binding != self.binding || approvals.iter().any(|r| r.binding != self.binding) {
            return Err(Denial::Forbidden);
        }
        self.observe(live.evidence)?;
        authorize()?;
        // A vote on a different proposal gives no authority to observe
        // quarantine or advance the clock for this request.
        if approvals.into_iter().any(|approved| approved != request) {
            return Err(Denial::RequestMismatch);
        }
        let ttl = live.policy.max_ttl_secs;
        if !(1..=self.ceiling).contains(&ttl) {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let floor = self.held_floor.min(ttl);
        let end = deadline(self.used_at, floor)?;
        // A valid tightening survives a refused proposal. Repeated attempts
        // never restart the window, even if the live maximum increases.
        self.held_floor = floor;
        self.last_now = now;
        if now >= end {
            self.terminal = Some(Denial::Locked);
            return Err(Denial::Locked);
        }
        match live.evidence.state {
            State::RotationRequired => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Denial::Forbidden),
        }
        if request.next_generation <= self.binding.generation {
            return Err(Denial::InvalidGeneration);
        }
        if request.credential_digest == CtOutput::new([0; 32].into())
            || request.credential_digest == self.old_digest
        {
            return Err(Denial::InvalidCredential);
        }
        self.terminal = Some(Denial::AlreadyRotated);
        Ok(AuditDescriptor::Rotated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AuditDescriptor::Rotated;
    use Denial::*;

    const CEILING: Policy = Policy { max_ttl_secs: 60 };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            account_id: actor(9),
            generation: Generation(3),
        }
    }

    fn digest(byte: u8) -> CtOutput<Sha256> {
        CtOutput::new([byte; 32].into())
    }

    fn guard() -> Guard {
        Guard::new(binding(), digest(1), 100, CEILING).unwrap()
    }

    fn request() -> Request {
        Request {
            binding: binding(),
            requester: actor(1),
            next_generation: Generation(4),
            credential_digest: digest(2),
        }
    }

    fn live() -> Live {
        Live {
            evidence: Evidence {
                binding: binding(),
                state: State::RotationRequired,
                legal_hold: false,
                immutable: false,
                locked: false,
                compromised: false,
            },
            policy: CEILING,
        }
    }

    fn authority<'a>(
        id: i64,
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let identity = (actor(id), Generation(8));
        Authority {
            user: identity,
            admin: identity,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(classes),
            permissions,
            has_global: false,
        }
    }

    fn quorum(r: &Request, requester: i64, a: i64, b: i64) -> Result<(), Denial> {
        let classes = BTreeSet::from(["security".into()]);
        let reset = BTreeSet::from(["users.password_reset".into()]);
        let approve = BTreeSet::from([APPROVE.into()]);
        authorize(
            r,
            authority(requester, &classes, &reset),
            [
                authority(a, &classes, &approve),
                authority(b, &classes, &approve),
            ],
        )
    }

    fn rotate(g: &mut Guard, live: Live, r: &Request, now: i64) -> Result<AuditDescriptor, Denial> {
        g.attempt(live, r, [r, r], now, || quorum(r, 1, 2, 3))
    }

    #[test]
    fn construction_rejects_invalid_history_and_unrepresentable_deadlines() {
        for bad in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(
                Guard::new(bad, digest(1), 0, CEILING).err(),
                Some(Forbidden)
            );
        }
        assert_eq!(
            Guard::new(binding(), digest(0), 0, CEILING).err(),
            Some(InvalidCredential)
        );
        for max_ttl_secs in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let policy = Policy { max_ttl_secs };
            assert_eq!(
                Guard::new(binding(), digest(1), 0, policy).err(),
                Some(InvalidPolicy)
            );
        }
        for used_at in [-1, MAX_UNIX_SECONDS - 59, i64::MAX] {
            assert_eq!(
                Guard::new(binding(), digest(1), used_at, CEILING).err(),
                Some(InvalidTime)
            );
        }
        let mut g = Guard::new(binding(), digest(1), 0, CEILING).unwrap();
        assert_eq!(rotate(&mut g, live(), &request(), 0), Ok(Rotated));
    }

    #[test]
    fn only_direct_tenant_security_roles_can_sign() {
        let security = BTreeSet::from(["security".into()]);
        let grants = BTreeSet::from([APPROVE.into(), "users.read".into()]);
        let valid = || authority(2, &security, &grants);
        assert_eq!(valid().authorize(7, APPROVE), Ok(actor(2)));
        assert_eq!(valid().authorize(7, "users.password_reset"), Err(Forbidden));
        let zero = (actor(2), Generation(0));
        for bad in [
            Authority {
                direct: false,
                ..valid()
            },
            Authority {
                domain: None,
                ..valid()
            },
            Authority {
                domain: Some(8),
                ..valid()
            },
            Authority {
                admin: (actor(3), Generation(8)),
                ..valid()
            },
            Authority {
                admin: (actor(2), Generation(9)),
                ..valid()
            },
            Authority {
                user: zero,
                admin: zero,
                ..valid()
            },
            Authority {
                admin_scope: None,
                ..valid()
            },
            Authority {
                admin_scope: Some(8),
                ..valid()
            },
            Authority {
                has_global: true,
                ..valid()
            },
            Authority {
                roles: 0,
                ..valid()
            },
            Authority {
                roles: 2,
                ..valid()
            },
            Authority {
                unconfined: false,
                ..valid()
            },
            Authority {
                classes: None,
                ..valid()
            },
        ] {
            assert_eq!(bad.authorize(7, APPROVE), Err(Forbidden));
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["audit".into()]),
            BTreeSet::from(["security ".into()]),
            BTreeSet::from(["security".into(), "system".into()]),
        ] {
            assert_eq!(
                authority(2, &classes, &grants).authorize(7, APPROVE),
                Err(Forbidden)
            );
        }
        for extra in [
            "users.impersonate",
            "users.create",
            "audit.read",
            "drive.view",
            "security.*",
            "security.write\u{c}",
            "users.read\u{a0}",
            "users.read\u{115f}",
            "users.read\u{1160}",
            "users.read\u{3164}",
            "users.read\u{ffa0}",
            "users.read\u{fe00}",
            "users.read\u{fe0f}",
            "users.read\u{e0100}",
            "users.read\u{e01ef}",
        ] {
            let grants = BTreeSet::from([APPROVE.into(), extra.into()]);
            assert_eq!(
                authority(2, &security, &grants).authorize(7, APPROVE),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn two_independent_approvers_exclude_requester_and_account() {
        let r = request();
        assert_eq!(quorum(&r, 1, 2, 3), Ok(()));
        assert_eq!(quorum(&r, 4, 2, 3), Err(Forbidden));
        assert_eq!(quorum(&r, 1, 2, 2), Err(DuplicateApproval));
        for (a, b) in [(1, 2), (2, 1), (9, 2), (2, 9)] {
            assert_eq!(quorum(&r, 1, a, b), Err(SelfApproval));
        }
        let own = Request {
            requester: actor(9),
            ..request()
        };
        assert_eq!(quorum(&own, 9, 2, 3), Err(Forbidden));
    }

    #[test]
    fn foreign_bindings_cannot_probe_or_install_any_latch() {
        let r = request();
        let mut locked = live();
        locked.evidence.locked = true;
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                account_id: actor(8),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            let mut g = guard();
            let other = Request {
                binding: foreign,
                ..request()
            };
            let evidence = Evidence {
                binding: foreign,
                ..locked.evidence
            };
            let mut quarantine = live();
            quarantine.evidence.state = State::Quarantined;
            for snapshot in [quarantine, locked] {
                assert_eq!(rotate(&mut g, snapshot, &other, 101), Err(Forbidden));
                for approvals in [[&other, &r], [&r, &other]] {
                    assert_eq!(
                        g.attempt(snapshot, &r, approvals, 101, || Ok(())),
                        Err(Forbidden)
                    );
                }
            }
            assert_eq!(g.observe(evidence), Err(Forbidden));
            assert_eq!(g.observe(live().evidence), Ok(()));
            assert_eq!(g.observe(locked.evidence), Err(Locked));
            assert_eq!(g.observe(evidence), Err(Forbidden));
            assert_eq!(rotate(&mut g, live(), &other, 101), Err(Forbidden));
            assert_eq!(
                rotate(&mut g, Live { evidence, ..live() }, &r, 101),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn terminal_evidence_upgrades_without_clock_policy_or_authority() {
        let mut g = guard();
        let clear = live().evidence;
        let r = request();
        for (evidence, reason) in [
            (
                Evidence {
                    state: State::Disabled,
                    ..clear
                },
                Disabled,
            ),
            (
                Evidence {
                    state: State::Revoked,
                    ..clear
                },
                Revoked,
            ),
            (
                Evidence {
                    compromised: true,
                    state: State::Revoked,
                    ..clear
                },
                Compromised,
            ),
            (
                Evidence {
                    locked: true,
                    compromised: true,
                    ..clear
                },
                Locked,
            ),
            (
                Evidence {
                    immutable: true,
                    locked: true,
                    ..clear
                },
                Immutable,
            ),
            (
                Evidence {
                    legal_hold: true,
                    immutable: true,
                    ..clear
                },
                LegalHold,
            ),
        ] {
            let invalid = Live {
                evidence,
                policy: Policy { max_ttl_secs: 0 },
            };
            assert_eq!(
                g.attempt(invalid, &r, [&r, &r], i64::MAX, || Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(clear), Err(reason));
            assert_eq!(
                g.observe(Evidence {
                    state: State::Disabled,
                    ..clear
                }),
                Err(reason)
            );
        }
        assert_eq!((g.last_now, g.held_floor), (100, 60));
    }

    #[test]
    fn authority_precedes_quarantine_clock_policy_and_credential_checks() {
        let mut g = guard();
        let bad = Request {
            credential_digest: digest(0),
            ..request()
        };
        let mut snapshot = live();
        snapshot.evidence.state = State::Quarantined;
        assert_eq!(g.observe(snapshot.evidence), Ok(()));
        for (ttl, now) in [(10, 120), (0, 100), (60, i64::MAX)] {
            snapshot.policy.max_ttl_secs = ttl;
            assert_eq!(
                g.attempt(snapshot, &bad, [&bad, &bad], now, || Err(Forbidden)),
                Err(Forbidden)
            );
        }
        let r = request();
        assert_eq!(
            g.attempt(snapshot, &r, [&r, &bad], 160, || quorum(&r, 1, 2, 3)),
            Err(RequestMismatch)
        );
        assert_eq!((g.last_now, g.held_floor), (100, 60));
        assert_eq!(rotate(&mut g, snapshot, &r, 101), Err(Quarantined));
        snapshot.evidence.state = State::Ineligible;
        assert_eq!(rotate(&mut g, snapshot, &r, 101), Err(Forbidden));
        assert_eq!(rotate(&mut g, live(), &r, 102), Ok(Rotated));
    }

    #[test]
    fn invalid_time_or_policy_never_changes_the_deadline_or_clock() {
        let mut g = guard();
        let r = request();
        let mut snapshot = live();
        for ttl in [i64::MIN, 0, 61, i64::MAX] {
            snapshot.policy.max_ttl_secs = ttl;
            assert_eq!(rotate(&mut g, snapshot, &r, 161), Err(InvalidPolicy));
        }
        snapshot.policy.max_ttl_secs = 1;
        for now in [i64::MIN, -1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(rotate(&mut g, snapshot, &r, now), Err(InvalidTime));
        }
        assert_eq!((g.last_now, g.held_floor), (100, 60));
        assert_eq!(rotate(&mut g, live(), &r, 159), Ok(Rotated));
    }

    #[test]
    fn shorter_sla_survives_refusal_and_locks_at_exclusive_deadline() {
        let mut g = guard();
        let mut short = live();
        short.policy.max_ttl_secs = 10;
        let reused = Request {
            credential_digest: digest(1),
            ..request()
        };
        assert_eq!(rotate(&mut g, short, &reused, 106), Err(InvalidCredential));
        assert_eq!((g.last_now, g.held_floor), (106, 10));
        let r = request();
        assert_eq!(rotate(&mut g, live(), &r, 105), Err(InvalidTime));
        assert_eq!(rotate(&mut g, live(), &r, 110), Err(Locked));
        assert_eq!(rotate(&mut g, live(), &r, 107), Err(Locked));
        assert_eq!(
            g.observe(Evidence {
                compromised: true,
                ..live().evidence
            }),
            Err(Locked)
        );
        assert_eq!(rotate(&mut guard(), short, &r, 109), Ok(Rotated));
        assert_eq!(rotate(&mut guard(), short, &r, 111), Err(Locked));
    }

    #[test]
    fn replay_and_lock_are_local_to_the_used_generation() {
        let mut old = guard();
        let r = request();
        let next = Binding {
            generation: r.next_generation,
            ..binding()
        };
        let mut fresh = Guard::new(next, digest(2), 110, CEILING).unwrap();
        let mut snapshot = live();
        snapshot.evidence.binding = next;
        let proposal = Request {
            binding: next,
            next_generation: Generation(5),
            credential_digest: digest(3),
            ..request()
        };
        assert_eq!(rotate(&mut old, live(), &r, 101), Ok(Rotated));
        assert_eq!(rotate(&mut old, snapshot, &proposal, 110), Err(Forbidden));
        assert_eq!(rotate(&mut fresh, snapshot, &proposal, 170), Err(Locked));
        assert_eq!(rotate(&mut old, live(), &r, 171), Err(AlreadyRotated));
    }

    #[test]
    fn rotation_requires_a_fresh_digest_and_strictly_newer_generation_once() {
        let mut g = guard();
        for generation in [0, 2, 3] {
            let bad = Request {
                next_generation: Generation(generation),
                ..request()
            };
            assert_eq!(rotate(&mut g, live(), &bad, 100), Err(InvalidGeneration));
        }
        for byte in [0, 1] {
            let bad = Request {
                credential_digest: digest(byte),
                ..request()
            };
            assert_eq!(rotate(&mut g, live(), &bad, 100), Err(InvalidCredential));
        }
        let r = Request {
            next_generation: Generation(6),
            ..request()
        };
        for other in [
            request(),
            Request {
                requester: actor(4),
                next_generation: Generation(6),
                ..request()
            },
            Request {
                credential_digest: digest(3),
                next_generation: Generation(6),
                ..request()
            },
        ] {
            for approvals in [[&other, &r], [&r, &other]] {
                assert_eq!(
                    g.attempt(live(), &r, approvals, 100, || quorum(&r, 1, 2, 3)),
                    Err(RequestMismatch)
                );
            }
        }
        let audit = rotate(&mut g, live(), &r, 101).unwrap();
        assert_eq!(format!("{audit:?}"), "Rotated");
        assert_eq!(rotate(&mut g, live(), &r, 101), Err(AlreadyRotated));
        assert_eq!(rotate(&mut g, live(), &request(), 102), Err(AlreadyRotated));
    }
}
