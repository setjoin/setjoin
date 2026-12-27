//! Administrative preflight for a single read-only POP3 exception. Serialize
//! checks and observations per mailbox generation. Restore durable restrictions
//! and replay receipts or rotate the generation on state loss.
//!
//! The caller verifies mailbox reach and waiver provenance under the same lock
//! and commits consumption with audit. A successful check does not authenticate
//! a POP3 client or replace the owner and transfer checks in pop3_retr_budget_guard.
//! Use a uniform external refusal. Never log inputs.
#![forbid(unsafe_code)]

pub use crate::mailbox_quota_warning_pin_guard::{Binding, Hold, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_TIME: i64 = 253_402_300_799; // Last UTC Unix second of year 9999.
pub const MAX_WAIVER_TTL_SECS: i64 = 86_400;
pub const MAX_REPLAYS: usize = 1024;

// System column of admin-identity's private PERM_CLASSES, including shared reads.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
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

/// Negotiated mechanism. Reject unknown mechanisms at the adapter.
#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum Auth {
    Basic = 1,
    OAuthBearer = 2,
    XOAuth2 = 4,
}

pub const ALL_AUTH: u8 = Auth::Basic as u8 | Auth::OAuthBearer as u8 | Auth::XOAuth2 as u8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Command {
    Stat,
    List,
    Uidl,
    Top,
    Retr,
    Dele,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    /// A hard ban takes precedence over all waivers.
    pub pop_disabled: bool,
    /// Nonempty mask of Auth bits. Every mechanism requires TLS and a waiver.
    pub allowed_auth: u8,
    pub max_waiver_ttl_secs: i64,
    /// First excluded UTC Unix second for legacy access.
    pub grace_until: i64,
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<Self, Denial> {
        if self.binding != binding
            || self.allowed_auth == 0
            || self.allowed_auth & !ALL_AUTH != 0
            || !(1..=MAX_WAIVER_TTL_SECS).contains(&self.max_waiver_ttl_secs)
            || !(1..=MAX_TIME).contains(&self.grace_until)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        let live = live.validate(self.binding)?;
        Self {
            binding: self.binding,
            pop_disabled: self.pop_disabled || live.pop_disabled,
            allowed_auth: self.allowed_auth & live.allowed_auth,
            max_waiver_ttl_secs: self.max_waiver_ttl_secs.min(live.max_waiver_ttl_secs),
            grace_until: self.grace_until.min(live.grace_until),
        }
        .validate(self.binding)
    }
}

/// Trusted single-use approval. The issuer binds the digest to the exact
/// operation, binding and immutable validity interval `[issued_at, expires_at)`.
#[derive(Clone, Copy)]
pub struct Waiver {
    pub binding: Binding,
    pub auth: Auth,
    pub command: Command,
    pub issued_at: i64,
    pub expires_at: i64,
    pub digest: [u8; 32],
}

/// Forward known protections even on partial reads. TLS means an established
/// encrypted transport, never a client claim or an advertised STLS capability.
#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub state: Option<State>,
    pub hold: Option<Hold>,
    pub immutable: Option<bool>,
    pub locked: Option<bool>,
    pub policy: Option<Policy>,
    pub tls_established: bool,
    pub waiver: Option<Waiver>,
}

/// Resolve the actual command and mechanism on the server.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub auth: Auth,
    pub command: Command,
    pub waiver_digest: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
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
    PopDisabled,
    TlsRequired,
    DeleteForbidden,
    AuthDenied,
    InvalidWaiver,
    Expired,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    direct: bool,
    domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        let [write] = crate::USERS_CREATE;
        // Session generations must agree with each other, independently of
        // the mailbox epoch. Multiple roles can splice OU reach and grants.
        if !self.direct
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("system"))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || self.permissions.contains("users.impersonate")
            || !self.permissions.contains(write)
            || self
                .permissions
                .iter()
                .any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn authorize(user: &UserPrincipal, admin: &AdminPrincipal, tenant: i64) -> Result<(), Denial> {
    Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        domain: user.domain_id(),
        admin_scope: admin.enforced_domain_scope(),
        roles: admin.role_group_ids().len(),
        unconfined: admin.is_unconfined(),
        global: !admin.global_permissions().is_empty(),
        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
        permissions: admin.permissions(),
    }
    .require_direct_user(tenant)
}

pub struct MailboxPopAccessBanGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    used: Vec<(CtOutput<Sha256>, i64)>,
}

impl MailboxPopAccessBanGuard {
    /// Seed with the independently provisioned policy for this generation.
    pub fn new(binding: Binding, floor: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: floor.validate(binding)?,
            last_now: 0,
            used: Vec::new(),
        })
    }

    /// Clockless terminal evidence only. A stronger reason supersedes any
    /// weaker latch. A clear observation grants no access.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        let held = matches!(live.hold, Some(Hold::Litigation | Hold::Discovery));
        for (present, reason) in [
            (held, Denial::LegalHold),
            (live.immutable == Some(true), Denial::Immutable),
            (live.locked == Some(true), Denial::Locked),
            (live.state == Some(State::Compromised), Denial::Compromised),
            (live.state == Some(State::Revoked), Denial::Revoked),
            (live.state == Some(State::Disabled), Denial::Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Use fresh sealed principals and trusted UTC Unix seconds on every
    /// attempt. Success consumes only the matching waiver until expiry.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| authorize(user, admin, tenant))
    }

    fn check(
        &mut self,
        live: &Snapshot,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        // Commit valid restrictions even on denied attempts. Advance time
        // with eviction so clock rollback cannot resurrect a spent waiver.
        self.held_floor = floor;
        self.last_now = now;
        self.used.retain(|(_, end)| *end > now);

        if live.state == Some(State::Quarantined) {
            return Err(Denial::Quarantined);
        }
        if live.state != Some(State::Active)
            || live.hold != Some(Hold::None)
            || live.immutable != Some(false)
            || live.locked != Some(false)
        {
            return Err(Denial::Unavailable);
        }
        if floor.pop_disabled {
            return Err(Denial::PopDisabled);
        }
        if !live.tls_established {
            return Err(Denial::TlsRequired);
        }
        if request.command == Command::Dele {
            return Err(Denial::DeleteForbidden);
        }
        if floor.allowed_auth & request.auth as u8 == 0 {
            return Err(Denial::AuthDenied);
        }
        if now >= floor.grace_until {
            return Err(Denial::Expired);
        }
        let waiver = live.waiver.ok_or(Denial::InvalidWaiver)?;
        let key = waiver.verify(request, now, floor.max_waiver_ttl_secs)?;
        let mut replay = false;
        for (spent, _) in &self.used {
            replay |= *spent == key;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.used.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.used.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.used.push((key, waiver.expires_at));
        Ok(())
    }
}

impl Waiver {
    fn verify(self, request: Request, now: i64, max_ttl: i64) -> Result<CtOutput<Sha256>, Denial> {
        let presented = request.waiver_digest.ok_or(Denial::InvalidWaiver)?;
        let key = CtOutput::<Sha256>::new(self.digest.into());
        if self.binding != request.binding
            || self.auth != request.auth
            || self.command != request.command
            || !(0..=now).contains(&self.issued_at)
            || self.expires_at > MAX_TIME
            || self
                .expires_at
                .checked_sub(self.issued_at)
                .is_none_or(|ttl| !(1..=max_ttl).contains(&ttl))
            || key == CtOutput::new([0; 32].into())
            || key != CtOutput::new(presented.into())
        {
            return Err(Denial::InvalidWaiver);
        }
        if now >= self.expires_at {
            return Err(Denial::Expired);
        }
        Ok(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::MailboxId;
    use Denial::*;

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            mailbox_id: MailboxId::new(11).unwrap(),
            generation: Generation(3),
        }
    }

    fn policy() -> Policy {
        Policy {
            binding: binding(),
            pop_disabled: false,
            allowed_auth: ALL_AUTH,
            max_waiver_ttl_secs: 60,
            grace_until: 100,
        }
    }

    fn guard() -> MailboxPopAccessBanGuard {
        MailboxPopAccessBanGuard::new(binding(), policy()).unwrap()
    }

    fn waiver(key: u8) -> Waiver {
        Waiver {
            binding: binding(),
            auth: Auth::OAuthBearer,
            command: Command::Retr,
            issued_at: 0,
            expires_at: 60,
            digest: [key; 32],
        }
    }

    fn live(key: u8) -> Snapshot {
        Snapshot {
            binding: binding(),
            state: Some(State::Active),
            hold: Some(Hold::None),
            immutable: Some(false),
            locked: Some(false),
            policy: Some(policy()),
            tls_established: true,
            waiver: Some(waiver(key)),
        }
    }

    fn request(key: u8) -> Request {
        Request {
            binding: binding(),
            auth: Auth::OAuthBearer,
            command: Command::Retr,
            waiver_digest: Some([key; 32]),
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, binding().tenant_id);
        Ok(())
    }

    #[test]
    fn both_bindings_precede_observation_and_disclosure() {
        for tenant_id in [-1, 0] {
            let bad = Binding {
                tenant_id,
                ..binding()
            };
            assert!(matches!(
                MailboxPopAccessBanGuard::new(bad, policy()),
                Err(Forbidden)
            ));
        }
        let zero = Binding {
            generation: Generation(0),
            ..binding()
        };
        assert!(matches!(
            MailboxPopAccessBanGuard::new(zero, policy()),
            Err(Forbidden)
        ));

        for foreign in [
            zero,
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                mailbox_id: MailboxId::new(12).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(4),
                ..binding()
            },
        ] {
            let mut g = guard();
            let held = Snapshot {
                hold: Some(Hold::Discovery),
                ..live(1)
            };
            let wrong = Snapshot {
                binding: foreign,
                ..held
            };
            let other = Request {
                binding: foreign,
                ..request(1)
            };
            let quarantine = Snapshot {
                state: Some(State::Quarantined),
                ..live(1)
            };
            for expected in [Ok(()), Err(LegalHold)] {
                for (snapshot, attempt) in [(held, other), (quarantine, other), (wrong, request(1))]
                {
                    assert_eq!(
                        g.check(&snapshot, attempt, 1, |_| unreachable!()),
                        Err(Forbidden)
                    );
                }
                assert_eq!(g.observe(&wrong), Err(Forbidden));
                assert_eq!(g.observe(&live(1)), expected);
                assert_eq!(g.observe(&held), Err(LegalHold));
            }
        }
    }

    #[test]
    fn clockless_observations_only_strengthen_even_on_partial_reads() {
        let mut g = guard();
        let mut evidence = Snapshot {
            state: Some(State::Disabled),
            policy: None,
            hold: None,
            immutable: None,
            locked: None,
            waiver: None,
            ..live(1)
        };
        for reason in [Disabled, Revoked, Compromised, Locked, Immutable, LegalHold] {
            match reason {
                Disabled => {}
                Revoked => evidence.state = Some(State::Revoked),
                Compromised => evidence.state = Some(State::Compromised),
                Locked => evidence.locked = Some(true),
                Immutable => evidence.immutable = Some(true),
                LegalHold => {
                    evidence.state = Some(State::Revoked);
                    evidence.hold = Some(Hold::Litigation);
                }
                _ => unreachable!(),
            }
            assert_eq!(
                g.check(&evidence, request(1), i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(&live(1)), Err(reason));
        }
        assert_eq!(guard().observe(&evidence), Err(LegalHold));
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn authorize_before_quarantine_missing_evidence_policy_and_time() {
        let mut g = guard();
        let quarantine = Snapshot {
            state: Some(State::Quarantined),
            ..live(1)
        };
        for snapshot in [
            quarantine,
            Snapshot {
                policy: None,
                ..live(1)
            },
            live(1),
        ] {
            assert_eq!(
                g.check(&snapshot, request(1), -1, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(g.observe(&quarantine), Ok(()));
        assert_eq!(g.check(&quarantine, request(1), 1, allow), Err(Quarantined));
        for incomplete in [
            Snapshot {
                state: None,
                ..live(1)
            },
            Snapshot {
                hold: None,
                ..live(1)
            },
            Snapshot {
                immutable: None,
                ..live(1)
            },
            Snapshot {
                locked: None,
                ..live(1)
            },
        ] {
            assert_eq!(g.check(&incomplete, request(1), 1, allow), Err(Unavailable));
        }
        assert_eq!(g.check(&live(1), request(1), 1, allow), Ok(()));
    }

    #[test]
    fn quarantine_cannot_hide_a_valid_tightening_or_advance_an_unauthorized_clock() {
        let mut g = guard();
        let snapshot = Snapshot {
            state: Some(State::Quarantined),
            policy: Some(Policy {
                grace_until: 5,
                ..policy()
            }),
            ..live(1)
        };
        assert_eq!(
            g.check(&snapshot, request(1), 6, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert!(g.held_floor == policy());
        assert_eq!(g.check(&snapshot, request(1), 4, allow), Err(Quarantined));
        assert_eq!(g.check(&live(1), request(1), 4, allow), Ok(()));
        assert_eq!(g.check(&live(2), request(2), 5, allow), Err(Expired));
    }

    #[test]
    fn no_waiver_can_enable_plaintext_or_dele() {
        for auth in [Auth::Basic, Auth::OAuthBearer, Auth::XOAuth2] {
            let mut g = guard();
            let mut attempt = Request { auth, ..request(1) };
            let mut snapshot = Snapshot {
                tls_established: false,
                waiver: Some(Waiver { auth, ..waiver(1) }),
                ..live(1)
            };
            assert_eq!(g.check(&snapshot, attempt, 0, allow), Err(TlsRequired));
            snapshot.tls_established = true;
            attempt.command = Command::Dele;
            snapshot.waiver = Some(Waiver {
                auth,
                command: Command::Dele,
                ..waiver(1)
            });
            assert_eq!(g.check(&snapshot, attempt, 0, allow), Err(DeleteForbidden));
            assert!(g.used.is_empty());
            assert_eq!(g.check(&live(1), request(1), 0, allow), Ok(()));
        }
    }

    #[test]
    fn waiver_must_match_and_be_nonzero_current_and_bounded() {
        let mut g = guard();
        let foreign = Binding {
            generation: Generation(4),
            ..binding()
        };
        for proof in [
            None,
            Some(waiver(0)),
            Some(waiver(2)),
            Some(Waiver {
                binding: foreign,
                ..waiver(1)
            }),
            Some(Waiver {
                command: Command::Top,
                ..waiver(1)
            }),
            Some(Waiver {
                auth: Auth::Basic,
                ..waiver(1)
            }),
            Some(Waiver {
                issued_at: -1,
                ..waiver(1)
            }),
            Some(Waiver {
                issued_at: 11,
                ..waiver(1)
            }),
            Some(Waiver {
                issued_at: 10,
                expires_at: 10,
                ..waiver(1)
            }),
            Some(Waiver {
                expires_at: 61,
                ..waiver(1)
            }),
            Some(Waiver {
                expires_at: i64::MIN,
                ..waiver(1)
            }),
            Some(Waiver {
                expires_at: i64::MAX,
                ..waiver(1)
            }),
        ] {
            let snapshot = Snapshot {
                waiver: proof,
                ..live(1)
            };
            assert_eq!(
                g.check(&snapshot, request(1), 10, allow),
                Err(InvalidWaiver)
            );
        }
        for waiver_digest in [None, Some([0; 32]), Some([2; 32])] {
            let attempt = Request {
                waiver_digest,
                ..request(1)
            };
            assert_eq!(g.check(&live(1), attempt, 10, allow), Err(InvalidWaiver));
        }
        assert_eq!(g.check(&live(0), request(0), 10, allow), Err(InvalidWaiver));
        assert!(g.used.is_empty());
        assert_eq!(g.check(&live(1), request(1), 59, allow), Ok(()));
        assert_eq!(g.check(&live(2), request(2), 60, allow), Err(Expired));
        assert_eq!(g.check(&live(2), request(2), 59, allow), Err(InvalidTime));
    }

    #[test]
    fn stale_looser_policy_cannot_undo_any_restriction_even_after_denial() {
        let mut g = guard();
        let tight = Policy {
            allowed_auth: Auth::Basic as u8,
            max_waiver_ttl_secs: 20,
            grace_until: 15,
            ..policy()
        };
        let snapshot = Snapshot {
            policy: Some(tight),
            ..live(1)
        };
        assert_eq!(g.check(&snapshot, request(1), 0, allow), Err(AuthDenied));
        assert_eq!(g.check(&live(1), request(1), 1, allow), Err(AuthDenied));

        let basic = |key| Request {
            auth: Auth::Basic,
            ..request(key)
        };
        let proof = |key, end| Snapshot {
            waiver: Some(Waiver {
                auth: Auth::Basic,
                expires_at: end,
                ..waiver(key)
            }),
            ..live(key)
        };
        assert_eq!(
            g.check(&proof(1, 21), basic(1), 1, allow),
            Err(InvalidWaiver)
        );
        assert_eq!(g.check(&proof(1, 20), basic(1), 14, allow), Ok(()));
        assert_eq!(g.check(&proof(2, 20), basic(2), 15, allow), Err(Expired));
        assert_eq!(
            g.check(&proof(2, 20), basic(2), 14, allow),
            Err(InvalidTime)
        );
        assert!(g.held_floor == tight);

        let mut banned = guard();
        let ban = Snapshot {
            policy: Some(Policy {
                pop_disabled: true,
                ..policy()
            }),
            ..live(1)
        };
        assert_eq!(banned.check(&ban, request(1), 0, allow), Err(PopDisabled));
        assert_eq!(
            banned.check(&live(1), request(1), 0, allow),
            Err(PopDisabled)
        );
    }

    #[test]
    fn disjoint_valid_policy_cannot_mutate_floor_clock_or_receipts() {
        let mut g = guard();
        let first = Policy {
            allowed_auth: Auth::OAuthBearer as u8,
            ..policy()
        };
        let snapshot = Snapshot {
            policy: Some(first),
            ..live(1)
        };
        assert_eq!(g.check(&snapshot, request(1), 1, allow), Ok(()));
        let disjoint = Policy {
            pop_disabled: true,
            allowed_auth: Auth::Basic as u8,
            max_waiver_ttl_secs: 1,
            grace_until: 2,
            ..policy()
        };
        assert!(disjoint.validate(binding()).is_ok());
        let bad = Snapshot {
            policy: Some(disjoint),
            ..live(2)
        };
        assert_eq!(g.check(&bad, request(2), 70, allow), Err(InvalidPolicy));
        assert!(g.held_floor == first);
        assert_eq!(g.last_now, 1);
        assert_eq!(g.check(&live(1), request(1), 1, allow), Err(Replay));
        assert_eq!(g.check(&live(2), request(2), 1, allow), Ok(()));
    }

    #[test]
    fn malformed_limits_and_clocks_do_not_poison_state() {
        let mut g = guard();
        assert_eq!(g.check(&live(1), request(1), 10, allow), Ok(()));
        let tight = Policy {
            pop_disabled: true,
            ..policy()
        };
        for now in [i64::MIN, -1, 9, MAX_TIME + 1, i64::MAX] {
            let snapshot = Snapshot {
                policy: Some(tight),
                ..live(2)
            };
            assert_eq!(g.check(&snapshot, request(2), now, allow), Err(InvalidTime));
        }
        let foreign = Binding {
            tenant_id: 8,
            ..binding()
        };
        for invalid in [
            None,
            Some(Policy {
                binding: foreign,
                ..tight
            }),
            Some(Policy {
                allowed_auth: 0,
                ..tight
            }),
            Some(Policy {
                allowed_auth: ALL_AUTH | 8,
                ..tight
            }),
            Some(Policy {
                max_waiver_ttl_secs: 0,
                ..tight
            }),
            Some(Policy {
                max_waiver_ttl_secs: MAX_WAIVER_TTL_SECS + 1,
                ..tight
            }),
            Some(Policy {
                grace_until: 0,
                ..tight
            }),
            Some(Policy {
                grace_until: i64::MAX,
                ..tight
            }),
        ] {
            let snapshot = Snapshot {
                policy: invalid,
                ..live(2)
            };
            assert_eq!(
                g.check(&snapshot, request(2), MAX_TIME, allow),
                Err(InvalidPolicy)
            );
        }
        assert!(g.held_floor == policy());
        assert_eq!(g.last_now, 10);
        assert_eq!(g.check(&live(1), request(1), 10, allow), Err(Replay));
        assert_eq!(g.check(&live(2), request(2), 10, allow), Ok(()));
    }

    #[test]
    fn replay_is_per_digest_and_reclaims_only_expired_slots() {
        let mut g = guard();
        let early = Snapshot {
            waiver: Some(Waiver {
                expires_at: 5,
                ..waiver(1)
            }),
            ..live(1)
        };
        assert_eq!(g.check(&early, request(1), 0, allow), Ok(()));
        assert_eq!(g.check(&live(2), request(2), 0, allow), Ok(()));
        assert_eq!(g.check(&early, request(1), 4, allow), Err(Replay));
        g.used
            .resize_with(MAX_REPLAYS, || (CtOutput::new([4; 32].into()), 60));
        assert_eq!(g.check(&live(3), request(3), 4, allow), Err(Capacity));
        assert_eq!(g.check(&live(3), request(3), 5, allow), Ok(()));
        assert_eq!(g.used.len(), MAX_REPLAYS);
        assert_eq!(g.check(&live(2), request(2), 5, allow), Err(Replay));
        assert_eq!(g.check(&early, request(1), 4, allow), Err(InvalidTime));
        assert_eq!(g.check(&early, request(1), 5, allow), Err(Expired));
    }

    #[test]
    fn only_a_direct_single_role_tenant_writer_qualifies() {
        let set = |keys: &[&str]| {
            keys.iter()
                .map(|key| key.to_string())
                .collect::<BTreeSet<_>>()
        };
        let actor = ActorId::new(17).unwrap();
        let tenant = binding().tenant_id;
        let session = (actor, Generation(9));
        assert_ne!(session.1, binding().generation);
        let classes = set(&["system"]);
        let valid = Access {
            user: session,
            admin: session,
            direct: true,
            domain: Some(tenant),
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &set(&["users.create"]),
        };
        assert_eq!(valid.require_direct_user(tenant), Ok(()));
        let full = Access {
            permissions: &set(SYSTEM_PERMISSIONS),
            ..valid
        };
        assert_eq!(full.require_direct_user(tenant), Ok(()));
        let zero = (actor, Generation(0));
        for bad in [
            Access {
                direct: false,
                ..valid
            },
            Access {
                user: zero,
                admin: zero,
                ..valid
            },
            Access {
                admin: (actor, Generation(3)),
                ..valid
            },
            Access {
                admin: (ActorId::new(18).unwrap(), session.1),
                ..valid
            },
            Access {
                domain: None,
                ..valid
            },
            Access {
                domain: Some(8),
                ..valid
            },
            Access {
                admin_scope: None,
                ..valid
            },
            Access {
                admin_scope: Some(8),
                ..valid
            },
            Access { roles: 0, ..valid },
            Access { roles: 2, ..valid },
            Access {
                unconfined: false,
                ..valid
            },
            Access {
                global: true,
                ..valid
            },
            Access {
                classes: None,
                ..valid
            },
            Access {
                classes: Some(&set(&["security"])),
                ..valid
            },
            Access {
                classes: Some(&set(&["system", "audit"])),
                ..valid
            },
            Access {
                permissions: &set(&["users.read"]),
                ..valid
            },
        ] {
            assert_eq!(bad.require_direct_user(tenant), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "mail.security",
            "users.create.extra",
            "*",
        ] {
            let bad = Access {
                permissions: &set(&["users.create", extra]),
                ..valid
            };
            assert_eq!(bad.require_direct_user(tenant), Err(Forbidden));
        }
        for c in [
            '\u{c}', '\u{a0}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}',
        ]
        .into_iter()
        .chain('\u{fe00}'..='\u{fe0f}')
        .chain('\u{e0100}'..='\u{e01ef}')
        {
            let bad = Access {
                permissions: &set(&["users.create", &format!("users.read{c}")]),
                ..valid
            };
            assert_eq!(bad.require_direct_user(tenant), Err(Forbidden));
        }
    }

    #[test]
    fn system_permissions_match_the_issuer_exactly() {
        let source = include_str!("../../admin-identity/src/roles.rs");
        let (_, rows) = source.split_once("const PERM_CLASSES:").unwrap();
        let (rows, _) = rows.split_once("];").unwrap();
        let catalog: BTreeSet<_> = rows
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|c| c == "system"))
            .map(|(name, _)| name.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(catalog, SYSTEM_PERMISSIONS.iter().copied().collect());
        assert_eq!(catalog.len(), SYSTEM_PERMISSIONS.len());
    }
}
