//! Serialize administrative risk decisions and lifecycle events through one
//! guard per tenant policy generation. Only Ok(()) from evaluate admits use.
//! The host verifies session ownership, risk and ceremony evidence, commits
//! revocations and audit, and restores the floor and unexpired history after
//! restart or invalidates outstanding sessions. Never log input snapshots.
#![forbid(unsafe_code)]

pub use crate::location_named_range_guard::Binding;
pub use crate::risk_signin_stepup_guard::RiskTier;
use crate::session_lifetime_cap_guard::MAX_ABSOLUTE_SECS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_authz::session_step_up_guard::MAX_AGE_SECS;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
pub const MAX_SESSIONS: usize = 4096;

/// Each level also requires the corresponding verified ceremony.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Acr {
    Aal1 = 1,
    Aal2 = 2,
    Aal3 = 4,
}

pub const ALL_ACRS: u8 = Acr::Aal1 as u8 | Acr::Aal2 as u8 | Acr::Aal3 as u8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    /// Inclusive upper bounds. May only tighten the shared CA risk bands.
    pub low_max: u8,
    pub medium_max: u8,
    pub high_max: u8,
    pub min_acr: Acr,
    /// Bitwise union of Acr values.
    pub allowed_acrs: u8,
    pub max_signal_age_secs: i64,
    pub max_auth_age_secs: i64,
    pub revoke_high: bool,
}

impl Policy {
    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding
            || self.low_max > 20
            || self.medium_max > 50
            || self.high_max > 80
            || self.low_max >= self.medium_max
            || self.medium_max >= self.high_max
            || self.allowed_acrs & !ALL_ACRS != 0
            || self.target(self.min_acr).is_none()
            || !(1..=MAX_AGE_SECS).contains(&self.max_signal_age_secs)
            || !(1..=MAX_AGE_SECS).contains(&self.max_auth_age_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Self {
        Self {
            binding: self.binding,
            low_max: self.low_max.min(live.low_max),
            medium_max: self.medium_max.min(live.medium_max),
            high_max: self.high_max.min(live.high_max),
            min_acr: self.min_acr.max(live.min_acr),
            allowed_acrs: self.allowed_acrs & live.allowed_acrs,
            max_signal_age_secs: self.max_signal_age_secs.min(live.max_signal_age_secs),
            max_auth_age_secs: self.max_auth_age_secs.min(live.max_auth_age_secs),
            revoke_high: self.revoke_high || live.revoke_high,
        }
    }

    fn target(self, minimum: Acr) -> Option<Acr> {
        [Acr::Aal1, Acr::Aal2, Acr::Aal3]
            .into_iter()
            .find(|&acr| acr >= minimum.max(self.min_acr) && self.allowed_acrs & acr as u8 != 0)
    }

    fn tier(self, score: f64) -> RiskTier {
        if score <= f64::from(self.low_max) {
            RiskTier::Low
        } else if score <= f64::from(self.medium_max) {
            RiskTier::Medium
        } else if score <= f64::from(self.high_max) {
            RiskTier::High
        } else {
            RiskTier::Critical
        }
    }

    fn required(self, peak: f64) -> Result<Acr, Denial> {
        let minimum = match self.tier(peak) {
            RiskTier::Low => Acr::Aal1,
            RiskTier::Medium => Acr::Aal2,
            RiskTier::High if !self.revoke_high => Acr::Aal3,
            RiskTier::High | RiskTier::Critical => return Err(Denial::RevokeSession),
        };
        self.target(minimum).ok_or(Denial::RevokeSession)
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Quarantined,
}

/// Independent authoritative stops for this policy generation. Deliver even
/// during a policy outage. Risk-driven revocation affects one session only.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub state: State,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub enum Mfa {
    None,
    MultiFactor,
    /// Issuer-verified phishing-resistant MFA, hardware-backed for AAL3.
    PhishingResistant,
}

/// Verified issuer record for this session. Never infer MFA from ACR alone.
#[derive(Clone, Copy)]
pub struct Proof {
    pub session_sha256: [u8; 32],
    pub auth_time: i64,
    pub acr: Acr,
    pub mfa: Mfa,
}

/// Trusted session authority and risk feed. Bind the digest to tenant, owner
/// and a never-reused session ID. Expiry is absolute and immutable. Each
/// evaluation needs a fresh, increasing per-session sample sequence.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub session_sha256: [u8; 32],
    pub expires_at: i64,
    pub sequence: u64,
    pub sampled_at: i64,
    pub score: f64,
    pub proof: Option<Proof>,
}

/// Internal codes only. Give callers a uniform refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    InvalidEvidence,
    Replay,
    Capacity,
    StepUp(Acr),
    /// Immediately revoke this session durably, including on retry.
    RevokeSession,
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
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

struct Authority<'a> {
    user: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Authority<'a> {
    fn from_principals(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
            global: !admin.global_permissions().is_empty(),
            classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
            permissions: admin.permissions(),
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct
            || self.domain != Some(tenant)
            || self.user.1 == Generation(0)
            || self.user != self.admin
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        let [write] = crate::POLICY_WRITE;
        // Require the same tenant role to provide reach and policy write.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains(write)
            || self.permissions.contains("users.impersonate")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn digest(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let value = CtOutput::<Sha256>::new(bytes.into());
    if value == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidEvidence);
    }
    Ok(value)
}

fn fresh(at: i64, now: i64, limit: i64) -> bool {
    (0..=now).contains(&at) && now.checked_sub(at).is_some_and(|age| age < limit)
}

struct Session {
    key: CtOutput<Sha256>,
    expires_at: i64,
    sequence: u64,
    sampled_at: i64,
    // Reclassify the peak under tightened thresholds on every use. Once
    // required() returns RevokeSession, no later policy or sample can undo it.
    peak: f64,
}

pub struct CaSessionRiskStepUpGuard {
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
    sessions: Vec<Session>,
}

impl CaSessionRiskStepUpGuard {
    /// Pin the independently approved maximum reach of this generation.
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.policy_id <= 0
            || binding.generation == Generation(0)
            || binding != ceiling.binding
        {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(binding)?;
        Ok(Self {
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
            sessions: Vec::new(),
        })
    }

    /// Clockless lifecycle delivery. Success grants no access and discloses
    /// no quarantine. A stronger stop supersedes any weaker retained reason.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        use Denial::*;
        for (present, reason) in [
            (live.legal_hold, LegalHold),
            (live.immutable, Immutable),
            (live.locked, Locked),
            (live.compromised, Compromised),
            (live.revoked, Revoked),
            (live.disabled, Disabled),
        ] {
            if present || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Supply both sealed principals from the same administrative request.
    /// Use trusted Unix seconds. A step-up requires a new risk observation.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            Authority::from_principals(user, admin).authorize(tenant)
        })
    }

    fn check(
        &mut self,
        live: Live,
        request: Request,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.ceiling.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(request.binding.tenant_id)?;
        match live.state {
            State::Quarantined => return Err(Denial::Quarantined),
            State::Unknown => return Err(Denial::Forbidden),
            State::Active => {}
        }

        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(request.binding)?;
        if self.ceiling.tighten(policy) != policy {
            return Err(Denial::InvalidPolicy);
        }
        let floor = self.held_floor.tighten(policy);
        // Even valid snapshots may have disjoint sets or no common level
        // above the stronger minimum. Reject before changing any history.
        floor.validate(request.binding)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        self.held_floor = floor;
        self.last_now = now;
        self.sessions.retain(|s| s.expires_at > now);

        let key = digest(request.session_sha256)?;
        let required = self.record(&key, &request, now)?;
        let proof = request.proof.ok_or(Denial::StepUp(required))?;
        if digest(proof.session_sha256)? != key {
            return Err(Denial::BindingMismatch);
        }
        let verified = matches!(
            (proof.acr, proof.mfa),
            (Acr::Aal1, Mfa::None)
                | (Acr::Aal2, Mfa::MultiFactor | Mfa::PhishingResistant)
                | (Acr::Aal3, Mfa::PhishingResistant)
        );
        if !verified
            || proof.acr < required
            || floor.allowed_acrs & proof.acr as u8 == 0
            || !fresh(proof.auth_time, now, floor.max_auth_age_secs)
        {
            return Err(Denial::StepUp(required));
        }
        Ok(())
    }

    fn record(
        &mut self,
        key: &CtOutput<Sha256>,
        request: &Request,
        now: i64,
    ) -> Result<Acr, Denial> {
        let floor = self.held_floor;
        let previous = self.sessions.iter_mut().find(|s| &s.key == key);
        if let Some(old) = &previous {
            floor.required(old.peak)?;
            if request.sequence <= old.sequence
                || request.sampled_at < old.sampled_at
                || request.expires_at != old.expires_at
            {
                return Err(Denial::Replay);
            }
        }
        if request.sequence == 0
            || !request.score.is_finite()
            || request.score.is_sign_negative()
            || request.score > 100.0
            || !fresh(request.sampled_at, now, floor.max_signal_age_secs)
            || request.expires_at <= now
            || request.expires_at > MAX_UNIX_SECONDS
            || request
                .expires_at
                .checked_sub(request.sampled_at)
                .is_none_or(|ttl| ttl > MAX_ABSOLUTE_SECS)
        {
            return Err(Denial::InvalidEvidence);
        }
        // Consume valid evidence even when the ceremony fails or is absent.
        if let Some(old) = previous {
            old.sequence = request.sequence;
            old.sampled_at = request.sampled_at;
            old.peak = old.peak.max(request.score);
            return floor.required(old.peak);
        }
        let required = floor.required(request.score);
        if self.sessions.len() >= MAX_SESSIONS || self.sessions.try_reserve(1).is_err() {
            // Never mask a mandatory revocation with a capacity error. The
            // host must persist it even when we cannot retain another key.
            required?;
            if floor.tier(request.score) == RiskTier::High {
                return Err(Denial::RevokeSession);
            }
            return Err(Denial::Capacity);
        }
        self.sessions.push(Session {
            key: key.clone(),
            expires_at: request.expires_at,
            sequence: request.sequence,
            sampled_at: request.sampled_at,
            peak: request.score,
        });
        required
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Acr::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 9,
        generation: Generation(4),
    };
    const CEILING: Policy = Policy {
        binding: BINDING,
        low_max: 20,
        medium_max: 50,
        high_max: 80,
        min_acr: Aal1,
        allowed_acrs: ALL_ACRS,
        max_signal_age_secs: 60,
        max_auth_age_secs: 120,
        revoke_high: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        legal_hold: false,
        immutable: false,
        locked: false,
        compromised: false,
        revoked: false,
        disabled: false,
        state: State::Active,
        policy: Some(CEILING),
    };

    fn guard() -> CaSessionRiskStepUpGuard {
        CaSessionRiskStepUpGuard::new(BINDING, CEILING).unwrap()
    }

    fn live(policy: Policy) -> Live {
        Live {
            policy: Some(policy),
            ..LIVE
        }
    }

    fn request(key: u8, sequence: u64, score: f64, acr: Acr) -> Request {
        Request {
            binding: BINDING,
            session_sha256: [key; 32],
            expires_at: 200,
            sequence,
            sampled_at: 100,
            score,
            proof: Some(Proof {
                session_sha256: [key; 32],
                auth_time: 100,
                acr,
                mfa: match acr {
                    Aal1 => Mfa::None,
                    Aal2 => Mfa::MultiFactor,
                    Aal3 => Mfa::PhishingResistant,
                },
            }),
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    fn deny(_: i64) -> Result<(), Denial> {
        Err(Forbidden)
    }

    #[test]
    fn invalid_and_foreign_bindings_never_set_or_disclose_stops() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                policy_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let ceiling = Policy { binding, ..CEILING };
            assert!(matches!(
                CaSessionRiskStepUpGuard::new(binding, ceiling),
                Err(BindingMismatch)
            ));
        }
        let stop = Live {
            compromised: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                policy_id: 10,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request {
                binding,
                ..request(1, 1, 0.0, Aal1)
            };
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(g.check(quarantine, foreign, 0, allow), Err(BindingMismatch));
            assert_eq!(g.check(stop, foreign, 0, deny), Err(BindingMismatch));
            assert_eq!(g.observe(Live { binding, ..stop }), Err(BindingMismatch));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(g.observe(stop), Err(Compromised));
            assert_eq!(g.check(LIVE, foreign, 0, allow), Err(BindingMismatch));
            assert_eq!(g.observe(Live { binding, ..LIVE }), Err(BindingMismatch));
        }
    }

    #[test]
    fn terminal_priority_is_clockless_and_only_upgrades() {
        let mut g = guard();
        let req = request(0, 0, f64::NAN, Aal1);
        let base = Live {
            policy: None,
            state: State::Quarantined,
            ..LIVE
        };
        for (event, reason) in [
            (
                Live {
                    disabled: true,
                    ..base
                },
                Disabled,
            ),
            (
                Live {
                    revoked: true,
                    ..base
                },
                Revoked,
            ),
            (
                Live {
                    compromised: true,
                    revoked: true,
                    ..base
                },
                Compromised,
            ),
            (
                Live {
                    locked: true,
                    ..base
                },
                Locked,
            ),
            (
                Live {
                    immutable: true,
                    ..base
                },
                Immutable,
            ),
            (
                Live {
                    legal_hold: true,
                    ..base
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.check(event, req, i64::MAX, deny), Err(reason));
            assert_eq!(
                g.observe(Live {
                    disabled: true,
                    ..LIVE
                }),
                Err(reason)
            );
            assert_eq!(g.check(LIVE, req, -1, allow), Err(reason));
        }
        assert_eq!(g.last_now, 0);
        assert!(g.sessions.is_empty());
    }

    #[test]
    fn authorization_precedes_transient_state_clock_policy_and_evidence() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            policy: None,
            ..LIVE
        };
        let req = request(0, 0, -0.0, Aal1);
        assert_eq!(g.observe(quarantine), Ok(()));
        for snapshot in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            LIVE,
        ] {
            assert_eq!(g.check(snapshot, req, i64::MAX, deny), Err(Forbidden));
            assert_eq!(g.check(snapshot, req, 100, deny), Err(Forbidden));
        }
        assert_eq!(g.check(quarantine, req, -1, allow), Err(Quarantined));
        assert_eq!(
            g.check(
                Live {
                    state: State::Unknown,
                    ..LIVE
                },
                req,
                100,
                allow
            ),
            Err(Forbidden)
        );
        assert_eq!(g.last_now, 0);
        assert_eq!(g.check(LIVE, request(1, 1, 0.0, Aal1), 100, allow), Ok(()));
    }

    #[test]
    fn security_permissions_match_the_complete_canonical_column() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn only_one_direct_tenant_security_role_can_authorize() {
        let tenant = BINDING.tenant_id;
        let classes = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let all = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let actor = (ActorId::new(1).unwrap(), Generation(8));
        let auth = || Authority {
            user: actor,
            domain: Some(tenant),
            direct: true,
            admin: actor,
            admin_scope: Some(tenant),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(&classes),
            permissions: &all,
        };
        assert_eq!(auth().authorize(tenant), Ok(()));
        let write = BTreeSet::from(["access.policy_write".into()]);
        assert_eq!(
            Authority {
                permissions: &write,
                ..auth()
            }
            .authorize(tenant),
            Ok(())
        );
        let zero = (actor.0, Generation(0));
        for invalid in [
            Authority {
                user: zero,
                admin: zero,
                ..auth()
            },
            Authority {
                admin: (actor.0, Generation(9)),
                ..auth()
            },
            Authority {
                admin: (ActorId::new(2).unwrap(), actor.1),
                ..auth()
            },
            Authority {
                direct: false,
                ..auth()
            },
            Authority {
                domain: None,
                ..auth()
            },
            Authority {
                domain: Some(8),
                ..auth()
            },
            Authority {
                admin_scope: None,
                ..auth()
            },
            Authority {
                admin_scope: Some(8),
                ..auth()
            },
            Authority { roles: 0, ..auth() },
            Authority { roles: 2, ..auth() },
            Authority {
                unconfined: false,
                ..auth()
            },
            Authority {
                global: true,
                ..auth()
            },
            Authority {
                classes: None,
                ..auth()
            },
            Authority {
                classes: Some(&mixed),
                ..auth()
            },
            Authority {
                permissions: &classes,
                ..auth()
            },
        ] {
            assert_eq!(invalid.authorize(tenant), Err(Forbidden));
        }
        for extra in [
            "users.impersonate",
            "audit.read",
            "access.policy_write\u{c}",
            "access.policy_write\u{a0}",
            "access.policy_write\u{115f}",
            "access.policy_write\u{1160}",
            "access.policy_write\u{3164}",
            "access.policy_write\u{ffa0}",
            "access.policy_write\u{fe00}",
            "access.policy_write\u{fe0f}",
            "access.policy_write\u{e0100}",
            "access.policy_write\u{e01ef}",
            "unknown",
        ] {
            let permissions = BTreeSet::from(["access.policy_write".into(), extra.into()]);
            assert_eq!(
                Authority {
                    permissions: &permissions,
                    ..auth()
                }
                .authorize(tenant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn fractional_boundaries_strictly_raise_assurance_then_revoke() {
        for (score, minimum) in [
            (0.0, Aal1),
            (20.0, Aal1),
            (20.0_f64.next_up(), Aal2),
            (50.0, Aal2),
            (50.0_f64.next_up(), Aal3),
            (80.0, Aal3),
        ] {
            for acr in [Aal1, Aal2, Aal3] {
                let expected = if acr < minimum {
                    Err(StepUp(minimum))
                } else {
                    Ok(())
                };
                assert_eq!(
                    guard().check(LIVE, request(1, 1, score, acr), 100, allow),
                    expected
                );
            }
        }
        for score in [80.0_f64.next_up(), 100.0] {
            let mut g = guard();
            let critical = request(1, 1, score, Aal3);
            assert_eq!(g.check(LIVE, critical, 100, allow), Err(RevokeSession));
            assert_eq!(g.check(LIVE, critical, 100, allow), Err(RevokeSession));
            assert_eq!(
                g.check(LIVE, request(1, 2, 0.0, Aal3), 100, allow),
                Err(RevokeSession)
            );
            assert_eq!(g.check(LIVE, request(2, 1, 0.0, Aal1), 100, allow), Ok(()));
        }
    }

    #[test]
    fn claims_alone_never_satisfy_mfa_and_challenges_hold_the_peak() {
        let mut g = guard();
        let high = request(1, 1, 60.0, Aal3);
        let proof = high.proof.unwrap();
        let weak = |mfa| Some(Proof { mfa, ..proof });
        for unverified in [None, weak(Mfa::None), weak(Mfa::MultiFactor)] {
            assert_eq!(
                guard().check(
                    LIVE,
                    Request {
                        proof: unverified,
                        ..high
                    },
                    100,
                    allow
                ),
                Err(StepUp(Aal3))
            );
        }
        let mut medium = request(1, 1, 30.0, Aal2);
        medium.proof = Some(Proof {
            mfa: Mfa::None,
            ..medium.proof.unwrap()
        });
        assert_eq!(g.check(LIVE, medium, 100, allow), Err(StepUp(Aal2)));
        let high = Request {
            sequence: 2,
            proof: None,
            ..high
        };
        assert_eq!(g.check(LIVE, high, 100, allow), Err(StepUp(Aal3)));
        assert_eq!(
            g.check(LIVE, request(1, 3, 0.0, Aal2), 100, allow),
            Err(StepUp(Aal3))
        );
        assert_eq!(g.check(LIVE, request(1, 4, 0.0, Aal3), 100, allow), Ok(()));
        assert_eq!(
            g.check(LIVE, request(1, 5, 0.0, Aal1), 100, allow),
            Err(StepUp(Aal3))
        );
        let no_strong = live(Policy {
            allowed_acrs: Aal2 as u8,
            ..CEILING
        });
        assert_eq!(
            g.check(no_strong, request(1, 6, 0.0, Aal3), 100, allow),
            Err(RevokeSession)
        );
    }

    #[test]
    fn stale_looser_snapshots_never_restore_a_threshold_window_flag_or_acr() {
        let mut g = guard();
        let tight = Policy {
            low_max: 10,
            medium_max: 35,
            high_max: 70,
            min_acr: Aal2,
            allowed_acrs: Aal1 as u8 | Aal2 as u8,
            max_signal_age_secs: 20,
            max_auth_age_secs: 10,
            revoke_high: true,
            ..CEILING
        };
        let low = request(1, 1, 0.0, Aal1);
        assert_eq!(g.check(live(tight), low, 100, allow), Err(StepUp(Aal2)));
        assert_eq!(
            g.check(LIVE, request(1, 2, 0.0, Aal1), 100, allow),
            Err(StepUp(Aal2))
        );
        assert_eq!(
            g.check(LIVE, request(1, 3, 0.0, Aal3), 100, allow),
            Err(StepUp(Aal2))
        );
        assert_eq!(
            g.check(LIVE, request(2, 1, 36.0, Aal3), 100, allow),
            Err(RevokeSession)
        );
        assert_eq!(g.check(LIVE, request(3, 1, 0.0, Aal2), 109, allow), Ok(()));
        assert_eq!(
            g.check(LIVE, request(3, 2, 0.0, Aal2), 110, allow),
            Err(StepUp(Aal2))
        );
        assert_eq!(
            g.check(LIVE, request(3, 3, 0.0, Aal2), 120, allow),
            Err(InvalidEvidence)
        );
        assert!(g.held_floor == tight);
    }

    #[test]
    fn stricter_thresholds_reclassify_prior_risk_even_on_a_later_low_score() {
        for (score, change, reason) in [
            (
                15.0,
                Policy {
                    low_max: 10,
                    ..CEILING
                },
                StepUp(Aal2),
            ),
            (
                45.0,
                Policy {
                    medium_max: 40,
                    ..CEILING
                },
                StepUp(Aal3),
            ),
            (
                75.0,
                Policy {
                    high_max: 70,
                    ..CEILING
                },
                RevokeSession,
            ),
            (
                60.0,
                Policy {
                    revoke_high: true,
                    ..CEILING
                },
                RevokeSession,
            ),
        ] {
            let mut g = guard();
            assert_eq!(
                g.check(LIVE, request(1, 1, score, Aal3), 100, allow),
                Ok(())
            );
            assert_eq!(
                g.check(live(change), request(2, 1, 0.0, Aal1), 100, allow),
                Ok(())
            );
            assert_eq!(
                g.check(LIVE, request(1, 2, 0.0, Aal1), 100, allow),
                Err(reason)
            );
        }
    }

    #[test]
    fn disjoint_acrs_are_rejected_before_floor_clock_or_replay_mutation() {
        let mut g = guard();
        let held = Policy {
            allowed_acrs: Aal1 as u8 | Aal2 as u8,
            ..CEILING
        };
        let req = request(1, 1, 0.0, Aal1);
        assert_eq!(g.check(live(held), req, 100, allow), Ok(()));
        for candidate in [
            Policy {
                allowed_acrs: Aal3 as u8,
                low_max: 1,
                ..CEILING
            },
            Policy {
                min_acr: Aal3,
                revoke_high: true,
                ..CEILING
            },
        ] {
            assert!(candidate.validate(BINDING).is_ok());
            assert_eq!(
                g.check(live(candidate), req, 201, allow),
                Err(InvalidPolicy)
            );
            assert_eq!(g.last_now, 100);
            assert!(g.held_floor == held);
            assert_eq!(g.sessions.len(), 1);
            assert_eq!(g.check(LIVE, req, 100, allow), Err(Replay));
        }
        assert_eq!(g.check(LIVE, request(1, 2, 0.0, Aal1), 100, allow), Ok(()));
    }

    #[test]
    fn invalid_snapshots_and_clocks_cannot_poison_history() {
        let mut g = guard();
        let req = request(1, 1, 0.0, Aal1);
        assert_eq!(g.check(LIVE, req, 100, allow), Ok(()));
        for policy in [
            Policy {
                binding: Binding {
                    policy_id: 3,
                    ..BINDING
                },
                ..CEILING
            },
            Policy {
                low_max: 21,
                ..CEILING
            },
            Policy {
                medium_max: 20,
                ..CEILING
            },
            Policy {
                high_max: 50,
                ..CEILING
            },
            Policy {
                high_max: 81,
                ..CEILING
            },
            Policy {
                allowed_acrs: 0,
                ..CEILING
            },
            Policy {
                allowed_acrs: 9,
                ..CEILING
            },
            Policy {
                max_signal_age_secs: 0,
                ..CEILING
            },
            Policy {
                max_auth_age_secs: i64::MAX,
                ..CEILING
            },
        ] {
            assert_eq!(g.check(live(policy), req, 201, allow), Err(InvalidPolicy));
        }
        assert_eq!(
            g.check(
                Live {
                    policy: None,
                    ..LIVE
                },
                req,
                201,
                allow
            ),
            Err(InvalidPolicy)
        );
        let tight = Policy {
            min_acr: Aal3,
            ..CEILING
        };
        for now in [i64::MIN, -1, 99, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(g.check(live(tight), req, now, allow), Err(InvalidClock));
        }
        assert_eq!(g.last_now, 100);
        assert!(g.held_floor == CEILING);
        assert_eq!(g.check(LIVE, req, 100, allow), Err(Replay));
        let mut pinned = CaSessionRiskStepUpGuard::new(BINDING, tight).unwrap();
        assert_eq!(pinned.check(LIVE, req, 100, allow), Err(InvalidPolicy));
    }

    #[test]
    fn reject_invalid_evidence_and_unbound_proofs() {
        let mut g = guard();
        let req = request(1, 1, 0.0, Aal1);
        for score in [
            -0.0,
            -1.0,
            100.0_f64.next_up(),
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(
                g.check(LIVE, Request { score, ..req }, 100, allow),
                Err(InvalidEvidence)
            );
        }
        for bad in [
            Request {
                session_sha256: [0; 32],
                ..req
            },
            Request {
                sampled_at: 101,
                ..req
            },
            Request {
                sampled_at: -1,
                ..req
            },
            Request { sequence: 0, ..req },
            Request {
                expires_at: 100,
                ..req
            },
            Request {
                expires_at: i64::MAX,
                ..req
            },
        ] {
            assert_eq!(g.check(LIVE, bad, 100, allow), Err(InvalidEvidence));
        }
        assert!(g.sessions.is_empty());
        let proof = req.proof.unwrap();
        for (session_sha256, reason) in [([0; 32], InvalidEvidence), ([2; 32], BindingMismatch)] {
            let wrong = Request {
                proof: Some(Proof {
                    session_sha256,
                    ..proof
                }),
                ..req
            };
            assert_eq!(guard().check(LIVE, wrong, 100, allow), Err(reason));
        }
        for auth_time in [-1, 101, i64::MAX] {
            let wrong = Request {
                proof: Some(Proof { auth_time, ..proof }),
                ..req
            };
            assert_eq!(guard().check(LIVE, wrong, 100, allow), Err(StepUp(Aal1)));
        }
        let epoch = Request {
            sampled_at: 0,
            proof: Some(Proof {
                auth_time: 0,
                ..proof
            }),
            ..req
        };
        assert_eq!(guard().check(LIVE, epoch, 0, allow), Ok(()));
        assert_eq!(guard().check(LIVE, epoch, -1, allow), Err(InvalidClock));
    }

    #[test]
    fn replay_is_local_and_cannot_slide_expiry_or_replace_the_last_sample() {
        let mut g = guard();
        let req = request(1, 5, 0.0, Aal1);
        assert_eq!(g.check(LIVE, req, 100, allow), Ok(()));
        let next = Request { sequence: 6, ..req };
        for old in [
            req,
            Request { sequence: 4, ..req },
            Request {
                sampled_at: 99,
                ..next
            },
            Request {
                expires_at: 201,
                ..next
            },
        ] {
            assert_eq!(g.check(LIVE, old, 100, allow), Err(Replay));
        }
        assert_eq!(g.check(LIVE, request(2, 1, 0.0, Aal1), 100, allow), Ok(()));
        assert_eq!(g.check(LIVE, next, 100, allow), Ok(()));
        assert_eq!(g.check(LIVE, next, 200, allow), Err(InvalidEvidence));
        assert!(g.sessions.is_empty());
        assert_eq!(g.check(LIVE, req, 100, allow), Err(InvalidClock));
    }

    #[test]
    fn capacity_never_evicts_live_receipts_and_expiry_frees_slots() {
        let mut g = guard();
        let req = request(1, 1, 0.0, Aal1);
        assert_eq!(g.check(LIVE, req, 100, allow), Ok(()));
        for id in 1..MAX_SESSIONS {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&(id as u64).to_be_bytes());
            g.sessions.push(Session {
                key: digest(key).unwrap(),
                expires_at: 101,
                sequence: 1,
                sampled_at: 100,
                peak: 0.0,
            });
        }
        let other = request(2, 1, 0.0, Aal1);
        assert_eq!(g.check(LIVE, other, 100, allow), Err(Capacity));
        for score in [60.0, 100.0] {
            assert_eq!(
                g.check(LIVE, request(3, 1, score, Aal3), 100, allow),
                Err(RevokeSession)
            );
        }
        assert_eq!(g.check(LIVE, req, 100, allow), Err(Replay));
        assert_eq!(g.check(LIVE, other, 101, allow), Ok(()));
        assert_eq!(g.sessions.len(), 2);
        assert_eq!(g.check(LIVE, req, 101, allow), Err(Replay));
    }
}
