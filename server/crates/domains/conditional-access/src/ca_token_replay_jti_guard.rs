//! Serialize admissions and lifecycle events through one guard per tenant
//! policy generation. Preserve burns, clock, floor and stops across replicas
//! and restarts or invalidate the generation. Only evaluate() grants access.
//! The host verifies signatures, issuer, unique claims and request-bound PoP,
//! and owns durable consumption and audit. Never log inputs or expose reasons.
#![forbid(unsafe_code)]

pub use crate::ca_token_lifetime_cap_guard::{Binding, State};
use setjoin_authz::{
    policy_gate::{AuthKind, GateAdmission},
    principals::{AdminPrincipal, UserPrincipal},
};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_TTL_SECS: i64 = crate::ca_token_binding_pop_guard::MAX_AGE_SECS;
pub const MAX_AUDIENCES: usize = 32;
pub const MAX_REPLAYS: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
const MAX_JTI_BYTES: usize = 512;
const MAX_AUDIENCE_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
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
    InvalidToken,
    InvalidProof,
    Replay,
    Capacity,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub binding: Binding,
    pub max_ttl_secs: i64,
    pub require_pop: bool,
    /// Distinct SHA-256 digests of exact audience claim values.
    pub audiences: &'a [[u8; 32]],
}

/// Resolve from the issuance record and intended resource independently of
/// the presentation. Only explicitly unbound tokens may omit the key pin.
#[derive(Clone, Copy)]
pub struct Pins {
    pub jti_sha256: [u8; 32],
    pub audience_sha256: [u8; 32],
    pub cnf_jkt: Option<[u8; 32]>,
}

/// Lifecycle evidence applies to the whole policy generation. Deliver stops
/// even if the current policy or token record is unavailable.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub policy: Option<Policy<'a>>,
    pub pins: Option<Pins>,
}

/// Project the single signed audience and verified proof key for the same
/// token and request as the admission. Reject failed proofs upstream. None
/// denotes an explicit bearer presentation.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    pub audience: &'a str,
    pub proof_jkt: Option<[u8; 32]>,
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The parity test covers shared grants and catalog changes.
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
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl<'a> Authority<'a> {
    fn from_principals(
        user: &UserPrincipal,
        admin: &'a AdminPrincipal,
        admission: &GateAdmission,
    ) -> Self {
        Self {
            user: (user.user(), user.generation()),
            domain: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none()
                && admission.actor() == user.user()
                && admission.auth_kind() == AuthKind::JwtBearer
                && !admission.is_guest()
                && !admission.mailbox_blocked()
                && admission.impersonator().is_none()
                && admission.agent_grant_id().is_none(),
            admin: (admin.actor(), admin.generation()),
            admin_scope: admin.enforced_domain_scope(),
            roles: admin.role_group_ids().len(),
            unconfined: admin.is_unconfined(),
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

    fn authorize(&self, tenant: i64) -> Result<(), Denial> {
        self.require_direct_user(tenant)?;
        let [write] = crate::POLICY_WRITE;
        // Prevent an unconfined role from widening a separate OU grant.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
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

type Fingerprint = CtOutput<Sha256>;

fn nonzero(bytes: [u8; 32]) -> Option<Fingerprint> {
    let digest = Fingerprint::new(bytes.into());
    (digest != Fingerprint::new([0; 32].into())).then_some(digest)
}

fn claim(value: &str, limit: usize) -> Result<Fingerprint, Denial> {
    if !(1..=limit).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Denial::InvalidToken);
    }
    nonzero(Sha256::digest(value.as_bytes()).into()).ok_or(Denial::InvalidToken)
}

fn contains_digest(set: &[Fingerprint], digest: &Fingerprint) -> bool {
    // Visit every slot without disclosing the matching position.
    set.iter().fold(false, |found, old| found | (old == digest))
}

struct Floor {
    max_ttl_secs: i64,
    require_pop: bool,
    audiences: Vec<Fingerprint>,
}

impl Floor {
    fn compile(binding: Binding, policy: Policy<'_>, held: Option<&Self>) -> Result<Self, Denial> {
        if policy.binding != binding
            || !(1..=MAX_TTL_SECS).contains(&policy.max_ttl_secs)
            || !(1..=MAX_AUDIENCES).contains(&policy.audiences.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut audiences = Vec::new();
        audiences
            .try_reserve(policy.audiences.len())
            .map_err(|_| Denial::Capacity)?;
        for &bytes in policy.audiences {
            let digest = nonzero(bytes).ok_or(Denial::InvalidPolicy)?;
            if contains_digest(&audiences, &digest) {
                return Err(Denial::InvalidPolicy);
            }
            audiences.push(digest);
        }
        let mut floor = Self {
            max_ttl_secs: policy.max_ttl_secs,
            require_pop: policy.require_pop,
            audiences,
        };
        if let Some(old) = held {
            floor
                .audiences
                .retain(|aud| contains_digest(&old.audiences, aud));
            if floor.audiences.is_empty() {
                return Err(Denial::InvalidPolicy);
            }
            floor.max_ttl_secs = floor.max_ttl_secs.min(old.max_ttl_secs);
            floor.require_pop |= old.require_pop;
        }
        Ok(floor)
    }

    fn verify(
        &self,
        token: Token<'_>,
        request: Request<'_>,
        pins: Pins,
        now: i64,
    ) -> Result<Burn, Denial> {
        let expires_at = token.expires_at.ok_or(Denial::InvalidToken)?;
        if !(0..=now).contains(&token.issued_at)
            || expires_at <= now
            || expires_at > MAX_UNIX_SECONDS
            || expires_at
                .checked_sub(token.issued_at)
                .is_none_or(|ttl| ttl > self.max_ttl_secs)
        {
            return Err(Denial::InvalidToken);
        }
        let jti = claim(token.jti, MAX_JTI_BYTES)?;
        let audience = claim(request.audience, MAX_AUDIENCE_BYTES)?;
        if jti != nonzero(pins.jti_sha256).ok_or(Denial::InvalidToken)?
            || audience != nonzero(pins.audience_sha256).ok_or(Denial::InvalidToken)?
            || !contains_digest(&self.audiences, &audience)
        {
            return Err(Denial::InvalidToken);
        }
        match (pins.cnf_jkt, request.proof_jkt) {
            (None, None) if !self.require_pop => {}
            (Some(pin), Some(key)) => {
                if nonzero(pin).ok_or(Denial::InvalidProof)?
                    != nonzero(key).ok_or(Denial::InvalidProof)?
                {
                    return Err(Denial::InvalidProof);
                }
            }
            _ => return Err(Denial::InvalidProof),
        }
        Ok(Burn { jti, expires_at })
    }
}

struct Token<'a> {
    jti: &'a str,
    issued_at: i64,
    expires_at: Option<i64>,
}

struct Burn {
    jti: Fingerprint,
    expires_at: i64,
}

pub struct CaTokenReplayJtiGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Floor,
    last_now: i64,
    spent: Vec<Burn>,
}

impl CaTokenReplayJtiGuard {
    /// Initialize once from the independently approved generation limits.
    pub fn new(binding: Binding, ceiling: Policy<'_>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: Floor::compile(binding, ceiling, None)?,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless delivery. Stronger stops supersede prior stops. Quarantine
    /// is transient and only evaluated after authorization.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        use Denial::*;
        let stops = [
            (matches!(live.state, State::LegalHold), LegalHold),
            (matches!(live.state, State::Immutable), Immutable),
            (matches!(live.state, State::Locked), Locked),
            (live.compromised, Compromised),
            (live.revoked, Revoked),
            (live.disabled, Disabled),
        ];
        if let Some((_, reason)) = stops
            .into_iter()
            .find(|&(set, reason)| set || self.terminal == Some(reason))
        {
            self.terminal = Some(reason);
            return Err(reason);
        }
        Ok(())
    }

    /// Use fresh principals minted from this JWT admission and trusted Unix seconds.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        admission: &GateAdmission,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, request, now, |tenant| {
            Authority::from_principals(user, admin, admission).authorize(tenant)?;
            Ok(Token {
                jti: admission.token_id(),
                issued_at: admission.issued_at(),
                expires_at: admission.expires_at(),
            })
        })
    }

    fn check<'a>(
        &mut self,
        live: Live<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<Token<'a>, Denial>,
    ) -> Result<(), Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        let token = authorize(self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Denial::Forbidden),
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let floor = Floor::compile(self.binding, policy, Some(&self.held_floor))?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }

        // Valid tightening survives a failed presentation. Advance the clock
        // before reclaiming any entries, including on out-of-order expiries.
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|old| old.expires_at > now);
        let pins = live.pins.ok_or(Denial::InvalidToken)?;
        let burn = self.held_floor.verify(token, request, pins, now)?;
        // A JTI is single-use across all audiences and proof keys in this binding.
        let replay = self
            .spent
            .iter()
            .fold(false, |seen, old| seen | (old.jti == burn.jti));
        if replay {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(burn);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        policy_id: 2,
        generation: Generation(3),
    };
    const KEY: [u8; 32] = [7; 32];
    const REQUEST: Request<'static> = Request {
        binding: BINDING,
        audience: "mail",
        proof_jkt: Some(KEY),
    };
    const TOKEN: Token<'static> = Token {
        jti: "one",
        issued_at: 10,
        expires_at: Some(20),
    };

    fn hash(value: &str) -> [u8; 32] {
        Sha256::digest(value.as_bytes()).into()
    }

    fn policy(audiences: &[[u8; 32]]) -> Policy<'_> {
        Policy {
            binding: BINDING,
            max_ttl_secs: 10,
            require_pop: false,
            audiences,
        }
    }

    fn pins(jti: &str, audience: &str) -> Pins {
        Pins {
            jti_sha256: hash(jti),
            audience_sha256: hash(audience),
            cnf_jkt: Some(KEY),
        }
    }

    fn live(audiences: &[[u8; 32]]) -> Live<'_> {
        Live {
            binding: BINDING,
            state: State::Active,
            compromised: false,
            revoked: false,
            disabled: false,
            policy: Some(policy(audiences)),
            pins: Some(pins(TOKEN.jti, REQUEST.audience)),
        }
    }

    fn guard() -> CaTokenReplayJtiGuard {
        CaTokenReplayJtiGuard::new(BINDING, policy(&[hash("mail"), hash("drive")])).unwrap()
    }

    #[test]
    fn invalid_and_foreign_bindings_never_touch_or_expose_latches() {
        let mail = [hash("mail")];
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
            let ceiling = Policy {
                binding,
                ..policy(&mail)
            };
            assert!(matches!(
                CaTokenReplayJtiGuard::new(binding, ceiling),
                Err(BindingMismatch)
            ));
        }
        let outage = Live {
            policy: None,
            pins: None,
            ..live(&[])
        };
        let stop = Live {
            compromised: true,
            ..outage
        };
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                policy_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..REQUEST };
            let other = Live { binding, ..stop };
            assert_eq!(g.observe(other), Err(BindingMismatch));
            assert_eq!(
                g.check(other, REQUEST, 10, |_| Ok(TOKEN)),
                Err(BindingMismatch)
            );
            assert_eq!(
                g.check(stop, foreign, 10, |_| Ok(TOKEN)),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(outage), Ok(()));
            let quarantine = Live {
                state: State::Quarantined,
                ..outage
            };
            assert_eq!(
                g.check(quarantine, foreign, 10, |_| Ok(TOKEN)),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(stop), Err(Compromised));
            assert_eq!(
                g.check(outage, foreign, 10, |_| Ok(TOKEN)),
                Err(BindingMismatch)
            );
            assert_eq!(g.observe(other), Err(BindingMismatch));
        }
    }

    #[test]
    fn terminal_evidence_upgrades_without_authority_clock_or_policy() {
        let mut g = guard();
        let outage = Live {
            policy: None,
            pins: None,
            ..live(&[])
        };
        let revoked = Live {
            revoked: true,
            disabled: true,
            ..outage
        };
        let both = Live {
            compromised: true,
            ..revoked
        };
        for (event, reason) in [
            (
                Live {
                    disabled: true,
                    ..outage
                },
                Disabled,
            ),
            (revoked, Revoked),
            (both, Compromised),
            (revoked, Compromised),
            (
                Live {
                    state: State::Locked,
                    ..both
                },
                Locked,
            ),
            (
                Live {
                    state: State::Immutable,
                    ..both
                },
                Immutable,
            ),
            (
                Live {
                    state: State::LegalHold,
                    ..both
                },
                LegalHold,
            ),
            (both, LegalHold),
        ] {
            assert_eq!(
                g.check(event, REQUEST, i64::MAX, |_| Err(Forbidden)),
                Err(reason)
            );
            assert_eq!(g.observe(outage), Err(reason));
        }
        assert_eq!(guard().observe(both), Err(Compromised));
    }

    #[test]
    fn authorization_precedes_transient_state_policy_clock_and_burns() {
        let mut g = guard();
        let mail = [hash("mail")];
        let active = live(&mail);
        let quarantine = Live {
            state: State::Quarantined,
            policy: None,
            pins: None,
            ..active
        };
        assert_eq!(g.observe(quarantine), Ok(()));
        for snapshot in [
            quarantine,
            Live {
                state: State::Active,
                ..quarantine
            },
            active,
        ] {
            assert_eq!(
                g.check(snapshot, REQUEST, i64::MAX, |_| Err(Forbidden)),
                Err(Forbidden)
            );
        }
        assert_eq!(
            g.check(quarantine, REQUEST, -1, |_| Ok(TOKEN)),
            Err(Quarantined)
        );
        let unknown = Live {
            state: State::Unknown,
            ..active
        };
        assert_eq!(g.check(unknown, REQUEST, 10, |_| Ok(TOKEN)), Err(Forbidden));
        assert_eq!(g.check(active, REQUEST, 10, |_| Ok(TOKEN)), Ok(()));
        assert_eq!(
            g.check(active, REQUEST, 10, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(g.check(active, REQUEST, 10, |_| Ok(TOKEN)), Err(Replay));
    }

    #[test]
    fn stale_snapshots_cannot_restore_ttl_bearer_or_removed_audience() {
        let mut g = guard();
        let all = [hash("mail"), hash("drive")];
        let mail = [hash("mail")];
        let stale = live(&all);
        let strict = Live {
            policy: Some(Policy {
                max_ttl_secs: 5,
                require_pop: true,
                ..policy(&mail)
            }),
            ..stale
        };
        // Even a rejected presentation must retain the authoritative change.
        assert_eq!(
            g.check(strict, REQUEST, 10, |_| Ok(TOKEN)),
            Err(InvalidToken)
        );
        assert_eq!(
            g.check(stale, REQUEST, 10, |_| Ok(TOKEN)),
            Err(InvalidToken)
        );
        let short = || {
            Ok(Token {
                expires_at: Some(15),
                ..TOKEN
            })
        };
        let bearer = Live {
            pins: Some(Pins {
                cnf_jkt: None,
                ..pins("one", "mail")
            }),
            ..stale
        };
        let unbound = Request {
            proof_jkt: None,
            ..REQUEST
        };
        assert_eq!(guard().check(bearer, unbound, 10, |_| short()), Ok(()));
        assert_eq!(g.check(bearer, unbound, 10, |_| short()), Err(InvalidProof));
        let drive = Live {
            pins: Some(pins("one", "drive")),
            ..stale
        };
        let other = Request {
            audience: "drive",
            ..REQUEST
        };
        assert_eq!(g.check(drive, other, 10, |_| short()), Err(InvalidToken));
        assert_eq!(g.check(stale, REQUEST, 10, |_| short()), Ok(()));
    }

    #[test]
    fn disjoint_intersection_invalid_policy_and_bad_clock_are_atomic() {
        let mut g = guard();
        let mail = [hash("mail")];
        let drive = [hash("drive")];
        let current = live(&mail);
        assert_eq!(g.check(current, REQUEST, 10, |_| Ok(TOKEN)), Ok(()));
        let strict = Policy {
            max_ttl_secs: 1,
            require_pop: true,
            ..policy(&mail)
        };
        let duplicate = [hash("mail"), hash("mail")];
        for policy in [
            Some(Policy {
                audiences: &drive,
                ..strict
            }),
            None,
            Some(Policy {
                binding: Binding {
                    policy_id: 3,
                    ..BINDING
                },
                ..strict
            }),
            Some(Policy {
                audiences: &[],
                ..strict
            }),
            Some(Policy {
                audiences: &duplicate,
                ..strict
            }),
            Some(Policy {
                audiences: &[[0; 32]],
                ..strict
            }),
            Some(Policy {
                audiences: &[[1; 32]; MAX_AUDIENCES + 1],
                ..strict
            }),
            Some(Policy {
                max_ttl_secs: 0,
                ..strict
            }),
            Some(Policy {
                max_ttl_secs: MAX_TTL_SECS + 1,
                ..strict
            }),
            Some(Policy {
                max_ttl_secs: i64::MAX,
                ..strict
            }),
        ] {
            let bad = Live { policy, ..current };
            assert_eq!(g.check(bad, REQUEST, 50, |_| Ok(TOKEN)), Err(InvalidPolicy));
        }
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            let valid = Live {
                policy: Some(strict),
                ..current
            };
            assert_eq!(
                g.check(valid, REQUEST, now, |_| Ok(TOKEN)),
                Err(InvalidClock)
            );
        }
        assert_eq!(g.last_now, 10);
        assert_eq!(g.held_floor.max_ttl_secs, 10);
        assert!(!g.held_floor.require_pop);
        assert_eq!(g.held_floor.audiences.len(), 1);
        assert_eq!(g.check(current, REQUEST, 10, |_| Ok(TOKEN)), Err(Replay));
    }

    #[test]
    fn pins_and_proofs_must_match_before_consumption() {
        let mut g = guard();
        let all = [hash("mail"), hash("drive")];
        let current = live(&all);
        let valid = pins("one", "mail");
        for pins in [
            None,
            Some(Pins {
                jti_sha256: [0; 32],
                ..valid
            }),
            Some(Pins {
                audience_sha256: [0; 32],
                ..valid
            }),
            Some(pins("One", "mail")),
            Some(pins("one", "drive")),
        ] {
            assert_eq!(
                g.check(Live { pins, ..current }, REQUEST, 10, |_| Ok(TOKEN)),
                Err(InvalidToken)
            );
        }
        for (cnf_jkt, proof_jkt) in [
            (None, Some(KEY)),
            (Some(KEY), None),
            (Some(KEY), Some([8; 32])),
            (Some([0; 32]), Some([0; 32])),
            (Some([0; 32]), Some(KEY)),
            (Some(KEY), Some([0; 32])),
        ] {
            let snapshot = Live {
                pins: Some(Pins { cnf_jkt, ..valid }),
                ..current
            };
            let request = Request {
                proof_jkt,
                ..REQUEST
            };
            assert_eq!(
                g.check(snapshot, request, 10, |_| Ok(TOKEN)),
                Err(InvalidProof)
            );
        }
        assert!(g.spent.is_empty());
        assert_eq!(g.check(current, REQUEST, 10, |_| Ok(TOKEN)), Ok(()));
        let changed = Live {
            pins: Some(Pins {
                cnf_jkt: Some([8; 32]),
                ..pins("one", "drive")
            }),
            ..current
        };
        let other = Request {
            audience: "drive",
            proof_jkt: Some([8; 32]),
            ..REQUEST
        };
        assert_eq!(g.check(changed, other, 10, |_| Ok(TOKEN)), Err(Replay));
        let fresh = Live {
            pins: Some(pins("two", "mail")),
            ..current
        };
        assert_eq!(
            g.check(fresh, REQUEST, 10, |_| Ok(Token {
                jti: "two",
                ..TOKEN
            })),
            Ok(())
        );
    }

    #[test]
    fn claim_bytes_are_exact_bounded_and_visible() {
        for limit in [MAX_JTI_BYTES, MAX_AUDIENCE_BYTES] {
            for bad in [
                "",
                "x y",
                "x\t",
                "x\u{c}",
                "x\u{85}",
                "x\u{a0}",
                "x\u{034f}",
                "x\u{115f}",
                "x\u{1160}",
                "x\u{3164}",
                "x\u{ffa0}",
                "x\u{fe00}",
                "x\u{fe0f}",
                "x\u{e0100}",
                "x\u{e01ef}",
                "x\u{2028}",
                "x\u{3000}",
                &"x".repeat(limit + 1),
            ] {
                assert!(matches!(claim(bad, limit), Err(InvalidToken)));
            }
            assert!(claim(&"x".repeat(limit), limit).is_ok());
        }
    }

    #[test]
    fn token_lifetime_uses_original_issue_and_exclusive_expiry() {
        let mut g = guard();
        let mail = [hash("mail")];
        let current = live(&mail);
        for (issued_at, expires_at) in [
            (-1, Some(11)),
            (11, Some(12)),
            (10, None),
            (10, Some(10)),
            (9, Some(20)),
            (10, Some(i64::MAX)),
            (i64::MIN, Some(i64::MAX)),
        ] {
            let token = Token {
                issued_at,
                expires_at,
                ..TOKEN
            };
            assert_eq!(
                g.check(current, REQUEST, 10, |_| Ok(token)),
                Err(InvalidToken)
            );
        }
        assert_eq!(g.check(current, REQUEST, 19, |_| Ok(TOKEN)), Ok(()));
        assert_eq!(
            g.check(current, REQUEST, 20, |_| Ok(TOKEN)),
            Err(InvalidToken)
        );
        assert!(g.spent.is_empty());
        assert_eq!(
            g.check(current, REQUEST, 19, |_| Ok(TOKEN)),
            Err(InvalidClock)
        );
        let epoch = Token {
            issued_at: 0,
            expires_at: Some(1),
            ..TOKEN
        };
        assert_eq!(guard().check(current, REQUEST, 0, |_| Ok(epoch)), Ok(()));
    }

    #[test]
    fn full_cache_reclaims_only_expired_entries_without_live_eviction() {
        let mut g = guard();
        let mail = [hash("mail")];
        let current = live(&mail);
        assert_eq!(g.check(current, REQUEST, 10, |_| Ok(TOKEN)), Ok(()));
        for id in 1..MAX_REPLAYS {
            let digest = Sha256::digest(id.to_be_bytes());
            g.spent.push(Burn {
                jti: Fingerprint::new(digest),
                expires_at: if id == 1 { 11 } else { 20 },
            });
        }
        let fresh = Live {
            pins: Some(pins("two", "mail")),
            ..current
        };
        let second = |_| {
            Ok(Token {
                jti: "two",
                ..TOKEN
            })
        };
        assert_eq!(g.check(fresh, REQUEST, 10, second), Err(Capacity));
        assert_eq!(g.check(current, REQUEST, 10, |_| Ok(TOKEN)), Err(Replay));
        assert_eq!(g.check(fresh, REQUEST, 11, second), Ok(()));
        assert_eq!(g.spent.len(), MAX_REPLAYS);
        assert_eq!(g.check(current, REQUEST, 11, |_| Ok(TOKEN)), Err(Replay));
        let next = Token {
            issued_at: 20,
            expires_at: Some(30),
            ..TOKEN
        };
        assert_eq!(g.check(current, REQUEST, 20, |_| Ok(next)), Ok(()));
        assert_eq!(g.spent.len(), 1);
    }

    #[test]
    fn only_a_single_unconfined_tenant_security_writer_is_authorized() {
        let actor = ActorId::new(5).unwrap();
        let classes = BTreeSet::from(["security".to_owned()]);
        let all: BTreeSet<_> = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let writer = Authority {
            user: (actor, Generation(8)),
            domain: Some(1),
            direct: true,
            admin: (actor, Generation(8)),
            admin_scope: Some(1),
            roles: 1,
            unconfined: true,
            classes: Some(&classes),
            permissions: &all,
        };
        assert_eq!(writer.authorize(1), Ok(()));
        let subset = BTreeSet::from(["access.policy_write".to_owned(), "users.read".to_owned()]);
        let writer = Authority {
            permissions: &subset,
            ..writer
        };
        assert_eq!(writer.authorize(1), Ok(()));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["audit".into()]);
        let read = BTreeSet::from(["access.policy_read".into()]);
        for invalid in [
            Authority {
                direct: false,
                ..writer
            },
            Authority {
                user: (actor, Generation(0)),
                admin: (actor, Generation(0)),
                ..writer
            },
            Authority {
                admin: (actor, Generation(9)),
                ..writer
            },
            Authority {
                admin: (ActorId::new(6).unwrap(), Generation(8)),
                ..writer
            },
            Authority {
                domain: None,
                ..writer
            },
            Authority {
                domain: Some(2),
                ..writer
            },
            Authority {
                admin_scope: None,
                ..writer
            },
            Authority {
                admin_scope: Some(2),
                ..writer
            },
            Authority { roles: 0, ..writer },
            Authority { roles: 2, ..writer },
            Authority {
                unconfined: false,
                ..writer
            },
            Authority {
                classes: None,
                ..writer
            },
            Authority {
                classes: Some(&mixed),
                ..writer
            },
            Authority {
                classes: Some(&wrong),
                ..writer
            },
            Authority {
                permissions: &read,
                ..writer
            },
        ] {
            assert_eq!(invalid.authorize(1), Err(Forbidden));
        }
        for key in [
            "users.impersonate",
            "users.create",
            "security.write.extra",
            "unknown",
        ] {
            let mut grants = subset.clone();
            grants.insert(key.to_string());
            assert_eq!(
                Authority {
                    permissions: &grants,
                    ..writer
                }
                .authorize(1),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn security_permissions_match_the_canonical_class_exactly() {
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
        assert_eq!(security.len(), SECURITY_PERMISSIONS.len());
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }
}
