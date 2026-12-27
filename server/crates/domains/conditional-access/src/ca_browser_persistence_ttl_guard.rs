//! Serialize persistent cookie issuance and lifecycle events for one policy
//! generation. Restore the floor, clock, terminal evidence and unexpired
//! receipts across replicas and restarts or retire the generation.
//! The host verifies session ownership and signed claims, enforces absolute
//! session expiry, and commits issuance, revocation and audit. Never log inputs.
#![forbid(unsafe_code)]

pub use crate::ca_token_lifetime_cap_guard::{Binding, State};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_PERSIST_SECS: i64 = crate::session_lifetime_cap_guard::MAX_ABSOLUTE_SECS;
pub const MAX_REPLAYS: usize = 4096;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Internal codes only. Return a uniform refusal externally.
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
    InvalidTtl,
    InvalidClaim,
    DeviceBlocked,
    Replay,
    Capacity,
}

/// Classify shared devices as Shared even when enrolled. Missing or
/// unverified evidence must be represented by a missing claim.
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum DeviceState {
    Managed = 1,
    Unmanaged = 2,
    Shared = 4,
}

pub const ALL_DEVICE_STATES: u8 =
    DeviceState::Managed as u8 | DeviceState::Unmanaged as u8 | DeviceState::Shared as u8;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub binding: Binding,
    pub max_persist_secs: i64,
    pub require_managed: bool,
    /// Bitwise union of DeviceState values.
    pub allowed_device_states: u8,
}

impl Policy {
    fn eligible(self) -> u8 {
        if self.require_managed {
            self.allowed_device_states & DeviceState::Managed as u8
        } else {
            self.allowed_device_states
        }
    }

    fn validate(self, binding: Binding) -> Result<(), Denial> {
        if self.binding != binding
            || !(1..=MAX_PERSIST_SECS).contains(&self.max_persist_secs)
            || self.allowed_device_states & !ALL_DEVICE_STATES != 0
            || self.eligible() == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn tighten(self, live: Self) -> Result<Self, Denial> {
        live.validate(self.binding)?;
        let floor = Self {
            binding: self.binding,
            max_persist_secs: self.max_persist_secs.min(live.max_persist_secs),
            require_managed: self.require_managed || live.require_managed,
            allowed_device_states: self.allowed_device_states & live.allowed_device_states,
        };
        floor.validate(self.binding)?;
        Ok(floor)
    }
}

/// Independent issuer record for a single-use device claim. Its digest
/// covers the nonce, session, binding, device state and validity interval.
#[derive(Clone, Copy)]
pub struct DeviceClaim {
    pub state: DeviceState,
    pub sha256: [u8; 32],
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Deliver authoritative generation-wide stops even during policy outages.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub compromised: bool,
    pub revoked: bool,
    pub disabled: bool,
    pub policy: Option<Policy>,
    pub device_claim: Option<DeviceClaim>,
}

/// Supply the digest of the verified presentation, never a browser assertion.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub ttl_secs: i64,
    pub device_claim_sha256: [u8; 32],
}

// Exact security column of admin-identity's private roles::PERM_CLASSES.
// The catalog parity test includes permissions shared with other classes.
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

#[derive(Clone, Copy)]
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

    fn require_direct_user(self, tenant: i64) -> Result<(), Denial> {
        // Session generations must agree independently of the policy generation.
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
        // An unrestricted role cannot widen another role's OU-only write.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global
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

struct Receipt {
    digest: CtOutput<Sha256>,
    expires_at: i64,
}

pub struct CaBrowserPersistenceTtlGuard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
    spent: Vec<Receipt>,
}

impl CaBrowserPersistenceTtlGuard {
    /// Start once from independently approved limits for this generation.
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.policy_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        ceiling.validate(binding)?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: ceiling,
            last_now: 0,
            spent: Vec::new(),
        })
    }

    /// Clockless lifecycle delivery. Success grants no issuance rights.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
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
        for (observed, reason) in stops {
            if observed || self.terminal == Some(reason) {
                self.terminal = Some(reason);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// Approve one persistent cookie and return its exclusive Unix expiry.
    /// Use fresh principals from the same session and trusted Unix seconds.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request,
        now: i64,
    ) -> Result<i64, Denial> {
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
    ) -> Result<i64, Denial> {
        if request.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        self.observe(live)?;
        authorize(self.binding.tenant_id)?;
        match live.state {
            State::Active => {}
            State::Quarantined => return Err(Denial::Quarantined),
            _ => return Err(Denial::Forbidden),
        }

        let floor = self
            .held_floor
            .tighten(live.policy.ok_or(Denial::InvalidPolicy)?)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now)
            || now
                .checked_add(floor.max_persist_secs)
                .is_none_or(|end| end > MAX_UNIX_SECONDS)
        {
            return Err(Denial::InvalidClock);
        }
        // A valid tightening survives refusal of this individual issuance.
        self.held_floor = floor;
        self.last_now = now;
        self.spent.retain(|receipt| receipt.expires_at > now);

        if !(1..=floor.max_persist_secs).contains(&request.ttl_secs) {
            return Err(Denial::InvalidTtl);
        }
        let expiry = now
            .checked_add(request.ttl_secs)
            .ok_or(Denial::InvalidClock)?;
        let claim = live.device_claim.ok_or(Denial::InvalidClaim)?;
        let digest = CtOutput::<Sha256>::new(request.device_claim_sha256.into());
        if digest == CtOutput::new([0; 32].into())
            || digest != CtOutput::new(claim.sha256.into())
            || !(0..=now).contains(&claim.issued_at)
            || claim.expires_at <= now
            || claim.expires_at > MAX_UNIX_SECONDS
        {
            return Err(Denial::InvalidClaim);
        }
        if floor.eligible() & claim.state as u8 == 0 {
            return Err(Denial::DeviceBlocked);
        }
        // Scan all live receipts without disclosing the matching position.
        let mut replay = false;
        for receipt in &self.spent {
            replay |= receipt.digest == digest;
        }
        if replay {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(Receipt {
            digest,
            expires_at: claim.expires_at,
        });
        Ok(expiry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        policy_id: 12,
        generation: Generation(9),
    };
    const CAP: Policy = Policy {
        binding: BINDING,
        max_persist_secs: 60,
        require_managed: false,
        allowed_device_states: ALL_DEVICE_STATES,
    };
    const CLAIM: DeviceClaim = DeviceClaim {
        state: DeviceState::Managed,
        sha256: [1; 32],
        issued_at: 0,
        expires_at: 100,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        compromised: false,
        revoked: false,
        disabled: false,
        policy: Some(CAP),
        device_claim: Some(CLAIM),
    };
    const REQUEST: Request = Request {
        binding: BINDING,
        ttl_secs: 60,
        device_claim_sha256: CLAIM.sha256,
    };

    fn guard() -> CaBrowserPersistenceTtlGuard {
        CaBrowserPersistenceTtlGuard::new(BINDING, CAP).unwrap()
    }

    fn authority<'a>(
        classes: &'a BTreeSet<String>,
        permissions: &'a BTreeSet<String>,
    ) -> Authority<'a> {
        let session = (ActorId::new(4).unwrap(), Generation(3));
        Authority {
            user: session,
            domain: Some(BINDING.tenant_id),
            direct: true,
            admin: session,
            admin_scope: Some(BINDING.tenant_id),
            roles: 1,
            unconfined: true,
            global: false,
            classes: Some(classes),
            permissions,
        }
    }

    fn authorized(tenant: i64) -> Result<(), Denial> {
        let classes = BTreeSet::from(["security".into()]);
        let permissions = BTreeSet::from(["access.policy_write".into()]);
        authority(&classes, &permissions).authorize(tenant)
    }

    fn with_policy(policy: Policy) -> Live {
        Live {
            policy: Some(policy),
            ..LIVE
        }
    }

    fn with_claim(claim: DeviceClaim) -> Live {
        Live {
            device_claim: Some(claim),
            ..LIVE
        }
    }

    #[test]
    fn only_direct_single_role_tenant_security_writers() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let keys: Vec<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.split('"').any(|class| class == "security"))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(keys, SECURITY_PERMISSIONS);
        let all = keys.into_iter().map(str::to_owned).collect();
        let security = BTreeSet::from(["security".into()]);
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let other = BTreeSet::from(["system".into()]);
        let writer = authority(&security, &all);
        let tenant = BINDING.tenant_id;
        assert_ne!(writer.user.1, BINDING.generation);
        assert_eq!(writer.authorize(tenant), Ok(()));
        assert_eq!(authorized(tenant), Ok(()));
        let zero = (writer.user.0, Generation(0));
        for bad in [
            Authority {
                direct: false,
                ..writer
            },
            Authority {
                user: zero,
                admin: zero,
                ..writer
            },
            Authority {
                admin: (writer.user.0, BINDING.generation),
                ..writer
            },
            Authority {
                admin: (ActorId::new(5).unwrap(), writer.user.1),
                ..writer
            },
            Authority {
                domain: None,
                ..writer
            },
            Authority {
                domain: Some(8),
                ..writer
            },
            Authority {
                admin_scope: None,
                ..writer
            },
            Authority {
                admin_scope: Some(8),
                ..writer
            },
            Authority { roles: 0, ..writer },
            Authority { roles: 2, ..writer },
            Authority {
                unconfined: false,
                ..writer
            },
            Authority {
                global: true,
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
                classes: Some(&other),
                ..writer
            },
        ] {
            assert_eq!(bad.authorize(tenant), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["security.write".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.impersonate".into()]),
            BTreeSet::from(["access.policy_write".into(), "users.delete".into()]),
            BTreeSet::from(["access.policy_write".into(), "unknown".into()]),
        ] {
            assert_eq!(
                authority(&security, &permissions).authorize(tenant),
                Err(Forbidden)
            );
        }
    }

    #[test]
    fn foreign_bindings_neither_observe_nor_disclose_stops() {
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
            assert!(matches!(
                CaBrowserPersistenceTtlGuard::new(binding, Policy { binding, ..CAP }),
                Err(BindingMismatch)
            ));
        }
        let stop = Live {
            revoked: true,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                policy_id: 13,
                ..BINDING
            },
            Binding {
                generation: Generation(10),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Request { binding, ..REQUEST };
            let event = Live {
                binding,
                compromised: true,
                ..LIVE
            };
            let quarantine = Live {
                state: State::Quarantined,
                ..LIVE
            };
            for live in [stop, quarantine] {
                assert_eq!(g.check(live, foreign, -1, authorized), Err(BindingMismatch));
            }
            assert_eq!(g.observe(event), Err(BindingMismatch));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(g.observe(stop), Err(Revoked));
            assert_eq!(g.check(LIVE, foreign, 0, authorized), Err(BindingMismatch));
            assert_eq!(g.check(event, REQUEST, 0, authorized), Err(BindingMismatch));
            assert_eq!(g.observe(LIVE), Err(Revoked));
        }
    }

    #[test]
    fn terminal_evidence_escalates_even_without_authority_policy_or_clock() {
        let mut g = guard();
        let unavailable = Live {
            state: State::Quarantined,
            disabled: true,
            policy: None,
            device_claim: None,
            ..LIVE
        };
        let revoked = Live {
            revoked: true,
            ..unavailable
        };
        let compromised = Live {
            compromised: true,
            ..revoked
        };
        for (event, reason) in [
            (unavailable, Disabled),
            (revoked, Revoked),
            (compromised, Compromised),
            (
                Live {
                    state: State::Locked,
                    ..compromised
                },
                Locked,
            ),
            (
                Live {
                    state: State::Immutable,
                    ..compromised
                },
                Immutable,
            ),
            (
                Live {
                    state: State::LegalHold,
                    ..compromised
                },
                LegalHold,
            ),
        ] {
            assert_eq!(g.check(event, REQUEST, -1, |_| Err(Forbidden)), Err(reason));
            assert_eq!(g.observe(LIVE), Err(reason));
            assert_eq!(g.observe(unavailable), Err(reason));
        }
        assert_eq!(guard().observe(compromised), Err(Compromised));
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_evidence() {
        let mut g = guard();
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(g.observe(quarantine), Ok(()));
        for live in [
            quarantine,
            Live {
                policy: None,
                ..LIVE
            },
            Live {
                device_claim: None,
                ..LIVE
            },
            with_policy(Policy {
                max_persist_secs: 1,
                ..CAP
            }),
        ] {
            for now in [10, i64::MAX] {
                assert_eq!(
                    g.check(live, REQUEST, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(
            g.check(quarantine, REQUEST, -1, authorized),
            Err(Quarantined)
        );
        assert_eq!(
            g.check(
                Live {
                    state: State::Unknown,
                    ..LIVE
                },
                REQUEST,
                0,
                authorized
            ),
            Err(Forbidden)
        );
        assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Ok(60));
    }

    #[test]
    fn stale_policy_cannot_restore_ttl_device_mask_or_unmanaged_access() {
        let mut g = guard();
        let unmanaged = with_claim(DeviceClaim {
            state: DeviceState::Unmanaged,
            ..CLAIM
        });
        let shared = with_claim(DeviceClaim {
            state: DeviceState::Shared,
            ..CLAIM
        });
        for live in [unmanaged, shared] {
            assert_eq!(guard().check(live, REQUEST, 0, authorized), Ok(60));
        }
        let limited = Policy {
            max_persist_secs: 20,
            allowed_device_states: DeviceState::Managed as u8 | DeviceState::Shared as u8,
            ..CAP
        };
        assert_eq!(
            g.check(with_policy(limited), REQUEST, 1, authorized),
            Err(InvalidTtl)
        );
        assert_eq!(g.check(LIVE, REQUEST, 2, authorized), Err(InvalidTtl));
        let short = Request {
            ttl_secs: 20,
            ..REQUEST
        };
        assert_eq!(g.check(unmanaged, short, 2, authorized), Err(DeviceBlocked));
        let managed = Policy {
            require_managed: true,
            ..CAP
        };
        let tightened = Live {
            policy: Some(managed),
            ..shared
        };
        assert_eq!(g.check(tightened, short, 3, authorized), Err(DeviceBlocked));
        for live in [unmanaged, shared] {
            assert_eq!(g.check(live, short, 4, authorized), Err(DeviceBlocked));
        }
        assert_eq!(g.check(LIVE, REQUEST, 4, authorized), Err(InvalidTtl));
        assert_eq!(g.check(LIVE, short, 4, authorized), Ok(24));
        assert!(
            g.held_floor
                == Policy {
                    require_managed: true,
                    ..limited
                }
        );
    }

    #[test]
    fn disjoint_valid_policies_leave_floor_clock_and_receipts_intact() {
        for first in [
            Policy {
                allowed_device_states: DeviceState::Managed as u8,
                ..CAP
            },
            Policy {
                require_managed: true,
                ..CAP
            },
        ] {
            let mut g = guard();
            assert_eq!(g.check(with_policy(first), REQUEST, 1, authorized), Ok(61));
            let disjoint = Policy {
                max_persist_secs: 1,
                allowed_device_states: DeviceState::Unmanaged as u8,
                ..CAP
            };
            assert_eq!(disjoint.validate(BINDING), Ok(()));
            assert_eq!(
                g.check(with_policy(disjoint), REQUEST, 100, authorized),
                Err(InvalidPolicy)
            );
            assert!(g.held_floor == first);
            assert_eq!(g.last_now, 1);
            assert_eq!(g.check(LIVE, REQUEST, 2, authorized), Err(Replay));
        }
    }

    #[test]
    fn malformed_limits_and_impossible_clocks_cannot_poison_state() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, REQUEST, 10, authorized), Ok(70));
        let strict = Policy {
            max_persist_secs: 1,
            require_managed: true,
            ..CAP
        };
        for policy in [
            Policy {
                binding: Binding {
                    policy_id: 99,
                    ..BINDING
                },
                ..strict
            },
            Policy {
                max_persist_secs: 0,
                ..strict
            },
            Policy {
                max_persist_secs: MAX_PERSIST_SECS + 1,
                ..strict
            },
            Policy {
                max_persist_secs: i64::MAX,
                ..strict
            },
            Policy {
                allowed_device_states: 0,
                ..strict
            },
            Policy {
                allowed_device_states: u8::MAX,
                ..strict
            },
            Policy {
                allowed_device_states: DeviceState::Shared as u8,
                ..strict
            },
        ] {
            assert!(matches!(
                CaBrowserPersistenceTtlGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                g.check(with_policy(policy), REQUEST, 100, authorized),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(
            g.check(
                Live {
                    policy: None,
                    ..LIVE
                },
                REQUEST,
                100,
                authorized
            ),
            Err(InvalidPolicy)
        );
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS, i64::MAX] {
            assert_eq!(
                g.check(with_policy(strict), REQUEST, now, authorized),
                Err(InvalidClock)
            );
        }
        assert!(g.held_floor == CAP);
        assert_eq!(g.last_now, 10);
        assert_eq!(g.check(LIVE, REQUEST, 10, authorized), Err(Replay));
    }

    #[test]
    fn inclusive_positive_ttl_cap_and_exclusive_claim_expiry() {
        let mut g = guard();
        for ttl_secs in [i64::MIN, -1, 0, 61, i64::MAX] {
            assert_eq!(
                g.check(
                    LIVE,
                    Request {
                        ttl_secs,
                        ..REQUEST
                    },
                    0,
                    authorized
                ),
                Err(InvalidTtl)
            );
        }
        assert_eq!(
            g.check(
                LIVE,
                Request {
                    ttl_secs: 1,
                    ..REQUEST
                },
                0,
                authorized
            ),
            Ok(1)
        );
        assert_eq!(g.check(LIVE, REQUEST, 99, authorized), Err(Replay));
        assert_eq!(g.check(LIVE, REQUEST, 100, authorized), Err(InvalidClaim));
        assert!(g.spent.is_empty());
        let max = Policy {
            max_persist_secs: MAX_PERSIST_SECS,
            ..CAP
        };
        let mut g = CaBrowserPersistenceTtlGuard::new(BINDING, max).unwrap();
        let now = MAX_UNIX_SECONDS - MAX_PERSIST_SECS;
        let live = Live {
            policy: Some(max),
            ..with_claim(DeviceClaim {
                issued_at: now,
                expires_at: MAX_UNIX_SECONDS,
                ..CLAIM
            })
        };
        let request = Request {
            ttl_secs: MAX_PERSIST_SECS,
            ..REQUEST
        };
        assert_eq!(
            g.check(live, request, now, authorized),
            Ok(MAX_UNIX_SECONDS)
        );
    }

    #[test]
    fn only_matching_nonzero_current_claims_can_be_consumed() {
        let mut g = guard();
        let zero = Request {
            device_claim_sha256: [0; 32],
            ..REQUEST
        };
        let empty = with_claim(DeviceClaim {
            sha256: [0; 32],
            ..CLAIM
        });
        assert_eq!(g.check(empty, zero, 10, authorized), Err(InvalidClaim));
        assert_eq!(g.check(LIVE, zero, 10, authorized), Err(InvalidClaim));
        for live in [
            Live {
                device_claim: None,
                ..LIVE
            },
            empty,
            with_claim(DeviceClaim {
                sha256: [2; 32],
                ..CLAIM
            }),
            with_claim(DeviceClaim {
                issued_at: -1,
                ..CLAIM
            }),
            with_claim(DeviceClaim {
                issued_at: 11,
                ..CLAIM
            }),
            with_claim(DeviceClaim {
                expires_at: 10,
                ..CLAIM
            }),
            with_claim(DeviceClaim {
                expires_at: i64::MAX,
                ..CLAIM
            }),
        ] {
            assert_eq!(g.check(live, REQUEST, 10, authorized), Err(InvalidClaim));
        }
        assert_eq!(g.check(LIVE, REQUEST, 10, authorized), Ok(70));
    }

    #[test]
    fn replay_is_per_claim_and_only_expired_slots_are_reclaimed() {
        let mut g = guard();
        assert_eq!(g.check(LIVE, REQUEST, 0, authorized), Ok(60));
        assert_eq!(g.check(LIVE, REQUEST, 1, authorized), Err(Replay));
        let next = DeviceClaim {
            sha256: [2; 32],
            expires_at: 200,
            ..CLAIM
        };
        let request = Request {
            device_claim_sha256: next.sha256,
            ..REQUEST
        };
        assert_eq!(g.check(with_claim(next), request, 1, authorized), Ok(61));
        g.spent.resize_with(MAX_REPLAYS, || Receipt {
            digest: CtOutput::new([3; 32].into()),
            expires_at: 200,
        });
        let fresh = DeviceClaim {
            sha256: [4; 32],
            ..next
        };
        let new_request = Request {
            device_claim_sha256: fresh.sha256,
            ..REQUEST
        };
        assert_eq!(
            g.check(with_claim(fresh), new_request, 99, authorized),
            Err(Capacity)
        );
        assert_eq!(
            g.check(with_claim(fresh), new_request, 100, authorized),
            Ok(160)
        );
        assert_eq!(
            g.check(with_claim(next), request, 100, authorized),
            Err(Replay)
        );
        assert_eq!(g.spent.len(), MAX_REPLAYS);
    }
}
