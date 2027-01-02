//! One serialized Provision exchange per authenticated device binding. Supply
//! committed device facts separately from the request. Persist the issuer's
//! high-water mark, wipe history and terminal stops before replying. Replay
//! terminal evidence during recovery and discard outstanding policy challenges.
//! Never recreate a pending delivery from a client report or resume a wipe
//! after losing its correlation. Keep that enrollment fenced in the host.
//!
//! The host still checks compliance and commits ledger changes atomically.
//! A wipe ACK proves receipt only. It carries no command ID on the wire, so
//! retain the original delivery with the authenticated exchange. Never infer
//! it from the latest pending wipe. Only fixed outcomes are safe to log.
#![forbid(unsafe_code)]

use crate::eas_provision_nonce::MAX_TTL_SECS;
pub use crate::eas_settings_dev_info_guard::{Binding, Device};
use crate::exchange_mobile_policy::{State, WipeLevel};
use crate::remote_wipe_ledger::Wipe;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_http_wire::{
    eas_policy::ProvisionDoc,
    eas_provision::{PolicyKey, PolicyStatus},
    eas_sync::RemoteWipe,
};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::BTreeSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

// Security column of admin-identity's private PERM_CLASSES, including shared reads.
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

struct Admin<'a> {
    identity: (ActorId, Generation),
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    global_write: bool,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

/// Resolve fresh principals on every attempt. Admin authority is only for
/// recording an approved RemoteWipe delivery. It cannot stand in for the owner.
pub struct Access<'a> {
    identity: (ActorId, Generation),
    domain_id: Option<i64>,
    direct: bool,
    admin: Option<Admin<'a>>,
}

impl<'a> Access<'a> {
    pub fn for_user(user: &UserPrincipal) -> Self {
        Self {
            identity: (user.user(), user.generation()),
            domain_id: user.domain_id(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
            admin: None,
        }
    }

    pub fn for_admin(user: &UserPrincipal, admin: &'a AdminPrincipal) -> Self {
        Self {
            admin: Some(Admin {
                identity: (admin.actor(), admin.generation()),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                global_write: admin.global_any(&crate::MAM_WRITE),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }),
            ..Self::for_user(user)
        }
    }

    fn require_direct_user(&self, tenant: i64) -> Result<(), Denial> {
        if !self.direct || self.domain_id != Some(tenant) || self.identity.1 == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, binding: Binding, event: Event) -> Result<(), Denial> {
        let tenant = binding.tenant_id;
        self.require_direct_user(tenant)?;
        if !matches!(event, Event::Requested(_)) {
            if self.admin.is_some()
                || self.identity != (binding.enrollment.owner, binding.generation)
            {
                return Err(Denial::Forbidden);
            }
            return Ok(());
        }

        let admin = self.admin.ok_or(Denial::Forbidden)?;
        let [write] = crate::MAM_WRITE;
        if admin.identity != self.identity
            || admin.admin_scope != Some(tenant)
            || admin.roles != 1
            || !admin.unconfined
            || admin.global_write
            || admin
                .classes
                .is_none_or(|c| c.len() != 1 || !c.contains("security"))
            || admin.permissions.len() > SECURITY_PERMISSIONS.len()
            || !admin.permissions.contains(write)
            || admin.permissions.contains("users.impersonate")
            || admin
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub struct Restrictions {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub disabled: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Policy {
    pub tenant_id: i64,
    pub provision: ProvisionDoc,
    pub ack_ttl_secs: u32,
}

#[derive(Clone, Copy)]
pub struct Live {
    pub device: Device,
    pub restrictions: Restrictions,
    /// Current command from the authoritative wipe ledger. Resolve this
    /// independently of the delivery returned by the exchange.
    pub wipe: Option<Wipe>,
    pub policy: Policy,
}

/// Server correlation for a single transmission, including command generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Delivery {
    pub wipe: Wipe,
    pub sent_at: i64,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub event: Event,
}

/// Offer and final keys come from the local Provisioner. Supply no final
/// key for a negative policy acknowledgement. Hash the echoed key
/// as a big-endian u32. Wipe digests cover independently verified evidence
/// for the exact delivery. Never accept execution via a wire status.
#[derive(Clone, Copy)]
pub enum Event {
    Offer(PolicyKey),
    AckPolicy {
        key_sha256: [u8; 32],
        status: PolicyStatus,
        final_key: Option<PolicyKey>,
    },
    Requested(Delivery),
    Acknowledged {
        delivery: Delivery,
        success: bool,
        ack_sha256: [u8; 32],
    },
    Executed {
        delivery: Delivery,
        ack_sha256: [u8; 32],
        execution_sha256: [u8; 32],
    },
}

impl Event {
    fn delivery(self) -> Option<Delivery> {
        match self {
            Self::Offer(_) | Self::AckPolicy { .. } => None,
            Self::Requested(d)
            | Self::Acknowledged { delivery: d, .. }
            | Self::Executed { delivery: d, .. } => Some(d),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    BindingMismatch,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    WipePending,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    DeviceNotAllowed,
    InvalidPolicy,
    InvalidClock,
    InvalidKey,
    NotApplied,
    Expired,
    InvalidTransition,
    InvalidEvidence,
    Replay,
}

fn digest(bytes: [u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    let value = CtOutput::<Sha256>::new(bytes.into());
    if value == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidEvidence);
    }
    Ok(value)
}

struct Offer {
    policy: Policy,
    key: CtOutput<Sha256>,
    expires_at: i64,
}

enum WipePhase {
    Idle,
    Requested {
        delivery: Delivery,
        expires_at: i64,
    },
    Acknowledged {
        delivery: Delivery,
        ack: CtOutput<Sha256>,
    },
    Executed,
    Closed,
}

/// One live offer and one wipe per binding. The monotonic key floor replaces
/// an unbounded set of spent digests and survives expiry and replacement.
pub struct Guard {
    binding: Binding,
    last_now: i64,
    key_floor: u32,
    offer: Option<Offer>,
    closed: Option<Denial>,
    wipe: WipePhase,
}

impl Guard {
    fn matches_wipe(&self, wipe: Wipe) -> bool {
        wipe.binding.tenant_id == self.binding.tenant_id
            && wipe.binding.enrollment == self.binding.enrollment
    }

    /// Supply the durable last issued key, including temporary offers. None
    /// is reserved for a verified new partnership.
    pub fn new(binding: Binding, previous: Option<PolicyKey>) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::BindingMismatch);
        }
        if previous == Some(PolicyKey(0)) {
            return Err(Denial::InvalidKey);
        }
        Ok(Self {
            binding,
            last_now: 0,
            key_floor: previous.map_or(0, |key| key.0),
            offer: None,
            closed: None,
            wipe: WipePhase::Idle,
        })
    }

    /// Feed committed evidence even when no request or clock is available.
    /// A wipe fence permanently denies provisioning. Only a correlated wipe
    /// transition can proceed behind it. Transient state is checked in apply.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        let device = live.device;
        if device.binding != self.binding || live.wipe.is_some_and(|w| !self.matches_wipe(w)) {
            return Err(Denial::BindingMismatch);
        }
        let restrictions = live.restrictions;
        let executed = matches!(device.state, Some(State::WipeExecuted(_)))
            || device.remote_wipe == RemoteWipe::Wiped;
        let acked = matches!(device.state, Some(State::WipeAcknowledged(_)))
            || device.remote_wipe == RemoteWipe::Acked;
        let pending = live.wipe.is_some()
            || matches!(device.state, Some(State::WipeRequested(_)))
            || device.remote_wipe == RemoteWipe::Pending;
        let revoked = device.state == Some(State::Revoked);
        // External progress can close an exchange but cannot manufacture a
        // missing receipt. Never accept older projections after that point.
        let replaced = match self.wipe {
            WipePhase::Requested { delivery, .. } | WipePhase::Acknowledged { delivery, .. } => {
                live.wipe != Some(delivery.wipe)
            }
            _ => false,
        };
        if replaced
            || executed
            || (acked && !matches!(self.wipe, WipePhase::Acknowledged { .. }))
            || revoked
            || restrictions.disabled
            || matches!(
                device.state,
                Some(
                    State::WipeRequested(Some(WipeLevel::Account))
                        | State::WipeAcknowledged(WipeLevel::Account)
                )
            )
        {
            self.wipe = WipePhase::Closed;
        }
        for (present, reason) in [
            (restrictions.legal_hold, Denial::LegalHold),
            (restrictions.immutable, Denial::Immutable),
            (restrictions.locked, Denial::Locked),
            (restrictions.compromised, Denial::Compromised),
            (pending || acked || executed, Denial::WipePending),
            (revoked, Denial::Revoked),
            (restrictions.disabled, Denial::Disabled),
        ] {
            if present || self.closed == Some(reason) {
                self.closed = Some(reason);
                self.offer = None;
                return Err(reason);
            }
        }
        if device.state != Some(State::Allowed) {
            self.offer = None;
        }
        Ok(())
    }

    fn check_access(
        &mut self,
        live: Live,
        access: Access<'_>,
        request: Request,
        now: i64,
    ) -> Result<i64, Denial> {
        let delivery = request.event.delivery();
        if request.binding != self.binding || delivery.is_some_and(|d| !self.matches_wipe(d.wipe)) {
            return Err(Denial::BindingMismatch);
        }
        let lost_command = live.wipe.is_none()
            && matches!(
                self.wipe,
                WipePhase::Requested { .. } | WipePhase::Acknowledged { .. }
            );
        match self.observe(live) {
            Err(Denial::WipePending) if lost_command && delivery.is_some() => {
                access.authorize(self.binding, request.event)?;
                return Err(Denial::InvalidEvidence);
            }
            Err(Denial::WipePending)
                if delivery.is_some() && !matches!(self.wipe, WipePhase::Closed) => {}
            Err(Denial::WipePending) if matches!(self.wipe, WipePhase::Requested { .. }) => {
                // A delayed policy exchange still observes the live wipe deadline.
                if access.authorize(self.binding, request.event).is_ok() {
                    let _ = self.check_window(live.policy, request.event, now);
                }
                return Err(Denial::WipePending);
            }
            result => result?,
        }
        access.authorize(self.binding, request.event)?;
        // Record trusted deadlines even when transient evidence denies this exchange.
        let deadline = self.check_window(live.policy, request.event, now);
        if delivery.is_some() != live.wipe.is_some() {
            return Err(Denial::InvalidEvidence);
        }
        match live.device.state {
            Some(State::Quarantined) => Err(Denial::Quarantined),
            Some(State::Allowed) if delivery.is_none() => deadline,
            Some(State::WipeRequested(Some(WipeLevel::Device)))
                if matches!(
                    request.event,
                    Event::Requested(_) | Event::Acknowledged { .. }
                ) =>
            {
                deadline
            }
            Some(State::WipeAcknowledged(WipeLevel::Device))
                if matches!(request.event, Event::Executed { .. })
                    && live.device.remote_wipe != RemoteWipe::Pending =>
            {
                deadline
            }
            _ if delivery.is_some() => Err(Denial::InvalidTransition),
            _ => Err(Denial::DeviceNotAllowed),
        }
    }

    fn check_window(&mut self, policy: Policy, event: Event, now: i64) -> Result<i64, Denial> {
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_TTL_SECS).contains(&policy.ack_ttl_secs)
            || policy.provision.validate().is_err()
        {
            return Err(Denial::InvalidPolicy);
        }
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let deadline = now
            .checked_add(i64::from(policy.ack_ttl_secs))
            .ok_or(Denial::InvalidClock)?;
        // Trusted time fences rollback even on a failed echo. Reclaim the
        // challenge without ever lowering the durable issuance floor.
        self.last_now = now;
        if let Some(offer) = &self.offer {
            let expired = now >= offer.expires_at;
            if expired || offer.policy != policy {
                self.offer = None;
                if matches!(event, Event::AckPolicy { .. }) {
                    return Err(if expired {
                        Denial::Expired
                    } else {
                        Denial::InvalidPolicy
                    });
                }
            }
        }
        // Tightening a live window is irreversible, even if a later policy
        // would allow the same transmission to remain pending for longer.
        if let WipePhase::Requested {
            delivery,
            expires_at,
        } = &mut self.wipe
        {
            let limit = delivery
                .sent_at
                .checked_add(i64::from(policy.ack_ttl_secs))
                .ok_or(Denial::InvalidClock)?;
            *expires_at = (*expires_at).min(limit);
        }
        Ok(deadline)
    }

    /// Apply one event under the enrollment lock. Check the binding and
    /// authority before observing time. Never advance time from a bad policy.
    pub fn apply(
        &mut self,
        live: Live,
        access: Access<'_>,
        request: Request,
        now: i64,
    ) -> Result<(), Denial> {
        let deadline = self.check_access(live, access, request, now)?;
        let policy = live.policy;
        // A stale echo for this enrollment cannot undo a tighter live deadline.
        if request.event.delivery().map(|d| d.wipe) != live.wipe {
            return Err(Denial::InvalidEvidence);
        }
        match request.event {
            Event::Offer(key) => {
                if key.0 <= self.key_floor || key.0 == u32::MAX {
                    return Err(Denial::InvalidKey);
                }
                let key_digest = digest(Sha256::digest(key.0.to_be_bytes()).into())?;
                self.key_floor = key.0;
                self.offer = Some(Offer {
                    policy,
                    key: key_digest,
                    expires_at: deadline,
                });
            }
            Event::AckPolicy {
                key_sha256,
                status,
                final_key,
            } => {
                let offer = self.offer.as_ref().ok_or(Denial::Replay)?;
                if digest(key_sha256)? != offer.key {
                    return Err(Denial::InvalidKey);
                }
                // A matching negative status spends the challenge too.
                self.offer = None;
                if status != PolicyStatus::Applied {
                    return Err(Denial::NotApplied);
                }
                let final_key = final_key.ok_or(Denial::InvalidKey)?;
                if self.key_floor.checked_add(1) != Some(final_key.0) {
                    return Err(Denial::InvalidKey);
                }
                self.key_floor = final_key.0;
            }
            Event::Requested(sent) => {
                if sent.wipe.generation == 0
                    || sent.wipe.operation.0 == [0; 16]
                    || sent.wipe.level != WipeLevel::Device
                    || sent.sent_at != now
                {
                    return Err(Denial::InvalidEvidence);
                }
                match self.wipe {
                    WipePhase::Idle => {}
                    WipePhase::Requested {
                        delivery,
                        expires_at,
                    } if now >= expires_at && sent.wipe == delivery.wipe => {}
                    _ => return Err(Denial::Replay),
                }
                self.wipe = WipePhase::Requested {
                    delivery: sent,
                    expires_at: deadline,
                };
            }
            Event::Acknowledged {
                delivery,
                success,
                ack_sha256,
            } => {
                let WipePhase::Requested {
                    delivery: sent,
                    expires_at,
                } = self.wipe
                else {
                    return Err(Denial::InvalidTransition);
                };
                if sent != delivery || !success {
                    return Err(Denial::InvalidEvidence);
                }
                if now >= expires_at {
                    return Err(Denial::Expired);
                }
                self.wipe = WipePhase::Acknowledged {
                    delivery,
                    ack: digest(ack_sha256)?,
                };
            }
            Event::Executed {
                delivery,
                ack_sha256,
                execution_sha256,
            } => {
                let WipePhase::Acknowledged {
                    delivery: sent,
                    ref ack,
                } = self.wipe
                else {
                    return Err(Denial::InvalidTransition);
                };
                if sent != delivery
                    || digest(ack_sha256)? != *ack
                    || digest(execution_sha256)? == *ack
                {
                    return Err(Denial::InvalidEvidence);
                }
                self.wipe = WipePhase::Executed;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::Enrollment;
    use crate::remote_wipe_ledger;
    use setjoin_contracts::ids::OperationId;

    fn actor(n: i64) -> ActorId {
        ActorId::new(n).unwrap()
    }

    fn binding() -> Binding {
        Binding {
            tenant_id: 1,
            enrollment: Enrollment::new(actor(2), 3, 4).unwrap(),
            generation: Generation(5),
        }
    }

    fn live() -> Live {
        Live {
            device: Device {
                binding: binding(),
                state: Some(State::Allowed),
                remote_wipe: RemoteWipe::None,
            },
            restrictions: Restrictions::default(),
            wipe: None,
            policy: Policy {
                tenant_id: 1,
                ack_ttl_secs: 10,
                provision: ProvisionDoc {
                    min_pin_length: 6,
                    allow_simple_pin: false,
                    alphanumeric_min_groups: Some(2),
                    pin_expiration_days: 90,
                    max_failed_attempts: 5,
                    require_device_encryption: true,
                    max_inactivity_seconds: 300,
                },
            },
        }
    }

    fn owner() -> Access<'static> {
        Access {
            identity: (actor(2), Generation(5)),
            domain_id: Some(1),
            direct: true,
            admin: None,
        }
    }

    fn request(event: Event) -> Request {
        Request {
            binding: binding(),
            event,
        }
    }

    fn offer(k: u32) -> Request {
        request(Event::Offer(PolicyKey(k)))
    }

    fn ack(k: u32, next: u32) -> Request {
        request(Event::AckPolicy {
            key_sha256: Sha256::digest(k.to_be_bytes()).into(),
            status: PolicyStatus::Applied,
            final_key: Some(PolicyKey(next)),
        })
    }

    fn guard() -> Guard {
        Guard::new(binding(), None).unwrap()
    }

    #[test]
    fn binding_precedes_observation_and_every_denial() {
        let mut revoked = live();
        revoked.device.state = Some(State::Revoked);
        let mut quarantine = live();
        quarantine.device.state = Some(State::Quarantined);
        let mut g = guard();
        for other in [
            Binding {
                tenant_id: 9,
                ..binding()
            },
            Binding {
                enrollment: Enrollment::new(actor(9), 3, 4).unwrap(),
                ..binding()
            },
            Binding {
                enrollment: Enrollment::new(actor(2), 9, 4).unwrap(),
                ..binding()
            },
            Binding {
                enrollment: Enrollment::new(actor(2), 3, 9).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(9),
                ..binding()
            },
        ] {
            let foreign = Request {
                binding: other,
                ..offer(1)
            };
            let mut foreign_live = revoked;
            foreign_live.device.binding = other;
            assert_eq!(
                g.apply(foreign_live, owner(), offer(1), 1),
                Err(Denial::BindingMismatch)
            );
            for current in [revoked, quarantine] {
                assert_eq!(
                    g.apply(current, owner(), foreign, 1),
                    Err(Denial::BindingMismatch)
                );
            }
            let mut closed = guard();
            assert_eq!(closed.observe(revoked), Err(Denial::Revoked));
            assert_eq!(
                closed.apply(live(), owner(), foreign, 1),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(closed.observe(foreign_live), Err(Denial::BindingMismatch));
        }
        assert_eq!(g.apply(live(), owner(), offer(1), 0), Ok(()));
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert_eq!(
                Guard::new(invalid, None).err(),
                Some(Denial::BindingMismatch)
            );
        }
    }

    #[test]
    fn clockless_stops_upgrade_and_survive_stale_snapshots() {
        let mut g = guard();
        let mut facts = live();
        facts.policy.ack_ttl_secs = 0;
        facts.restrictions.disabled = true;
        assert_eq!(
            g.apply(
                facts,
                Access {
                    direct: false,
                    ..owner()
                },
                offer(1),
                i64::MAX
            ),
            Err(Denial::Disabled)
        );
        facts.device.state = Some(State::Revoked);
        assert_eq!(g.observe(facts), Err(Denial::Revoked));
        facts.device.remote_wipe = RemoteWipe::Pending;
        assert_eq!(g.observe(facts), Err(Denial::WipePending));
        for (restriction, reason) in [
            (
                Restrictions {
                    compromised: true,
                    ..Default::default()
                },
                Denial::Compromised,
            ),
            (
                Restrictions {
                    locked: true,
                    ..Default::default()
                },
                Denial::Locked,
            ),
            (
                Restrictions {
                    immutable: true,
                    ..Default::default()
                },
                Denial::Immutable,
            ),
            (
                Restrictions {
                    legal_hold: true,
                    ..Default::default()
                },
                Denial::LegalHold,
            ),
        ] {
            assert_eq!(
                g.observe(Live {
                    restrictions: restriction,
                    ..facts
                }),
                Err(reason)
            );
            assert_eq!(g.apply(live(), owner(), offer(1), 0), Err(reason));
        }
        assert_eq!(g.last_now, 0);
    }

    #[test]
    fn require_direct_owner_before_transient_or_invalid_inputs() {
        let mut g = guard();
        let mut bad = live();
        bad.policy.ack_ttl_secs = 0;
        bad.device.state = Some(State::Quarantined);
        for access in [
            Access {
                direct: false,
                ..owner()
            },
            Access {
                domain_id: None,
                ..owner()
            },
            Access {
                domain_id: Some(2),
                ..owner()
            },
            Access {
                identity: (actor(3), Generation(5)),
                ..owner()
            },
            Access {
                identity: (actor(2), Generation(0)),
                ..owner()
            },
            Access {
                identity: (actor(2), Generation(6)),
                ..owner()
            },
        ] {
            assert_eq!(
                g.apply(bad, access, offer(2), i64::MAX),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(g.apply(bad, owner(), offer(2), 0), Err(Denial::Quarantined));
        for state in [None, Some(State::Blocked)] {
            bad.device.state = state;
            assert_eq!(
                g.apply(bad, owner(), offer(2), 1),
                Err(Denial::DeviceNotAllowed)
            );
        }
        assert_eq!(g.apply(live(), owner(), offer(1), 0), Ok(()));
    }

    #[test]
    fn invalid_policy_or_clock_cannot_poison_rotation_or_rollback_expiry() {
        let mut g = guard();
        g.apply(live(), owner(), offer(2), 10).unwrap();
        let mut bad = live();
        bad.policy.provision.min_pin_length = 0;
        assert_eq!(
            g.apply(bad, owner(), offer(999), 500),
            Err(Denial::InvalidPolicy)
        );
        for now in [i64::MIN, -1, 9, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                g.apply(live(), owner(), offer(999), now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(g.apply(live(), owner(), ack(2, 3), 19), Ok(()));
        g.apply(live(), owner(), offer(4), 20).unwrap();
        assert_eq!(
            g.apply(live(), owner(), ack(4, 5), 30),
            Err(Denial::Expired)
        );
        assert_eq!(
            g.apply(live(), owner(), ack(4, 5), 29),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            g.apply(live(), owner(), offer(4), 31),
            Err(Denial::InvalidKey)
        );
        assert_eq!(g.apply(live(), owner(), offer(5), 31), Ok(()));
    }

    #[test]
    fn only_the_current_offer_rotates_once_and_recovery_keeps_the_floor() {
        assert_eq!(
            Guard::new(binding(), Some(PolicyKey(0))).err(),
            Some(Denial::InvalidKey)
        );
        let mut g = Guard::new(binding(), Some(PolicyKey(7))).unwrap();
        for k in [0, 1, 7, u32::MAX] {
            assert_eq!(
                g.apply(live(), owner(), offer(k), 0),
                Err(Denial::InvalidKey)
            );
        }
        g.apply(live(), owner(), offer(8), 0).unwrap();
        g.apply(live(), owner(), offer(9), 0).unwrap();
        assert_eq!(
            g.apply(live(), owner(), ack(8, 9), 1),
            Err(Denial::InvalidKey)
        );
        let zero = request(Event::AckPolicy {
            key_sha256: [0; 32],
            status: PolicyStatus::Applied,
            final_key: Some(PolicyKey(10)),
        });
        assert_eq!(
            g.apply(live(), owner(), zero, 1),
            Err(Denial::InvalidEvidence)
        );
        assert_eq!(g.apply(live(), owner(), ack(9, 10), 1), Ok(()));
        assert_eq!(g.apply(live(), owner(), ack(9, 10), 1), Err(Denial::Replay));
        assert_eq!(
            g.apply(live(), owner(), offer(10), 1),
            Err(Denial::InvalidKey)
        );
        g.apply(live(), owner(), offer(u32::MAX - 1), 1).unwrap();
        g.apply(live(), owner(), ack(u32::MAX - 1, u32::MAX), 2)
            .unwrap();
        assert_eq!(
            g.apply(live(), owner(), offer(1), 2),
            Err(Denial::InvalidKey)
        );
    }

    #[test]
    fn temporary_access_loss_requires_a_fresh_offer_even_under_the_same_policy() {
        for (state, denial) in [
            (Some(State::Blocked), Denial::DeviceNotAllowed),
            (Some(State::Quarantined), Denial::Quarantined),
            (None, Denial::DeviceNotAllowed),
        ] {
            let mut g = guard();
            g.apply(live(), owner(), offer(1), 10).unwrap();
            let mut denied = live();
            denied.device.state = state;
            assert_eq!(g.apply(denied, owner(), ack(1, 2), 11), Err(denial));
            assert_eq!(g.apply(live(), owner(), ack(1, 2), 12), Err(Denial::Replay));
            assert_eq!(
                g.apply(live(), owner(), offer(1), 12),
                Err(Denial::InvalidKey)
            );
            assert_eq!(g.apply(live(), owner(), offer(2), 12), Ok(()));
            assert_eq!(g.apply(live(), owner(), ack(2, 3), 13), Ok(()));
        }
    }

    #[test]
    fn blocked_device_cannot_restore_an_offer_after_policy_change() {
        let mut g = guard();
        g.apply(live(), owner(), offer(1), 10).unwrap();
        let mut blocked = live();
        blocked.device.state = Some(State::Blocked);
        blocked.policy.provision.min_pin_length = 8;
        assert_eq!(
            g.apply(blocked, owner(), ack(1, 2), 11),
            Err(Denial::DeviceNotAllowed)
        );
        assert_eq!(g.apply(live(), owner(), ack(1, 2), 12), Err(Denial::Replay));
    }

    #[test]
    fn policy_change_negative_status_and_invalid_successor_spend_the_offer() {
        let mut changed = live();
        changed.policy.provision.min_pin_length = 8;
        let negative = request(Event::AckPolicy {
            key_sha256: Sha256::digest(1u32.to_be_bytes()).into(),
            status: PolicyStatus::PartiallyApplied,
            final_key: None,
        });
        for (facts, attempt, denial) in [
            (changed, ack(1, 2), Denial::InvalidPolicy),
            (live(), negative, Denial::NotApplied),
            (live(), ack(1, 0), Denial::InvalidKey),
            (live(), ack(1, 1), Denial::InvalidKey),
            (live(), ack(1, 3), Denial::InvalidKey),
        ] {
            let mut g = guard();
            g.apply(live(), owner(), offer(1), 1).unwrap();
            assert_eq!(g.apply(facts, owner(), attempt, 2), Err(denial));
            assert_eq!(g.apply(live(), owner(), ack(1, 2), 2), Err(Denial::Replay));
        }
    }

    fn pending() -> Live {
        let mut current = live();
        current.wipe = Some(sent().wipe);
        current.device.state = Some(State::WipeRequested(Some(WipeLevel::Device)));
        current.device.remote_wipe = RemoteWipe::Pending;
        current
    }

    fn sent() -> Delivery {
        Delivery {
            wipe: Wipe {
                binding: remote_wipe_ledger::Binding {
                    tenant_id: 1,
                    enrollment: binding().enrollment,
                },
                generation: 7,
                operation: OperationId([5; 16]),
                level: WipeLevel::Device,
            },
            sent_at: 10,
        }
    }

    fn admin<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Access<'a> {
        let identity = (actor(6), Generation(8));
        Access {
            identity,
            admin: Some(Admin {
                identity,
                admin_scope: Some(1),
                roles: 1,
                unconfined: true,
                global_write: false,
                classes: Some(classes),
                permissions,
            }),
            ..owner()
        }
    }

    fn deliver(g: &mut Guard, d: Delivery) -> Result<(), Denial> {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["mam.write".to_owned()]);
        g.apply(
            pending(),
            admin(&classes, &permissions),
            request(Event::Requested(d)),
            d.sent_at,
        )
    }

    fn receipt(delivery: Delivery) -> Request {
        request(Event::Acknowledged {
            delivery,
            success: true,
            ack_sha256: [1; 32],
        })
    }

    #[test]
    fn security_permissions_match_the_canonical_catalog() {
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
    fn delivery_requires_unspliced_single_tenant_security_authority() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect();
        let mixed = BTreeSet::from(["security".to_owned(), "audit".to_owned()]);
        let mut bad = pending();
        bad.policy.ack_ttl_secs = 0;
        let mut g = guard();
        let req = request(Event::Requested(sent()));
        let base = || admin(&classes, &permissions);
        assert_eq!(g.apply(bad, owner(), req, -1), Err(Denial::Forbidden));
        for i in 0..9 {
            let mut access = base();
            let grant = access.admin.as_mut().unwrap();
            match i {
                0 => grant.roles = 2,
                1 => grant.admin_scope = None,
                2 => grant.admin_scope = Some(2),
                3 => grant.global_write = true,
                4 => grant.unconfined = false,
                5 => grant.classes = None,
                6 => grant.classes = Some(&mixed),
                7 => grant.identity.1 = Generation(9),
                _ => access.domain_id = None,
            }
            assert_eq!(g.apply(bad, access, req, -1), Err(Denial::Forbidden));
        }
        for extra in ["users.impersonate", "mam.read", "unknown"] {
            let grants = BTreeSet::from(["mam.write".to_owned(), extra.to_owned()]);
            assert_eq!(
                g.apply(bad, admin(&classes, &grants), req, -1),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(g.apply(pending(), base(), req, 10), Ok(()));
        assert_eq!(
            g.apply(pending(), base(), receipt(sent()), 10),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn wipe_receipt_and_execution_are_distinct_single_use_transitions() {
        let mut g = guard();
        let d = sent();
        let execution = |ack, proof| {
            request(Event::Executed {
                delivery: d,
                ack_sha256: [ack; 32],
                execution_sha256: [proof; 32],
            })
        };
        assert_eq!(
            g.apply(pending(), owner(), receipt(d), 10),
            Err(Denial::InvalidTransition)
        );
        deliver(&mut g, d).unwrap();
        assert_eq!(deliver(&mut g, d), Err(Denial::Replay));
        assert_eq!(
            g.apply(pending(), owner(), execution(1, 2), 10),
            Err(Denial::InvalidTransition)
        );
        for (success, digest) in [(false, 1), (true, 0)] {
            let failed = request(Event::Acknowledged {
                delivery: d,
                success,
                ack_sha256: [digest; 32],
            });
            assert_eq!(
                g.apply(pending(), owner(), failed, 10),
                Err(Denial::InvalidEvidence)
            );
        }
        let mut other = d;
        other.wipe.operation = OperationId([9; 16]);
        assert_eq!(
            g.apply(pending(), owner(), receipt(other), 11),
            Err(Denial::InvalidEvidence)
        );
        g.apply(pending(), owner(), receipt(d), 11).unwrap();
        assert_eq!(
            g.apply(pending(), owner(), receipt(d), 11),
            Err(Denial::InvalidTransition)
        );
        let mut acked = pending();
        acked.device.state = Some(State::WipeAcknowledged(WipeLevel::Device));
        acked.device.remote_wipe = RemoteWipe::Acked;
        for (ack, proof) in [(0, 2), (2, 3), (1, 0), (1, 1)] {
            assert_eq!(
                g.apply(acked, owner(), execution(ack, proof), 12),
                Err(Denial::InvalidEvidence)
            );
        }
        assert_eq!(g.apply(acked, owner(), execution(1, 2), 12), Ok(()));
        assert_eq!(
            g.apply(acked, owner(), execution(1, 2), 12),
            Err(Denial::WipePending)
        );
        assert_eq!(
            g.apply(live(), owner(), offer(1), 13),
            Err(Denial::WipePending)
        );
    }

    #[test]
    fn expiry_requires_a_new_delivery_for_the_same_command() {
        let mut g = guard();
        let d = sent();
        deliver(&mut g, d).unwrap();
        let mut other = d;
        other.wipe.binding.tenant_id = 8;
        assert_eq!(
            g.apply(pending(), owner(), receipt(other), i64::MAX),
            Err(Denial::BindingMismatch)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(d), 20),
            Err(Denial::Expired)
        );
        let retry = Delivery { sent_at: 20, ..d };
        let mut swapped = retry;
        swapped.wipe.generation = 8;
        assert_eq!(deliver(&mut g, swapped), Err(Denial::InvalidEvidence));
        deliver(&mut g, retry).unwrap();
        assert_eq!(
            g.apply(pending(), owner(), receipt(d), 21),
            Err(Denial::InvalidEvidence)
        );
        assert_eq!(g.apply(pending(), owner(), receipt(retry), 21), Ok(()));
    }

    #[test]
    fn missing_device_state_cannot_revive_a_wipe_delivery() {
        let mut g = guard();
        deliver(&mut g, sent()).unwrap();
        let mut missing = pending();
        missing.device.state = None;
        missing.policy.ack_ttl_secs = 2;
        assert_eq!(
            g.apply(missing, owner(), receipt(sent()), 12),
            Err(Denial::InvalidTransition)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 11),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 13),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn stale_wipe_echo_cannot_hide_expiry_or_a_tighter_deadline() {
        let mut g = guard();
        deliver(&mut g, sent()).unwrap();
        let mut shorter = pending();
        shorter.policy.ack_ttl_secs = 2;
        let mut stale = sent();
        stale.wipe.generation -= 1;
        assert_eq!(
            g.apply(shorter, owner(), receipt(stale), 12),
            Err(Denial::InvalidEvidence)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 11),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 12),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn delayed_policy_ack_cannot_hide_a_tighter_wipe_deadline() {
        let mut g = guard();
        g.apply(live(), owner(), offer(1), 9).unwrap();
        deliver(&mut g, sent()).unwrap();
        let mut shorter = pending();
        shorter.policy.ack_ttl_secs = 2;
        assert_eq!(
            g.apply(shorter, owner(), ack(1, 2), 12),
            Err(Denial::WipePending)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 11),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 13),
            Err(Denial::Expired)
        );
    }

    #[test]
    fn foreign_policy_ack_cannot_change_a_wipe_deadline() {
        let mut g = guard();
        deliver(&mut g, sent()).unwrap();
        let mut shorter = pending();
        shorter.policy.ack_ttl_secs = 2;
        let foreign = Access {
            domain_id: Some(2),
            ..owner()
        };
        assert_eq!(
            g.apply(shorter, foreign, ack(1, 2), 14),
            Err(Denial::WipePending)
        );
        assert_eq!(g.apply(pending(), owner(), receipt(sent()), 13), Ok(()));
    }

    #[test]
    fn tightening_a_wipe_deadline_cannot_be_undone() {
        let mut g = guard();
        deliver(&mut g, sent()).unwrap();
        let mut shorter = pending();
        shorter.policy.ack_ttl_secs = 2;
        assert_eq!(
            g.apply(shorter, owner(), receipt(sent()), 12),
            Err(Denial::Expired)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 13),
            Err(Denial::Expired)
        );
        let retry = Delivery {
            sent_at: 14,
            ..sent()
        };
        deliver(&mut g, retry).unwrap();
        assert_eq!(g.apply(pending(), owner(), receipt(retry), 14), Ok(()));
    }

    #[test]
    fn losing_the_ledger_command_prevents_stale_receipt_and_execution() {
        let mut g = guard();
        deliver(&mut g, sent()).unwrap();
        assert_eq!(g.observe(live()), Err(Denial::WipePending));
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 11),
            Err(Denial::WipePending)
        );

        let mut g = guard();
        deliver(&mut g, sent()).unwrap();
        g.apply(pending(), owner(), receipt(sent()), 11).unwrap();
        let mut acked = pending();
        acked.device.state = Some(State::WipeAcknowledged(WipeLevel::Device));
        acked.device.remote_wipe = RemoteWipe::Acked;
        assert_eq!(
            g.observe(Live {
                wipe: None,
                ..acked
            }),
            Err(Denial::WipePending)
        );
        let execution = request(Event::Executed {
            delivery: sent(),
            ack_sha256: [1; 32],
            execution_sha256: [2; 32],
        });
        assert_eq!(
            g.apply(acked, owner(), execution, 12),
            Err(Denial::WipePending)
        );
    }

    #[test]
    fn a_replaced_command_cannot_be_acknowledged_by_replaying_the_old_snapshot() {
        let mut g = guard();
        deliver(&mut g, sent()).unwrap();
        let mut current = pending();
        current.wipe = None;
        assert_eq!(
            g.apply(current, owner(), receipt(sent()), 11),
            Err(Denial::InvalidEvidence)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 11),
            Err(Denial::WipePending)
        );
        let mut g = guard();
        deliver(&mut g, sent()).unwrap();
        current.wipe = Some(Wipe {
            generation: 8,
            ..sent().wipe
        });
        assert_eq!(
            g.apply(current, owner(), receipt(sent()), 11),
            Err(Denial::WipePending)
        );
        assert_eq!(
            g.apply(pending(), owner(), receipt(sent()), 11),
            Err(Denial::WipePending)
        );
    }

    #[test]
    fn ledger_only_wipe_evidence_fences_only_its_binding() {
        let mut g = guard();
        let mut wipe = sent().wipe;
        wipe.binding.tenant_id = 9;
        assert_eq!(
            g.observe(Live {
                wipe: Some(wipe),
                ..live()
            }),
            Err(Denial::BindingMismatch)
        );
        g.apply(live(), owner(), offer(1), 0).unwrap();
        let current = Live {
            wipe: Some(sent().wipe),
            ..live()
        };
        assert_eq!(
            g.apply(current, owner(), ack(1, 2), i64::MAX),
            Err(Denial::WipePending)
        );
        assert_eq!(
            g.apply(live(), owner(), ack(1, 2), 1),
            Err(Denial::WipePending)
        );
        let mut other = guard();
        other.apply(live(), owner(), offer(1), 0).unwrap();
        assert_eq!(other.apply(live(), owner(), ack(1, 2), 1), Ok(()));
    }

    #[test]
    fn later_committed_wipe_evidence_prevents_rollback() {
        for remote_wipe in [RemoteWipe::Acked, RemoteWipe::Wiped] {
            let mut g = guard();
            deliver(&mut g, sent()).unwrap();
            let device = Device {
                remote_wipe,
                ..live().device
            };
            assert_eq!(
                g.observe(Live { device, ..live() }),
                Err(Denial::WipePending)
            );
            assert_eq!(
                g.apply(pending(), owner(), receipt(sent()), 11),
                Err(Denial::WipePending)
            );
        }
    }
}
