//! Serialize one guard per authoritative enrollment. Resolve the tenant policy,
//! scope (including bulk fan-out), live principals and device independently of
//! client fields. Persist the fence with the request and replay terminal device
//! evidence before serving traffic after restart. A fence alone never authorizes
//! sending a destructive command.
//!
//! Keep the delivery handle with the authenticated Provision exchange. A bare
//! wire status cannot identify a command. Reject uncorrelated replies, never
//! substitute the latest delivery. Receipt does not prove execution or restore
//! access. Signed evidence is handled separately by eas_wipe_proof_guard.
#![forbid(unsafe_code)]

pub use crate::eas_ping_backoff_guard::Device;
use crate::eas_provision_nonce::MAX_TTL_SECS;
use crate::exchange_mobile_policy::{State, WipeLevel};
use crate::remote_wipe_ledger::{Binding, Wipe};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use setjoin_http_wire::eas_sync::RemoteWipe;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    RemoteWipe,
    AccountOnlyWipe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Single,
    TenantBulk,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub require_dual_approval: bool,
    /// Inclusive range 1..=MAX_TTL_SECS. Applies only to delivery.
    pub ack_ttl_secs: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidCommand,
    InvalidPolicy,
    ApprovalRequired,
    BindingMismatch,
    MissingEvidence,
    Fenced,
    InvalidClock,
    NoDelivery,
    InvalidAck,
    Expired,
    Replay,
}

/// A single-use vote for one exact server-issued operation. Resolve both
/// votes from live sessions at submission, including on retries.
pub struct Approval {
    actor: ActorId,
    admin: bool,
    wipe: Wipe,
    scope: Scope,
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
    tenant: Option<i64>,
    binding: Binding,
) -> Result<(), Denial> {
    if guest
        || impersonator.is_some()
        || agent_grant.is_some()
        || binding.tenant_id <= 0
        || tenant != Some(binding.tenant_id)
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

impl Approval {
    pub fn owner(user: &UserPrincipal, wipe: Wipe) -> Result<Self, Denial> {
        Self::direct(user, wipe)?;
        Self::for_owner(user.user(), wipe)
    }

    pub fn admin(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        wipe: Wipe,
        scope: Scope,
    ) -> Result<Self, Denial> {
        Self::direct(user, wipe)?;
        Self::for_admin(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            |required| admin.require_global_permission(required).is_ok(),
            wipe,
            scope,
        )
    }

    fn direct(user: &UserPrincipal, wipe: Wipe) -> Result<(), Denial> {
        require_direct_user(
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
            user.domain_id(),
            wipe.binding,
        )
    }

    fn for_owner(actor: ActorId, wipe: Wipe) -> Result<Self, Denial> {
        if actor != wipe.binding.enrollment.owner {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            actor,
            admin: false,
            wipe,
            scope: Scope::Single,
        })
    }

    fn for_admin(
        user: (ActorId, Generation),
        admin: (ActorId, Generation),
        has_global: impl FnOnce(&[&str]) -> bool,
        wipe: Wipe,
        scope: Scope,
    ) -> Result<Self, Denial> {
        // A scoped grant cannot establish reach from a tenant ID alone.
        if user != admin || !has_global(&crate::MAM_WRITE) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            actor: user.0,
            admin: true,
            wipe,
            scope,
        })
    }

    fn check(&self, policy: Policy, scope: Scope, second: Option<Self>) -> Result<(), Denial> {
        if self.wipe.generation == 0 || self.wipe.operation.0 == [0; 16] {
            return Err(Denial::InvalidCommand);
        }
        let bulk = scope == Scope::TenantBulk;
        if scope != self.scope || (bulk && !self.admin) {
            return Err(Denial::Forbidden);
        }
        if let Some(other) = second {
            if !other.admin
                || other.actor == self.actor
                || other.wipe != self.wipe
                || other.scope != scope
            {
                return Err(Denial::ApprovalRequired);
            }
        } else if bulk || policy.require_dual_approval {
            return Err(Denial::ApprovalRequired);
        }
        Ok(())
    }
}

/// Server-side correlation only. No identity, operation or timing data in Debug.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Delivery {
    wipe: Wipe,
    issued_at: i64,
    expires_at: i64,
}

impl Delivery {
    pub fn command(self) -> Command {
        match self.wipe.level {
            WipeLevel::Device => Command::RemoteWipe,
            WipeLevel::Account => Command::AccountOnlyWipe,
        }
    }
}

enum Phase {
    Idle,
    Requested(Wipe),
    Delivered(Delivery),
    Acknowledged,
    Closed,
}

pub struct Guard {
    binding: Binding,
    phase: Phase,
    ack_ttl_secs: u32,
    last_seen: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 {
            return Err(Denial::BindingMismatch);
        }
        Ok(Self {
            binding,
            phase: Phase::Idle,
            ack_ttl_secs: 0,
            last_seen: 0,
        })
    }

    /// This guard only adds restrictions. An idle guard grants no access.
    pub fn is_fenced(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    /// Feed committed changes even outside Provision. Matching terminal facts
    /// take effect before any clock, policy, approval or echo validation.
    pub fn observe(&mut self, device: Device) -> Result<(), Denial> {
        if device.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        let pending = match self.phase {
            Phase::Requested(wipe) | Phase::Delivered(Delivery { wipe, .. }) => Some(wipe.level),
            _ => None,
        };
        let close = match device.state {
            Some(State::Revoked | State::WipeAcknowledged(_) | State::WipeExecuted(_)) => true,
            Some(State::WipeRequested(level)) => {
                pending.is_none() || level.is_some_and(|l| Some(l) != pending)
            }
            _ => false,
        } || match device.remote_wipe {
            RemoteWipe::Acked | RemoteWipe::Wiped => true,
            RemoteWipe::Pending => pending.is_none(),
            RemoteWipe::None => false,
        };
        if close {
            self.phase = Phase::Closed;
        }
        Ok(())
    }

    /// Accept exactly one request. Use the originating operation's scope
    /// for every member of a batch. The access fence has no clock or expiry.
    /// Persist it even on InvalidPolicy: an authorized wipe with an invalid
    /// acknowledgement window closes access without permitting delivery.
    pub fn request(
        &mut self,
        device: Device,
        policy: Policy,
        scope: Scope,
        first: Approval,
        second: Option<Approval>,
    ) -> Result<(), Denial> {
        self.observe(device)?;
        if policy.tenant_id != self.binding.tenant_id || first.wipe.binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        first.check(policy, scope, second)?;
        if self.is_fenced() {
            return Err(Denial::Fenced);
        }
        if device.state.is_none() {
            return Err(Denial::MissingEvidence);
        }
        if !(1..=MAX_TTL_SECS).contains(&policy.ack_ttl_secs) {
            self.phase = Phase::Closed;
            return Err(Denial::InvalidPolicy);
        }
        self.ack_ttl_secs = policy.ack_ttl_secs;
        self.phase = Phase::Requested(first.wipe);
        Ok(())
    }

    fn check_exchange(
        &mut self,
        device: Device,
        echo: Option<Delivery>,
        now: i64,
    ) -> Result<i64, Denial> {
        self.observe(device)?;
        if echo.is_some_and(|sent| sent.wipe.binding != self.binding) {
            return Err(Denial::BindingMismatch);
        }
        if now < self.last_seen {
            return Err(Denial::InvalidClock);
        }
        let deadline = now
            .checked_add(i64::from(self.ack_ttl_secs))
            .ok_or(Denial::InvalidClock)?;
        // Missing device state cannot turn back a delivered command's clock.
        if matches!(self.phase, Phase::Delivered(_)) {
            self.last_seen = now;
        }
        if device.state.is_none() {
            return Err(Denial::MissingEvidence);
        }
        match self.phase {
            Phase::Idle => Err(Denial::NoDelivery),
            Phase::Closed => Err(Denial::Fenced),
            Phase::Acknowledged => Err(Denial::Replay),
            Phase::Requested(_) | Phase::Delivered(_) => Ok(deadline),
        }
    }

    /// Record before transmission. Retries cannot extend a live window.
    /// Once expired, only a fresh exchange can acknowledge the same wipe.
    pub fn deliver(&mut self, device: Device, now: i64) -> Result<Delivery, Denial> {
        let expires_at = self.check_exchange(device, None, now)?;
        let wipe = match self.phase {
            Phase::Requested(wipe) => wipe,
            Phase::Delivered(sent) if now < sent.expires_at => return Ok(sent),
            Phase::Delivered(sent) => sent.wipe,
            _ => return Err(Denial::NoDelivery),
        };
        let sent = Delivery {
            wipe,
            issued_at: now,
            expires_at,
        };
        self.last_seen = now;
        self.phase = Phase::Delivered(sent);
        Ok(sent)
    }

    /// Accept successful receipt once, from the original authenticated
    /// exchange. Even a failed echo must not allow rollback across expiry.
    pub fn acknowledge(
        &mut self,
        device: Device,
        delivery: Delivery,
        command: Command,
        success: bool,
        now: i64,
    ) -> Result<(), Denial> {
        self.check_exchange(device, Some(delivery), now)?;
        let Phase::Delivered(sent) = self.phase else {
            return Err(Denial::NoDelivery);
        };
        if now >= sent.expires_at {
            return Err(Denial::Expired);
        }
        if delivery != sent || command != sent.command() || !success {
            return Err(Denial::InvalidAck);
        }
        self.phase = Phase::Acknowledged;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_mobile_policy::Enrollment;
    use setjoin_contracts::ids::OperationId;
    use Command::{AccountOnlyWipe, RemoteWipe as FullWipe};
    use Scope::{Single, TenantBulk};

    const POLICY: Policy = Policy {
        tenant_id: 1,
        require_dual_approval: false,
        ack_ttl_secs: 30,
    };

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn binding(tenant_id: i64, owner: i64, device: i64, generation: u64) -> Binding {
        Binding {
            tenant_id,
            enrollment: Enrollment::new(actor(owner), device, generation).unwrap(),
        }
    }

    fn live() -> Device {
        Device {
            binding: binding(1, 2, 3, 4),
            state: Some(State::Allowed),
            remote_wipe: RemoteWipe::None,
        }
    }

    fn wipe() -> Wipe {
        Wipe {
            binding: live().binding,
            operation: OperationId([7; 16]),
            generation: 1,
            level: WipeLevel::Account,
        }
    }

    fn admin(id: i64, target: Wipe, scope: Scope) -> Approval {
        let session = (actor(id), Generation(9));
        Approval::for_admin(
            session,
            session,
            |required| required == ["mam.write"],
            target,
            scope,
        )
        .unwrap()
    }

    fn owner(target: Wipe) -> Approval {
        Approval::for_owner(actor(2), target).unwrap()
    }

    fn fresh() -> Guard {
        Guard::new(live().binding).unwrap()
    }

    fn requested() -> Guard {
        let mut guard = fresh();
        guard
            .request(live(), POLICY, Single, owner(wipe()), None)
            .unwrap();
        assert!(guard.is_fenced());
        guard
    }

    #[test]
    fn only_direct_same_tenant_principals_and_exact_write_grant() {
        let target = wipe();
        for (guest, impersonator, agent, tenant) in [
            (true, None, None, Some(1)),
            (false, Some(actor(2)), None, Some(1)),
            (false, None, Some(""), Some(1)),
            (false, None, None, None),
            (false, None, None, Some(2)),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, agent, tenant, target.binding),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            require_direct_user(false, None, None, Some(1), target.binding),
            Ok(())
        );
        assert!(matches!(
            Approval::for_owner(actor(3), target),
            Err(Denial::Forbidden)
        ));
        let user = (actor(7), Generation(1));
        for other in [(actor(8), Generation(1)), (actor(7), Generation(2))] {
            assert!(matches!(
                Approval::for_admin(user, other, |_| panic!("grant lookup"), target, Single),
                Err(Denial::Forbidden)
            ));
        }
        assert!(matches!(
            Approval::for_admin(
                user,
                user,
                |required| required.contains(&"mam.read"),
                target,
                Single
            ),
            Err(Denial::Forbidden)
        ));
    }

    #[test]
    fn bulk_requires_two_distinct_admins_even_with_single_approval_policy() {
        let mut guard = fresh();
        let target = wipe();
        for second in [
            None,
            Some(admin(7, target, TenantBulk)),
            Some(admin(8, target, Single)),
            Some(owner(target)),
            Some(admin(
                8,
                Wipe {
                    level: WipeLevel::Device,
                    ..target
                },
                TenantBulk,
            )),
            Some(admin(
                8,
                Wipe {
                    generation: 2,
                    ..target
                },
                TenantBulk,
            )),
            Some(admin(
                8,
                Wipe {
                    operation: OperationId([8; 16]),
                    ..target
                },
                TenantBulk,
            )),
            Some(admin(
                8,
                Wipe {
                    binding: binding(2, 2, 3, 4),
                    ..target
                },
                TenantBulk,
            )),
        ] {
            assert_eq!(
                guard.request(
                    live(),
                    POLICY,
                    TenantBulk,
                    admin(7, target, TenantBulk),
                    second
                ),
                Err(Denial::ApprovalRequired)
            );
            assert!(!guard.is_fenced());
        }
        for first in [owner(target), admin(7, target, Single)] {
            assert_eq!(
                guard.request(live(), POLICY, TenantBulk, first, None),
                Err(Denial::Forbidden)
            );
        }
        guard
            .request(
                live(),
                POLICY,
                TenantBulk,
                admin(7, target, TenantBulk),
                Some(admin(8, target, TenantBulk)),
            )
            .unwrap();
        assert!(guard.is_fenced());
    }

    #[test]
    fn single_policy_and_optional_votes_cannot_bypass_separation() {
        let policy = Policy {
            require_dual_approval: true,
            ..POLICY
        };
        let mut guard = fresh();
        for first in [owner(wipe()), admin(7, wipe(), Single)] {
            assert_eq!(
                guard.request(live(), policy, Single, first, None),
                Err(Denial::ApprovalRequired)
            );
        }
        assert_eq!(
            guard.request(
                live(),
                POLICY,
                Single,
                owner(wipe()),
                Some(admin(2, wipe(), Single))
            ),
            Err(Denial::ApprovalRequired)
        );
        assert!(!guard.is_fenced());
        guard
            .request(
                live(),
                policy,
                Single,
                owner(wipe()),
                Some(admin(7, wipe(), Single)),
            )
            .unwrap();
        assert!(guard.is_fenced());
    }

    #[test]
    fn invalid_ack_policy_blocks_delivery_but_never_suppresses_an_authorized_fence() {
        for ack_ttl_secs in [0, MAX_TTL_SECS + 1, u32::MAX] {
            let mut guard = fresh();
            let policy = Policy {
                ack_ttl_secs,
                ..POLICY
            };
            assert_eq!(
                guard.request(
                    live(),
                    policy,
                    TenantBulk,
                    admin(7, wipe(), TenantBulk),
                    None
                ),
                Err(Denial::ApprovalRequired)
            );
            assert!(!guard.is_fenced());
            assert_eq!(
                guard.request(live(), policy, Single, owner(wipe()), None),
                Err(Denial::InvalidPolicy)
            );
            assert!(guard.is_fenced());
            assert!(matches!(guard.deliver(live(), 0), Err(Denial::Fenced)));
            assert_eq!(
                guard.request(live(), POLICY, Single, owner(wipe()), None),
                Err(Denial::Fenced)
            );
        }
    }

    #[test]
    fn invalid_inputs_do_not_arm_or_replace_a_command() {
        let mut guard = fresh();
        assert!(matches!(
            Guard::new(binding(0, 2, 3, 4)),
            Err(Denial::BindingMismatch)
        ));
        let foreign = Policy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.request(live(), foreign, Single, owner(wipe()), None),
            Err(Denial::BindingMismatch)
        );
        let missing = Device {
            state: None,
            ..live()
        };
        assert_eq!(
            guard.request(missing, POLICY, Single, owner(wipe()), None),
            Err(Denial::MissingEvidence)
        );
        for invalid in [
            Wipe {
                generation: 0,
                ..wipe()
            },
            Wipe {
                operation: OperationId([0; 16]),
                ..wipe()
            },
        ] {
            assert_eq!(
                guard.request(live(), POLICY, Single, owner(invalid), None),
                Err(Denial::InvalidCommand)
            );
        }
        assert!(!guard.is_fenced());
        assert!(matches!(guard.deliver(live(), 0), Err(Denial::NoDelivery)));
    }

    #[test]
    fn binding_covers_tenant_owner_canonical_device_and_enrollment_generation() {
        for binding in [
            binding(2, 2, 3, 4),
            binding(1, 3, 3, 4),
            binding(1, 2, 4, 4),
            binding(1, 2, 3, 5),
        ] {
            let mut guard = fresh();
            let foreign = Device {
                binding,
                state: Some(State::Revoked),
                ..live()
            };
            assert_eq!(guard.observe(foreign), Err(Denial::BindingMismatch));
            let target = Wipe { binding, ..wipe() };
            assert_eq!(
                guard.request(live(), POLICY, Single, admin(7, target, Single), None),
                Err(Denial::BindingMismatch)
            );
            assert!(!guard.is_fenced());
            guard
                .request(live(), POLICY, Single, owner(wipe()), None)
                .unwrap();
            let sent = guard.deliver(live(), 10).unwrap();
            assert_eq!(
                guard.acknowledge(foreign, sent, AccountOnlyWipe, true, 100),
                Err(Denial::BindingMismatch)
            );
            let wrong = Delivery {
                wipe: target,
                ..sent
            };
            assert_eq!(
                guard.acknowledge(live(), wrong, AccountOnlyWipe, true, 100),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                guard.acknowledge(live(), sent, AccountOnlyWipe, true, 11),
                Ok(())
            );
        }
    }

    #[test]
    fn matching_terminal_evidence_latches_before_clock_and_policy_checks() {
        for (state, remote_wipe) in [
            (Some(State::Revoked), RemoteWipe::None),
            (Some(State::WipeRequested(None)), RemoteWipe::None),
            (
                Some(State::WipeRequested(Some(WipeLevel::Account))),
                RemoteWipe::None,
            ),
            (
                Some(State::WipeAcknowledged(WipeLevel::Device)),
                RemoteWipe::None,
            ),
            (
                Some(State::WipeExecuted(WipeLevel::Account)),
                RemoteWipe::None,
            ),
            (None, RemoteWipe::Pending),
            (Some(State::Allowed), RemoteWipe::Acked),
            (Some(State::Allowed), RemoteWipe::Wiped),
        ] {
            let stopped = Device {
                state,
                remote_wipe,
                ..live()
            };
            for now in [-1, i64::MAX] {
                let mut guard = fresh();
                assert!(guard.deliver(stopped, now).is_err());
                guard.observe(live()).unwrap();
                assert!(guard.is_fenced());
                assert_eq!(
                    guard.request(live(), POLICY, Single, owner(wipe()), None),
                    Err(Denial::Fenced)
                );
                assert!(matches!(guard.deliver(live(), 0), Err(Denial::Fenced)));
            }
            let mut guard = fresh();
            let invalid = Policy {
                ack_ttl_secs: 0,
                ..POLICY
            };
            assert_eq!(
                guard.request(stopped, invalid, Single, owner(wipe()), None),
                Err(Denial::Fenced)
            );
            assert!(guard.is_fenced());
        }
    }

    #[test]
    fn both_commands_require_success_after_delivery_and_never_reopen() {
        for (level, command, wrong) in [
            (WipeLevel::Device, FullWipe, AccountOnlyWipe),
            (WipeLevel::Account, AccountOnlyWipe, FullWipe),
        ] {
            let mut guard = fresh();
            let target = Wipe { level, ..wipe() };
            guard
                .request(live(), POLICY, Single, admin(7, target, Single), None)
                .unwrap();
            let pending = Device {
                state: Some(State::WipeRequested(Some(level))),
                remote_wipe: RemoteWipe::Pending,
                ..live()
            };
            let premature = Delivery {
                wipe: target,
                issued_at: 10,
                expires_at: 40,
            };
            assert_eq!(
                guard.acknowledge(pending, premature, command, true, 10),
                Err(Denial::NoDelivery)
            );
            let sent = guard.deliver(pending, 10).unwrap();
            assert_eq!(sent.command(), command);
            assert_eq!(
                guard.acknowledge(pending, sent, wrong, true, 11),
                Err(Denial::InvalidAck)
            );
            assert_eq!(
                guard.acknowledge(pending, sent, command, false, 11),
                Err(Denial::InvalidAck)
            );
            assert_eq!(guard.acknowledge(pending, sent, command, true, 12), Ok(()));
            assert_eq!(
                guard.acknowledge(live(), sent, command, true, 13),
                Err(Denial::Replay)
            );
            assert!(matches!(guard.deliver(live(), 13), Err(Denial::Replay)));
            assert_eq!(
                guard.request(live(), POLICY, Single, owner(wipe()), None),
                Err(Denial::Fenced)
            );
            assert!(guard.is_fenced());
        }
    }

    #[test]
    fn expiry_rollback_and_redelivery_do_not_revive_stale_receipts() {
        let mut guard = requested();
        let sent = guard.deliver(live(), 10).unwrap();
        for stale in [
            Wipe {
                operation: OperationId([8; 16]),
                ..wipe()
            },
            Wipe {
                generation: 2,
                ..wipe()
            },
            Wipe {
                level: WipeLevel::Device,
                ..wipe()
            },
        ] {
            let other = Delivery {
                wipe: stale,
                ..sent
            };
            assert_eq!(
                guard.acknowledge(live(), other, AccountOnlyWipe, true, 11),
                Err(Denial::InvalidAck)
            );
        }
        assert!(guard.deliver(live(), 39).unwrap() == sent);
        assert_eq!(
            guard.acknowledge(live(), sent, AccountOnlyWipe, true, 40),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.acknowledge(live(), sent, AccountOnlyWipe, true, 39),
            Err(Denial::InvalidClock)
        );
        let next = guard.deliver(live(), 40).unwrap();
        assert_eq!(
            guard.acknowledge(live(), sent, AccountOnlyWipe, true, 41),
            Err(Denial::InvalidAck)
        );
        assert_eq!(
            guard.acknowledge(live(), next, AccountOnlyWipe, true, 41),
            Ok(())
        );
        assert!(guard.is_fenced());
    }

    #[test]
    fn missing_device_state_at_expiry_cannot_revive_a_delivery() {
        let mut guard = requested();
        let sent = guard.deliver(live(), 10).unwrap();
        let missing = Device {
            state: None,
            ..live()
        };
        assert_eq!(
            guard.acknowledge(missing, sent, AccountOnlyWipe, true, 40),
            Err(Denial::MissingEvidence)
        );
        assert_eq!(
            guard.acknowledge(live(), sent, AccountOnlyWipe, true, 39),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            guard.acknowledge(live(), sent, AccountOnlyWipe, true, 40),
            Err(Denial::Expired)
        );
        let retry = guard.deliver(live(), 40).unwrap();
        assert!(retry != sent);
        assert_eq!(
            guard.acknowledge(live(), retry, AccountOnlyWipe, true, 41),
            Ok(())
        );
        assert!(guard.is_fenced());
    }

    #[test]
    fn invalid_clock_never_opens_access_or_consumes_a_delivery() {
        let mut guard = requested();
        for now in [-1, i64::MAX] {
            assert!(matches!(
                guard.deliver(live(), now),
                Err(Denial::InvalidClock)
            ));
            assert!(guard.is_fenced());
        }
        let sent = guard.deliver(live(), 10).unwrap();
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                guard.acknowledge(live(), sent, AccountOnlyWipe, true, now),
                Err(Denial::InvalidClock)
            );
        }
        let other = Wipe {
            level: WipeLevel::Device,
            ..wipe()
        };
        assert_eq!(
            guard.request(live(), POLICY, Single, owner(other), None),
            Err(Denial::Fenced)
        );
        assert_eq!(
            guard.acknowledge(live(), sent, AccountOnlyWipe, true, 11),
            Ok(())
        );
        assert!(guard.is_fenced());
    }

    #[test]
    fn terminal_change_during_ack_closes_delivery_even_on_overflow() {
        for state in [
            State::Revoked,
            State::WipeRequested(Some(WipeLevel::Device)),
            State::WipeAcknowledged(WipeLevel::Account),
        ] {
            let mut guard = requested();
            let sent = guard.deliver(live(), 10).unwrap();
            let stopped = Device {
                state: Some(state),
                ..live()
            };
            assert_eq!(
                guard.acknowledge(stopped, sent, AccountOnlyWipe, true, i64::MAX),
                Err(Denial::InvalidClock)
            );
            let denied = guard.acknowledge(live(), sent, AccountOnlyWipe, true, 11);
            assert_eq!(denied, Err(Denial::Fenced));
            assert_eq!(format!("{denied:?}"), "Err(Fenced)");
            assert!(guard.is_fenced());
        }
    }
}
