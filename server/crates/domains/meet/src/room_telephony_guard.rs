//! Stage B (#1044, #1168). Serialize admission, use and committed revocations
//! through one guard per tenant and meeting. Restore fences before serving.
//! This is a local preflight only. It grants no media or provider access and
//! does not change the Stage 0 boundary for dialing, routing or device control.
#![forbid(unsafe_code)]

pub use crate::lobby_rate_guard::Scope;
pub use crate::participant_role_cap::MAX_PARTICIPANTS;
use crate::telephony_boundary::{Capability, HandoffBinding};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Digest, OperationId, ReferenceId};
use std::collections::BTreeMap;
use std::fmt;

const MAX_REVOCATIONS: usize = 4096;

/// Each switch requires independent operator enablement and provider readiness.
#[derive(Default, Clone, Copy)]
pub struct Capabilities {
    pub meeting_room: bool,
    pub telephony: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Client {
    Human,
    App {
        installation: ReferenceId,
        app: ReferenceId,
    },
    Bot {
        installation: ReferenceId,
        bot: ReferenceId,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Action {
    Join,
    /// Bind control to the particular admission, including across reconnects.
    Control {
        admission: OperationId,
    },
}

/// Server-resolved request. Digest the canonical action and all arguments.
/// Never accept actor, client kind or installation from the request body.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request {
    pub actor: ActorId,
    pub client: Client,
    pub binding: HandoffBinding,
    pub action: Action,
    pub payload_digest: Digest,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Request([redacted])")
    }
}

/// Independent, current permission for exactly one operation. Supply only
/// after checking live membership, meeting ACL, provider, site and device
/// grants and, for automation, installation and exact action scope.
pub struct Grant {
    pub allowed: Request,
    pub authorized_approver: Option<ActorId>,
}

/// Move-only evidence. Claim a fresh single-use approval on the human
/// surface before constructing this proof from the stored request.
pub struct HumanApproval {
    approver: ActorId,
    approved: Request,
}

impl fmt::Debug for HumanApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HumanApproval([redacted])")
    }
}

impl HumanApproval {
    pub fn from_claim(user: &UserPrincipal, approved: Request) -> Result<Self, Denial> {
        let tenant = approved.binding.query.tenant_id;
        if tenant <= 0
            || user.domain_id() != Some(tenant)
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::ApprovalRequired);
        }
        Ok(Self {
            approver: user.user(),
            approved,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Revocation {
    Actor(ActorId),
    Installation(ReferenceId),
    Capability(Capability),
    Meeting,
}

impl Revocation {
    fn covers(self, request: &Request) -> bool {
        match self {
            Self::Actor(actor) => actor == request.actor,
            Self::Installation(id) => match request.client {
                Client::Human => false,
                Client::App { installation, .. } | Client::Bot { installation, .. } => {
                    id == installation
                }
            },
            Self::Capability(capability) => capability == request.binding.query.capability,
            Self::Meeting => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimit,
    InvalidBinding,
    Unavailable,
    Forbidden,
    ApprovalRequired,
    Revoked,
    AlreadyJoined,
    Full,
    Inactive,
    TeardownPending,
}

pub struct RoomTelephonyGuard {
    scope: Scope,
    capabilities: Capabilities,
    limit: usize,
    seats: BTreeMap<ActorId, Request>,
    revoked: Vec<Revocation>,
}

impl RoomTelephonyGuard {
    pub fn new(scope: Scope, capabilities: Capabilities, limit: usize) -> Result<Self, Denial> {
        if !(1..=MAX_PARTICIPANTS).contains(&limit) {
            return Err(Denial::InvalidLimit);
        }
        Ok(Self {
            scope,
            capabilities,
            limit,
            seats: BTreeMap::new(),
            revoked: Vec::new(),
        })
    }

    fn check_binding(&self, request: &Request) -> Result<(), Denial> {
        let binding = request.binding;
        let tenant = self.scope.tenant.get();
        if binding.meeting != self.scope.meeting
            || binding.query.tenant_id != tenant
            || binding.query.provider_id <= 0
            || binding.site.tenant_id != tenant
            || binding.site.site_id <= 0
            || binding.device.site != binding.site
            || binding.device.device_id <= 0
            || binding.operation == OperationId([0; 16])
            || request.payload_digest == Digest([0; 32])
        {
            return Err(Denial::InvalidBinding);
        }
        let enabled = match binding.query.capability {
            Capability::MeetingRoom => self.capabilities.meeting_room,
            Capability::Telephony => self.capabilities.telephony,
            Capability::EmergencyServices => false,
        };
        if !enabled {
            return Err(Denial::Unavailable);
        }
        if self.revoked.iter().any(|r| r.covers(request)) {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Apps and bots need fresh human approval for every join or control.
    /// Check at dispatch, even for a participant already occupying a seat.
    pub fn apply(
        &mut self,
        request: Request,
        grant: Option<&Grant>,
        approval: Option<HumanApproval>,
    ) -> Result<(), Denial> {
        self.check_binding(&request)?;
        let grant = grant
            .filter(|g| g.allowed == request)
            .ok_or(Denial::Forbidden)?;
        if request.client != Client::Human {
            let proof = approval.ok_or(Denial::ApprovalRequired)?;
            if proof.approved != request
                || grant.authorized_approver != Some(proof.approver)
                || self.revoked.contains(&Revocation::Actor(proof.approver))
            {
                return Err(Denial::ApprovalRequired);
            }
        }
        match request.action {
            Action::Join => {
                if self.seats.contains_key(&request.actor) {
                    return Err(Denial::AlreadyJoined);
                }
                if self.seats.len() >= self.limit {
                    return Err(Denial::Full);
                }
                self.seats.insert(request.actor, request);
            }
            Action::Control { admission } => {
                let seat = self.seats.get(&request.actor).ok_or(Denial::Inactive)?;
                let target = HandoffBinding {
                    operation: admission,
                    ..request.binding
                };
                if seat.client != request.client
                    || seat.binding != target
                    || admission == request.binding.operation
                {
                    return Err(Denial::Inactive);
                }
            }
        }
        Ok(())
    }

    /// Release a confirmed disconnect using the original server-held join.
    /// A delayed disconnect cannot release a replacement or lift a revocation.
    pub fn depart(&mut self, joined: &Request) -> Result<(), Denial> {
        if self.seats.get(&joined.actor) != Some(joined) {
            return Err(Denial::Inactive);
        }
        self.seats.remove(&joined.actor);
        Ok(())
    }

    /// Apply only committed revocations. Fence before synchronously evicting
    /// every affected session, including connecting seats. Return true from
    /// teardown only on confirmed disconnection. Retry failed seats with the
    /// same revocation. Exhausting the fence budget closes the entire meeting.
    pub fn revoke(
        &mut self,
        scope: Scope,
        mut target: Revocation,
        mut teardown: impl FnMut(&Request) -> bool,
    ) -> Result<(), Denial> {
        if scope != self.scope {
            return Err(Denial::InvalidBinding);
        }
        if self.revoked.contains(&Revocation::Meeting)
            || (self.revoked.len() >= MAX_REVOCATIONS && !self.revoked.contains(&target))
        {
            target = Revocation::Meeting;
        }
        if target == Revocation::Meeting {
            self.revoked.clear();
        }
        if !self.revoked.contains(&target) {
            self.revoked.push(target);
        }
        let mut pending = false;
        self.seats.retain(|_, seat| {
            if !target.covers(seat) {
                return true;
            }
            let disconnected = teardown(seat);
            pending |= !disconnected;
            !disconnected
        });
        if pending {
            return Err(Denial::TeardownPending);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telephony_boundary::{CapabilityQuery, DeviceRef, SiteRef};
    use setjoin_contracts::ids::MeetingId;
    use Capability::{EmergencyServices, MeetingRoom, Telephony};

    const BOTH: Capabilities = Capabilities {
        meeting_room: true,
        telephony: true,
    };

    fn id(value: i64) -> ReferenceId {
        ReferenceId::new(value).unwrap()
    }

    fn scope() -> Scope {
        Scope {
            tenant: id(1),
            meeting: MeetingId::new(2).unwrap(),
        }
    }

    fn app() -> Client {
        Client::App {
            installation: id(3),
            app: id(4),
        }
    }

    fn bot() -> Client {
        Client::Bot {
            installation: id(3),
            bot: id(4),
        }
    }

    fn join(actor: i64, client: Client, capability: Capability) -> Request {
        let site = SiteRef {
            tenant_id: 1,
            site_id: 5,
        };
        Request {
            actor: ActorId::new(actor).unwrap(),
            client,
            binding: HandoffBinding {
                operation: OperationId(i128::from(actor).to_be_bytes()),
                meeting: scope().meeting,
                query: CapabilityQuery {
                    tenant_id: 1,
                    provider_id: 6,
                    capability,
                },
                site,
                device: DeviceRef { site, device_id: 7 },
            },
            action: Action::Join,
            payload_digest: Digest([8; 32]),
        }
    }

    fn control(mut request: Request) -> Request {
        request.action = Action::Control {
            admission: request.binding.operation,
        };
        request.binding.operation = OperationId([9; 16]);
        request.payload_digest = Digest([10; 32]);
        request
    }

    fn approval(approved: Request) -> HumanApproval {
        HumanApproval {
            approver: ActorId::new(11).unwrap(),
            approved,
        }
    }

    fn grant(allowed: Request) -> Grant {
        Grant {
            allowed,
            authorized_approver: Some(approval(allowed).approver),
        }
    }

    fn apply(guard: &mut RoomTelephonyGuard, request: Request) -> Result<(), Denial> {
        let proof = (request.client != Client::Human).then(|| approval(request));
        guard.apply(request, Some(&grant(request)), proof)
    }

    #[test]
    fn switches_are_independent_default_off_and_never_enable_emergency_services() {
        for (caps, room, phone) in [
            (Capabilities::default(), false, false),
            (
                Capabilities {
                    telephony: false,
                    ..BOTH
                },
                true,
                false,
            ),
            (
                Capabilities {
                    meeting_room: false,
                    ..BOTH
                },
                false,
                true,
            ),
            (BOTH, true, true),
        ] {
            for (capability, enabled) in [
                (MeetingRoom, room),
                (Telephony, phone),
                (EmergencyServices, false),
            ] {
                let mut guard = RoomTelephonyGuard::new(scope(), caps, 1).unwrap();
                let result = apply(&mut guard, join(12, bot(), capability));
                assert_eq!(result, enabled.then_some(()).ok_or(Denial::Unavailable));
                assert_eq!(guard.seats.len(), usize::from(enabled));
            }
        }
    }

    #[test]
    fn even_matching_grants_and_approvals_cannot_authorize_invalid_bindings() {
        let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 1).unwrap();
        let changes: [fn(&mut Request); 9] = [
            |r| r.binding.meeting = MeetingId::new(13).unwrap(),
            |r| r.binding.query.tenant_id = 13,
            |r| r.binding.site.tenant_id = 13,
            |r| r.binding.device.site.tenant_id = 13,
            |r| r.binding.device.site.site_id = 13,
            |r| r.binding.operation = OperationId([0; 16]),
            |r| r.payload_digest = Digest([0; 32]),
            |r| {
                r.binding.site.tenant_id = 13;
                r.binding.device.site = r.binding.site;
            },
            |r| {
                r.binding.query.tenant_id = 13;
                r.binding.site.tenant_id = 13;
                r.binding.device.site = r.binding.site;
            },
        ];
        for change in changes {
            let mut request = join(12, app(), MeetingRoom);
            change(&mut request);
            assert_eq!(apply(&mut guard, request), Err(Denial::InvalidBinding));
        }
        for invalid in [i64::MIN, -1, 0] {
            let mut request = join(12, app(), Telephony);
            request.binding.query.provider_id = invalid;
            assert_eq!(apply(&mut guard, request), Err(Denial::InvalidBinding));
            request.binding.query.provider_id = 6;
            request.binding.device.device_id = invalid;
            assert_eq!(apply(&mut guard, request), Err(Denial::InvalidBinding));
            request.binding.device.device_id = 7;
            request.binding.site.site_id = invalid;
            request.binding.device.site = request.binding.site;
            assert_eq!(apply(&mut guard, request), Err(Denial::InvalidBinding));
        }
        assert!(guard.seats.is_empty());
    }

    #[test]
    fn every_automated_action_needs_both_live_authority_and_exact_human_approval() {
        for client in [app(), bot()] {
            let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 1).unwrap();
            let seat = join(12, client, Telephony);
            for request in [seat, control(seat)] {
                let mut live = grant(request);
                assert_eq!(
                    guard.apply(request, None, Some(approval(request))),
                    Err(Denial::Forbidden)
                );
                assert_eq!(
                    guard.apply(request, Some(&live), None),
                    Err(Denial::ApprovalRequired)
                );
                for approver in [None, Some(ActorId::new(13).unwrap())] {
                    live.authorized_approver = approver;
                    assert_eq!(
                        guard.apply(request, Some(&live), Some(approval(request))),
                        Err(Denial::ApprovalRequired)
                    );
                }
                apply(&mut guard, request).unwrap();
            }
            let next = control(seat);
            assert_eq!(
                guard.apply(next, Some(&grant(next)), Some(approval(seat))),
                Err(Denial::ApprovalRequired)
            );
            guard
                .revoke(scope(), Revocation::Actor(approval(next).approver), |_| {
                    false
                })
                .unwrap();
            assert_eq!(apply(&mut guard, next), Err(Denial::ApprovalRequired));
        }
    }

    #[test]
    fn substitution_of_identity_operation_or_target_invalidates_both_proofs() {
        let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 1).unwrap();
        let request = join(12, bot(), Telephony);
        let changes: [fn(&mut Request); 11] = [
            |r| r.actor = ActorId::new(13).unwrap(),
            |r| r.client = app(),
            |r| r.client = Client::Human,
            |r| {
                r.client = Client::Bot {
                    installation: id(13),
                    bot: id(4),
                }
            },
            |r| {
                r.client = Client::Bot {
                    installation: id(3),
                    bot: id(13),
                }
            },
            |r| r.binding.operation = OperationId([13; 16]),
            |r| r.binding.query.capability = MeetingRoom,
            |r| r.binding.query.provider_id = 13,
            |r| r.binding.device.device_id = 13,
            |r| {
                r.action = Action::Control {
                    admission: OperationId([13; 16]),
                }
            },
            |r| r.payload_digest = Digest([13; 32]),
        ];
        for change in changes {
            let mut other = request;
            change(&mut other);
            assert_eq!(
                guard.apply(request, Some(&grant(other)), Some(approval(request))),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                guard.apply(request, Some(&grant(request)), Some(approval(other))),
                Err(Denial::ApprovalRequired)
            );
        }
        assert!(guard.seats.is_empty());
        assert_eq!(format!("{request:?}"), "Request([redacted])");
        assert_eq!(
            format!("{:?}", approval(request)),
            "HumanApproval([redacted])"
        );
    }

    #[test]
    fn controls_require_the_same_live_admission_client_and_endpoint() {
        let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 1).unwrap();
        let seat = join(12, Client::Human, MeetingRoom);
        let request = control(seat);
        assert_eq!(apply(&mut guard, request), Err(Denial::Inactive));
        assert_eq!(guard.apply(seat, None, None), Err(Denial::Forbidden));
        apply(&mut guard, seat).unwrap();
        assert_eq!(guard.apply(request, None, None), Err(Denial::Forbidden));
        let changes: [fn(&mut Request); 6] = [
            |r| r.actor = ActorId::new(13).unwrap(),
            |r| r.client = bot(),
            |r| r.binding.device.device_id = 13,
            |r| r.binding.query.capability = Telephony,
            |r| r.binding.operation = OperationId(12_i128.to_be_bytes()),
            |r| {
                r.action = Action::Control {
                    admission: OperationId([13; 16]),
                }
            },
        ];
        for change in changes {
            let mut other = request;
            change(&mut other);
            assert_eq!(apply(&mut guard, other), Err(Denial::Inactive));
        }
        apply(&mut guard, request).unwrap();
        assert_eq!(guard.seats.len(), 1);
    }

    #[test]
    fn both_capabilities_and_all_clients_share_the_exact_limit() {
        for limit in [0, MAX_PARTICIPANTS + 1, usize::MAX] {
            assert!(matches!(
                RoomTelephonyGuard::new(scope(), BOTH, limit),
                Err(Denial::InvalidLimit)
            ));
        }
        for limit in [1, 2, MAX_PARTICIPANTS] {
            let mut guard = RoomTelephonyGuard::new(scope(), BOTH, limit).unwrap();
            let first = join(1, Client::Human, MeetingRoom);
            apply(&mut guard, first).unwrap();
            for n in 2..=limit {
                apply(&mut guard, join(n as i64, bot(), Telephony)).unwrap();
            }
            let duplicate = join(1, app(), Telephony);
            assert_eq!(apply(&mut guard, duplicate), Err(Denial::AlreadyJoined));
            let extra = join(i64::MAX, app(), Telephony);
            assert_eq!(apply(&mut guard, extra), Err(Denial::Full));
            assert_eq!(guard.seats.len(), limit);
            apply(&mut guard, control(first)).unwrap();
        }
    }

    #[test]
    fn delayed_departure_and_control_cannot_affect_a_replacement() {
        let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 1).unwrap();
        let first = join(12, bot(), MeetingRoom);
        apply(&mut guard, first).unwrap();
        guard.depart(&first).unwrap();
        let mut replacement = first;
        replacement.binding.operation = OperationId([13; 16]);
        apply(&mut guard, replacement).unwrap();
        assert_eq!(guard.depart(&first), Err(Denial::Inactive));
        assert_eq!(apply(&mut guard, control(first)), Err(Denial::Inactive));
        apply(&mut guard, control(replacement)).unwrap();
        guard.depart(&replacement).unwrap();
        assert!(guard.seats.is_empty());
    }

    #[test]
    fn revocations_are_scoped_idempotent_and_fence_even_before_join() {
        let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 1).unwrap();
        let seat = join(12, Client::Human, MeetingRoom);
        apply(&mut guard, seat).unwrap();
        let target = Revocation::Actor(seat.actor);
        for foreign in [
            Scope {
                tenant: id(13),
                ..scope()
            },
            Scope {
                meeting: MeetingId::new(13).unwrap(),
                ..scope()
            },
        ] {
            assert_eq!(
                guard.revoke(foreign, target, |_| unreachable!()),
                Err(Denial::InvalidBinding)
            );
        }
        apply(&mut guard, control(seat)).unwrap();
        let mut disconnected = Vec::new();
        for _ in 0..2 {
            guard
                .revoke(scope(), target, |active| {
                    disconnected.push(*active);
                    true
                })
                .unwrap();
        }
        assert_eq!(disconnected, [seat]);
        assert_eq!(apply(&mut guard, control(seat)), Err(Denial::Revoked));
        assert_eq!(
            apply(&mut guard, join(12, app(), Telephony)),
            Err(Denial::Revoked)
        );
        guard
            .revoke(
                scope(),
                Revocation::Capability(Telephony),
                |_| unreachable!(),
            )
            .unwrap();
        assert_eq!(
            apply(&mut guard, join(13, bot(), Telephony)),
            Err(Denial::Revoked)
        );
        apply(&mut guard, join(13, bot(), MeetingRoom)).unwrap();
    }

    #[test]
    fn installation_teardown_attempts_every_seat_and_retries_only_failures() {
        let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 3).unwrap();
        let a = join(12, bot(), Telephony);
        let b = join(13, bot(), MeetingRoom);
        let human = join(14, Client::Human, Telephony);
        for seat in [a, b, human] {
            apply(&mut guard, seat).unwrap();
        }
        let target = Revocation::Installation(id(3));
        let mut attempts = Vec::new();
        assert_eq!(
            guard.revoke(scope(), target, |seat| {
                attempts.push(*seat);
                *seat != a
            }),
            Err(Denial::TeardownPending)
        );
        assert_eq!(attempts, [a, b]);
        assert_eq!(apply(&mut guard, control(a)), Err(Denial::Revoked));
        assert_eq!(apply(&mut guard, b), Err(Denial::Revoked));
        assert_eq!(
            apply(&mut guard, join(15, app(), Telephony)),
            Err(Denial::Revoked)
        );
        apply(&mut guard, control(human)).unwrap();
        apply(&mut guard, join(15, Client::Human, MeetingRoom)).unwrap();
        let extra = join(16, Client::Human, MeetingRoom);
        assert_eq!(apply(&mut guard, extra), Err(Denial::Full));
        guard
            .revoke(scope(), target, |seat| {
                attempts.push(*seat);
                true
            })
            .unwrap();
        assert_eq!(attempts, [a, b, a]);
        apply(&mut guard, extra).unwrap();
    }

    #[test]
    fn capability_loss_is_selective_and_meeting_shutdown_is_terminal() {
        let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 2).unwrap();
        let room = join(12, app(), MeetingRoom);
        let phone = join(13, Client::Human, Telephony);
        apply(&mut guard, room).unwrap();
        apply(&mut guard, phone).unwrap();
        let mut evicted = Vec::new();
        for target in [Revocation::Capability(MeetingRoom), Revocation::Meeting] {
            guard
                .revoke(scope(), target, |seat| {
                    evicted.push(*seat);
                    true
                })
                .unwrap();
            assert_eq!(apply(&mut guard, room), Err(Denial::Revoked));
            if target != Revocation::Meeting {
                assert_eq!(evicted, [room]);
                apply(&mut guard, control(phone)).unwrap();
            }
        }
        assert_eq!(evicted, [room, phone]);
        assert!(guard.seats.is_empty());
        assert_eq!(apply(&mut guard, phone), Err(Denial::Revoked));
    }

    #[test]
    fn exhausting_revocations_drains_instead_of_forgetting_a_fence() {
        let mut guard = RoomTelephonyGuard::new(scope(), BOTH, 1).unwrap();
        let seat = join(i64::MAX, Client::Human, MeetingRoom);
        apply(&mut guard, seat).unwrap();
        guard.revoked = (1..=MAX_REVOCATIONS)
            .map(|n| Revocation::Actor(ActorId::new(n as i64).unwrap()))
            .collect();
        guard
            .revoke(scope(), Revocation::Installation(id(3)), |active| {
                assert_eq!(*active, seat);
                true
            })
            .unwrap();
        assert!(guard.seats.is_empty());
        assert_eq!(apply(&mut guard, seat), Err(Denial::Revoked));
        assert_eq!(
            apply(&mut guard, join(1, bot(), Telephony)),
            Err(Denial::Revoked)
        );
    }
}
