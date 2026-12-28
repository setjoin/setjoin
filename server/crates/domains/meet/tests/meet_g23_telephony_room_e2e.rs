//! G23 (#1044) keeps external capability probes separate from local room admission.

use setjoin_contracts::ids::{ActorId, Digest, MeetingId, OperationId, ReferenceId};
use setjoin_meet::room_telephony_guard as room;
use setjoin_meet::telephony_boundary::{
    Availability, Capability,
    Capability::{EmergencyServices, MeetingRoom, Telephony},
    CapabilityQuery, Denial, DeviceRef, HandoffBinding, HandoffOutcome, HandoffReceipt,
    HandoffRequest, OperatorApproval, Scope, SiteRef,
};

const CAPABILITIES: [Capability; 3] = [Telephony, EmergencyServices, MeetingRoom];

fn session() -> Scope {
    Scope {
        tenant_id: 23,
        actor: ActorId::new(41).unwrap(),
    }
}

fn binding(tenant_id: i64, capability: Capability) -> HandoffBinding {
    let site = SiteRef {
        tenant_id,
        site_id: 51,
    };
    HandoffBinding {
        operation: OperationId(1044_u128.to_be_bytes()),
        meeting: MeetingId::new(61).unwrap(),
        query: CapabilityQuery {
            tenant_id,
            provider_id: 71,
            capability,
        },
        site,
        device: DeviceRef {
            site,
            device_id: 81,
        },
    }
}

fn approval(binding: HandoffBinding) -> OperatorApproval<'static> {
    OperatorApproval {
        reference: "synthetic-review",
        actor: session().actor,
        binding,
    }
}

fn probe(binding: HandoffBinding) -> HandoffRequest<'static> {
    HandoffRequest {
        binding: Some(binding),
        target: "synthetic:probe",
    }
}

fn unavailable(binding: HandoffBinding) -> HandoffReceipt {
    HandoffReceipt {
        operation: binding.operation,
        capability: binding.query.capability,
        outcome: HandoffOutcome::Unavailable,
    }
}

#[test]
fn same_operation_and_endpoint_cannot_share_approval_across_capabilities() {
    let scope = session();
    for capability in CAPABILITIES {
        let requested = binding(scope.tenant_id, capability);
        assert_eq!(requested.query.availability(), Availability::Unavailable);
        for approved in CAPABILITIES {
            let operator = approval(binding(scope.tenant_id, approved));
            let result = probe(requested).evaluate(scope, Some(&operator));
            let expected = if approved == capability {
                Ok(unavailable(requested))
            } else {
                Err(Denial::ApprovalMismatch)
            };
            assert_eq!(
                result, expected,
                "requested {capability:?}, approved {approved:?}"
            );
        }
    }
}

#[test]
fn matching_approval_cannot_override_the_session_tenant() {
    let scope = session();
    for capability in CAPABILITIES {
        let foreign = binding(scope.tenant_id + 1, capability);
        let operator = approval(foreign);
        let request = probe(foreign);
        assert_eq!(
            request.evaluate(scope, Some(&operator)),
            Err(Denial::ForeignTenant)
        );
        let owner = Scope {
            tenant_id: foreign.query.tenant_id,
            ..scope
        };
        assert_eq!(
            request.evaluate(owner, Some(&operator)),
            Ok(unavailable(foreign))
        );
    }
}

#[test]
fn emergency_targets_are_checked_only_after_binding_and_operator_authority() {
    let scope = session();
    let emergency = binding(scope.tenant_id, EmergencyServices);
    let operator = approval(emergency);
    let mut request = HandoffRequest {
        binding: None,
        target: "tel:112",
    };
    assert_eq!(request.evaluate(scope, None), Err(Denial::Unbound));
    request.binding = Some(emergency);
    assert_eq!(request.evaluate(scope, None), Err(Denial::ApprovalRequired));
    let other_actor = Scope {
        actor: ActorId::new(42).unwrap(),
        ..scope
    };
    assert_eq!(
        request.evaluate(other_actor, Some(&operator)),
        Err(Denial::ApprovalMismatch)
    );
    for target in [
        "tel:112",
        "911",
        "urn:service:sos.police",
        "sip:sos@example.invalid",
        "synthetic:probe;ext=112",
        "synthetic:probe\r\n",
        "synthetic%3Aprobe",
    ] {
        request.target = target;
        assert_eq!(
            request.evaluate(scope, Some(&operator)),
            Err(Denial::NonSyntheticTarget)
        );
    }
    assert_eq!(
        probe(emergency).evaluate(scope, Some(&operator)),
        Ok(unavailable(emergency))
    );
}

fn apply(guard: &mut room::RoomTelephonyGuard, request: room::Request) -> Result<(), room::Denial> {
    let grant = room::Grant {
        allowed: request,
        authorized_approver: None,
    };
    guard.apply(request, Some(&grant), None)
}

#[test]
fn fresh_probe_and_control_grant_cannot_switch_an_active_admission() {
    let scope = session();
    let enabled = room::Capabilities {
        meeting_room: true,
        telephony: true,
    };
    for (admitted, alternate) in [(MeetingRoom, Telephony), (Telephony, MeetingRoom)] {
        let join = room::Request {
            actor: scope.actor,
            client: room::Client::Human,
            binding: binding(scope.tenant_id, admitted),
            action: room::Action::Join,
            payload_digest: Digest([1; 32]),
        };
        let meeting = room::Scope {
            tenant: ReferenceId::new(scope.tenant_id).unwrap(),
            meeting: join.binding.meeting,
        };
        let mut guard = room::RoomTelephonyGuard::new(meeting, enabled, 1).unwrap();
        assert_eq!(apply(&mut guard, join), Ok(()));

        // Finish with the original capability to verify both refusals preserved the seat.
        for (id, capability, expected) in [
            (2, EmergencyServices, Err(room::Denial::Unavailable)),
            (3, alternate, Err(room::Denial::Inactive)),
            (4, admitted, Ok(())),
        ] {
            let mut control = join;
            control.action = room::Action::Control {
                admission: join.binding.operation,
            };
            control.binding.operation = OperationId([id; 16]);
            control.binding.query.capability = capability;
            control.payload_digest = Digest([id; 32]);
            let operator = approval(control.binding);
            assert_eq!(
                probe(control.binding).evaluate(scope, Some(&operator)),
                Ok(unavailable(control.binding))
            );
            assert_eq!(
                apply(&mut guard, control),
                expected,
                "{admitted:?} to {capability:?}"
            );
        }
        assert_eq!(guard.depart(&join), Ok(()));
    }
}
