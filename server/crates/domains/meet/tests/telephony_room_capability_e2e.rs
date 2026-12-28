//! Exercise the same #1044 binding at the external probe and local room preflight.

use setjoin_contracts::ids::{ActorId, Digest, MeetingId, OperationId, ReferenceId};
use setjoin_meet::{
    room_telephony_guard::{
        self as room, Action, Capabilities, Client, Grant, Request, Revocation, RoomTelephonyGuard,
    },
    telephony_boundary::{
        Availability, Capability,
        Capability::{EmergencyServices, MeetingRoom, Telephony},
        CapabilityQuery, Denial, DeviceRef, HandoffBinding, HandoffOutcome, HandoffReceipt,
        HandoffRequest, OperatorApproval, Scope, SiteRef,
    },
};

const BOTH: Capabilities = Capabilities {
    meeting_room: true,
    telephony: true,
};

type BindingChange = fn(&mut HandoffBinding);

fn meeting() -> room::Scope {
    room::Scope {
        tenant: ReferenceId::new(11).unwrap(),
        meeting: MeetingId::new(12).unwrap(),
    }
}

fn session(actor: ActorId) -> Scope {
    Scope {
        tenant_id: meeting().tenant.get(),
        actor,
    }
}

fn join(actor: u8, capability: Capability) -> Request {
    let site = SiteRef {
        tenant_id: meeting().tenant.get(),
        site_id: 13,
    };
    Request {
        actor: ActorId::new(i64::from(actor)).unwrap(),
        client: Client::Human,
        binding: HandoffBinding {
            operation: OperationId([actor; 16]),
            meeting: meeting().meeting,
            query: CapabilityQuery {
                tenant_id: site.tenant_id,
                provider_id: 14,
                capability,
            },
            site,
            device: DeviceRef {
                site,
                device_id: 15,
            },
        },
        action: Action::Join,
        payload_digest: Digest([16; 32]),
    }
}

fn control(seat: Request) -> Request {
    Request {
        action: Action::Control {
            admission: seat.binding.operation,
        },
        binding: HandoffBinding {
            operation: OperationId(i128::from(seat.actor.get()).to_be_bytes()),
            ..seat.binding
        },
        payload_digest: Digest([18; 32]),
        ..seat
    }
}

fn probe(binding: HandoffBinding) -> HandoffRequest<'static> {
    HandoffRequest {
        binding: Some(binding),
        target: "synthetic:probe",
    }
}

fn approval(request: Request) -> OperatorApproval<'static> {
    OperatorApproval {
        reference: "synthetic-approval",
        actor: request.actor,
        binding: request.binding,
    }
}

fn grant(allowed: Request) -> Grant {
    Grant {
        allowed,
        authorized_approver: None,
    }
}

fn apply(guard: &mut RoomTelephonyGuard, request: Request) -> Result<(), room::Denial> {
    guard.apply(request, Some(&grant(request)), None)
}

#[test]
fn independent_room_switches_never_enable_emergency_services_or_external_handoffs() {
    let phone_only = Capabilities {
        meeting_room: false,
        ..BOTH
    };
    let room_only = Capabilities {
        telephony: false,
        ..BOTH
    };
    for (caps, phone_enabled, room_enabled) in [
        (Capabilities::default(), false, false),
        (phone_only, true, false),
        (room_only, false, true),
        (BOTH, true, true),
    ] {
        let mut guard = RoomTelephonyGuard::new(meeting(), caps, 1).unwrap();
        for (capability, enabled) in [
            (EmergencyServices, false),
            (Telephony, phone_enabled),
            (MeetingRoom, room_enabled),
        ] {
            let seat = join(21, capability);
            let binding = seat.binding;
            let expected = enabled.then_some(()).ok_or(room::Denial::Unavailable);
            assert_eq!(apply(&mut guard, seat), expected, "{capability:?} join");
            assert_eq!(
                apply(&mut guard, control(seat)),
                expected,
                "{capability:?} control"
            );

            assert_eq!(binding.query.availability(), Availability::Unavailable);
            assert_eq!(
                probe(binding).evaluate(session(seat.actor), Some(&approval(seat))),
                Ok(HandoffReceipt {
                    operation: binding.operation,
                    capability,
                    outcome: HandoffOutcome::Unavailable,
                })
            );
            let departure = enabled.then_some(()).ok_or(room::Denial::Inactive);
            assert_eq!(guard.depart(&seat), departure);
        }
    }
}

#[test]
fn approval_only_admits_the_exact_synthetic_target() {
    for capability in [Telephony, EmergencyServices, MeetingRoom] {
        let seat = join(22, capability);
        let operator = approval(seat);
        for target in [
            "",
            "911",
            "tel:112",
            "sip:room@example.invalid",
            "urn:service:sos",
            "synthetic:911",
            "Synthetic:probe",
            " synthetic:probe",
            "synthetic:probe\u{200b}",
            "synthetic:probe\0tel:112",
        ] {
            let request = HandoffRequest {
                target,
                ..probe(seat.binding)
            };
            assert_eq!(
                request.evaluate(session(seat.actor), Some(&operator)),
                Err(Denial::NonSyntheticTarget),
                "{capability:?} target {target:?}"
            );
        }
    }
}

#[test]
fn approvals_are_bound_to_the_verified_actor_and_exact_handoff() {
    let seat = join(23, MeetingRoom);
    let scope = session(seat.actor);
    let request = probe(seat.binding);
    let operator = approval(seat);
    assert_eq!(request.evaluate(scope, None), Err(Denial::ApprovalRequired));
    let blank = OperatorApproval {
        reference: " \t\u{3000}",
        ..approval(seat)
    };
    assert_eq!(
        request.evaluate(scope, Some(&blank)),
        Err(Denial::ApprovalRequired)
    );
    assert_eq!(
        request.evaluate(session(ActorId::new(24).unwrap()), Some(&operator)),
        Err(Denial::ApprovalMismatch)
    );

    let substitutions: [BindingChange; 7] = [
        |b| b.operation = OperationId([25; 16]),
        |b| b.meeting = MeetingId::new(26).unwrap(),
        |b| b.query.provider_id += 1,
        |b| b.query.capability = Telephony,
        |b| b.query.capability = EmergencyServices,
        |b| {
            b.site.site_id += 1;
            b.device.site = b.site;
        },
        |b| b.device.device_id += 1,
    ];
    for substitute in substitutions {
        let mut binding = seat.binding;
        substitute(&mut binding);
        assert_eq!(
            probe(binding).evaluate(scope, Some(&operator)),
            Err(Denial::ApprovalMismatch),
            "{binding:?}"
        );
    }
}

#[test]
fn matching_approval_and_grant_cannot_repair_an_invalid_binding() {
    let mut guard = RoomTelephonyGuard::new(meeting(), BOTH, 1).unwrap();
    let seat = join(27, Telephony);
    let scope = session(seat.actor);
    let missing = HandoffRequest {
        binding: None,
        ..probe(seat.binding)
    };
    assert_eq!(
        missing.evaluate(scope, Some(&approval(seat))),
        Err(Denial::Unbound)
    );

    let cases: [(BindingChange, Denial); 8] = [
        (|b| b.query.tenant_id += 1, Denial::ForeignTenant),
        (|b| b.site.tenant_id += 1, Denial::ForeignTenant),
        (|b| b.device.site.tenant_id += 1, Denial::ForeignTenant),
        (|b| b.operation = OperationId([0; 16]), Denial::Unbound),
        (|b| b.query.provider_id = 0, Denial::Unbound),
        (
            |b| {
                b.site.site_id = 0;
                b.device.site = b.site;
            },
            Denial::Unbound,
        ),
        (|b| b.device.site.site_id += 1, Denial::Unbound),
        (|b| b.device.device_id = -1, Denial::Unbound),
    ];
    for (change, denial) in cases {
        let mut invalid = seat;
        change(&mut invalid.binding);
        assert_eq!(
            probe(invalid.binding).evaluate(scope, Some(&approval(invalid))),
            Err(denial),
            "{:?}",
            invalid.binding
        );
        assert_eq!(
            apply(&mut guard, invalid),
            Err(room::Denial::InvalidBinding)
        );
    }
    assert_eq!(apply(&mut guard, seat), Ok(()));
}

#[test]
fn a_probe_receipt_cannot_replace_a_live_grant_or_human_approval() {
    let mut guard = RoomTelephonyGuard::new(meeting(), BOTH, 1).unwrap();
    let seat = join(28, MeetingRoom);
    let operator = approval(seat);
    let receipt = probe(seat.binding)
        .evaluate(session(seat.actor), Some(&operator))
        .unwrap();
    assert_eq!(receipt.outcome, HandoffOutcome::Unavailable);
    assert_eq!(guard.apply(seat, None, None), Err(room::Denial::Forbidden));

    let installation = ReferenceId::new(29).unwrap();
    for client in [
        Client::App {
            installation,
            app: ReferenceId::new(30).unwrap(),
        },
        Client::Bot {
            installation,
            bot: ReferenceId::new(31).unwrap(),
        },
    ] {
        let automated = Request { client, ..seat };
        let live = Grant {
            allowed: automated,
            authorized_approver: Some(ActorId::new(32).unwrap()),
        };
        assert_eq!(
            guard.apply(automated, Some(&live), None),
            Err(room::Denial::ApprovalRequired)
        );
    }
    assert_eq!(apply(&mut guard, seat), Ok(()));
    let command = control(seat);
    assert_eq!(
        guard.apply(command, Some(&grant(seat)), None),
        Err(room::Denial::Forbidden)
    );
    let mut changed = command;
    changed.payload_digest = Digest([33; 32]);
    assert_eq!(
        guard.apply(changed, Some(&grant(command)), None),
        Err(room::Denial::Forbidden)
    );
    assert_eq!(apply(&mut guard, command), Ok(()));
}

#[test]
fn a_fresh_approval_for_another_device_cannot_redirect_an_active_room() {
    let mut guard = RoomTelephonyGuard::new(meeting(), BOTH, 1).unwrap();
    let seat = join(38, MeetingRoom);
    assert_eq!(apply(&mut guard, seat), Ok(()));
    let mut redirected = control(seat);
    redirected.binding.device.device_id += 1;
    redirected.payload_digest = Digest([39; 32]);
    assert_eq!(
        probe(redirected.binding).evaluate(session(seat.actor), Some(&approval(redirected))),
        Ok(HandoffReceipt {
            operation: redirected.binding.operation,
            capability: MeetingRoom,
            outcome: HandoffOutcome::Unavailable,
        })
    );
    assert_eq!(apply(&mut guard, redirected), Err(room::Denial::Inactive));
    assert_eq!(apply(&mut guard, control(seat)), Ok(()));
}

#[test]
fn telephony_revocation_blocks_controls_and_holds_capacity_until_disconnect() {
    let mut guard = RoomTelephonyGuard::new(meeting(), BOTH, 2).unwrap();
    let phone = join(34, Telephony);
    let room_seat = join(35, MeetingRoom);
    let waiting = join(36, MeetingRoom);
    assert_eq!(apply(&mut guard, phone), Ok(()));
    assert_eq!(apply(&mut guard, room_seat), Ok(()));
    assert_eq!(apply(&mut guard, control(phone)), Ok(()));

    let target = Revocation::Capability(Telephony);
    let mut attempts = Vec::new();
    assert_eq!(
        guard.revoke(meeting(), target, |seat| {
            attempts.push(*seat);
            false
        }),
        Err(room::Denial::TeardownPending)
    );
    assert_eq!(attempts, [phone]);
    assert_eq!(
        apply(&mut guard, control(phone)),
        Err(room::Denial::Revoked)
    );
    assert_eq!(apply(&mut guard, control(room_seat)), Ok(()));
    assert_eq!(apply(&mut guard, waiting), Err(room::Denial::Full));

    guard
        .revoke(meeting(), target, |seat| {
            attempts.push(*seat);
            true
        })
        .unwrap();
    assert_eq!(attempts, [phone, phone]);
    assert_eq!(guard.depart(&phone), Err(room::Denial::Inactive));
    assert_eq!(
        apply(&mut guard, join(37, Telephony)),
        Err(room::Denial::Revoked)
    );
    assert_eq!(apply(&mut guard, waiting), Ok(()));
}
