//! G25 (#1195) covers Meet decisions after a client dispatches a control.
//! Key mapping, focus, spoken output and physical indicators need client fixtures.

use setjoin_contracts::ids::{ActorId, Digest, MeetingId, OperationId, ReferenceId};
use setjoin_meet::{
    caption_stream_rate_guard as stream, hand_raise_queue as hands, live_caption_policy as live,
    room_telephony_guard as room,
    rtc_session_policy::{self as rtc, Identity, Role},
    telephony_boundary::{Capability, CapabilityQuery, DeviceRef, HandoffBinding, SiteRef},
};

const TENANT: i64 = 11;
const ROUND: live::Scope = live::Scope {
    meeting_id: 12,
    room: 13,
    generation: 1,
};
const HOST: Identity = Identity::User(14);
const MEMBER_ID: i64 = 15;
const MEMBER: Identity = Identity::User(MEMBER_ID);

fn admission(identity: Identity, role: Role) -> rtc::Admission {
    rtc::Admission {
        room: ROUND.room,
        identity,
        role,
        granted: true,
        ended: false,
        banned: false,
        locked: false,
        existing_participant: false,
        guest_access: false,
        guest_allowed: false,
        lobby: rtc::Lobby::Direct,
        recording_active: false,
    }
}

#[test]
fn keyboard_repeats_do_not_duplicate_hands_and_old_controls_expire_on_rejoin() {
    let mut sessions = rtc::RtcSessionPolicy::default();
    let host = sessions.admit(admission(HOST, Role::Host), 1).unwrap();
    sessions.activate(host).unwrap();
    let member = admission(MEMBER, Role::Member);
    let mut locked = member;
    locked.locked = true;
    assert_eq!(sessions.admit(locked, 2), Err(rtc::Refusal::LobbyClosed));
    let first = sessions.admit(member, 3).unwrap();
    sessions.activate(first).unwrap();
    assert_eq!(
        sessions.admit(member, 3),
        Err(rtc::Refusal::AlreadyAdmitted)
    );

    let scope = hands::Scope {
        tenant_id: TENANT,
        meeting_id: ROUND.meeting_id,
        room: ROUND.room,
    };
    let participant = |identity| hands::Participant { scope, identity };
    let mut queue = hands::HandRaiseQueue::new(scope, 1).unwrap();
    let moderator = queue.join(participant(HOST), hands::Role::Host).unwrap();
    let old = queue
        .join(participant(MEMBER), hands::Role::Member)
        .unwrap();
    let raised = queue.raise(&old).unwrap();
    assert_eq!(queue.raise(&old), Err(hands::Denial::AlreadyRaised));
    assert_eq!(queue.raise(&moderator), Err(hands::Denial::QueueFull));
    assert_eq!(queue.hands(&moderator).unwrap(), &[raised]);

    assert_eq!(sessions.leave(first), Ok(None));
    queue.leave(&old).unwrap();
    assert!(queue.hands(&moderator).unwrap().is_empty());
    let second = sessions.admit(member, 4).unwrap();
    sessions.activate(second).unwrap();
    let current = queue
        .join(participant(MEMBER), hands::Role::Member)
        .unwrap();
    let next = queue.raise(&current).unwrap();
    assert_eq!(next.sequence, raised.sequence + 1);
    assert_eq!(sessions.leave(first), Err(rtc::Refusal::Inactive));
    assert_eq!(queue.lower(&old, next), Err(hands::Denial::Inactive));
    assert_eq!(queue.lower(&current, raised), Err(hands::Denial::StaleHand));
    assert_eq!(queue.hands(&moderator).unwrap(), &[next]);
    queue.lower(&current, next).unwrap();
    assert!(queue.hands(&moderator).unwrap().is_empty());
    assert_eq!(sessions.leave(second), Ok(None));
    assert_eq!(sessions.activate(host), Ok(()));
}

const SOURCE: stream::Scope = stream::Scope {
    tenant_id: TENANT,
    round: ROUND,
    speaker: HOST,
};

fn captions(enabled: bool, requester: Identity) -> Result<live::LiveCaptionPolicy, live::Refusal> {
    let grant = live::MeetingGrant {
        scope: ROUND,
        feature_enabled: enabled,
        meeting_enabled: true,
        allow_translation: true,
        allow_transcript: true,
        allow_guest_viewing: false,
    };
    let roster =
        [(HOST, Role::Host), (MEMBER, Role::Member)].map(|(identity, role)| live::Participant {
            room: ROUND.room,
            identity,
            role,
        });
    live::LiveCaptionPolicy::enable(grant, requester, live::Options::default(), &roster)
}

#[test]
fn reading_caption_status_cannot_enable_capture_or_resume_after_withdrawal() {
    use live::{Consent, Refusal, State};
    assert_eq!(captions(false, HOST).err(), Some(Refusal::Disabled));
    assert_eq!(captions(true, MEMBER).err(), Some(Refusal::InvalidRoster));
    let mut policy = captions(true, HOST).unwrap();
    let mut input = stream::CaptionStreamRateGuard::new(SOURCE).unwrap();
    let agree = Consent::Grant(live::Options::default());
    assert_eq!(
        policy.consent(ROUND, HOST, agree),
        Ok(State::AwaitingConsent)
    );
    assert_eq!(policy.state(), State::AwaitingConsent);
    assert_eq!(
        input.admit(&policy, SOURCE, 1, "Ready", 10),
        Err(stream::Denial::Consent(Refusal::ConsentRequired))
    );
    assert_eq!(policy.consent(ROUND, MEMBER, agree), Ok(State::Live));
    input.admit(&policy, SOURCE, 1, "Ready", 11).unwrap();
    assert_eq!(
        policy.consent(ROUND, MEMBER, Consent::Withdraw),
        Ok(State::Stopped)
    );
    // The final was queued before consent changed. Check again at publication.
    assert_eq!(
        policy
            .line(
                ROUND,
                HOST,
                live::Kind::Final,
                "Ready",
                live::Redaction::Cleared,
                12,
            )
            .err(),
        Some(Refusal::Stopped)
    );
    assert_eq!(policy.consent(ROUND, MEMBER, agree), Err(Refusal::Stopped));
    assert_eq!(
        input.admit(&policy, SOURCE, 2, "Later", 13),
        Err(stream::Denial::Consent(Refusal::Stopped))
    );
}

#[test]
fn screen_reader_feed_rejects_replayed_finals_without_retaining_speech() {
    let mut policy = captions(true, HOST).unwrap();
    let agree = live::Consent::Grant(live::Options::default());
    policy.consent(ROUND, HOST, agree).unwrap();
    assert_eq!(policy.consent(ROUND, MEMBER, agree), Ok(live::State::Live));
    let mut input = stream::CaptionStreamRateGuard::new(SOURCE).unwrap();
    // A malformed final must leave both the sequence and the full rate budget available.
    let boundary = format!("{}!", "听".repeat(341));
    assert_eq!(
        input.admit(&policy, SOURCE, 1, &format!("{boundary}!"), 0),
        Err(stream::Denial::ChunkTooLarge)
    );
    for text in ["Next\nSpeaker", "Next\u{202e}Speaker", "\t"] {
        assert_eq!(
            input.admit(&policy, SOURCE, 1, text, 0),
            Err(stream::Denial::InvalidText)
        );
    }
    let lines = [
        boundary.as_str(),
        "欢迎",
        "Grüße",
        "One",
        "Two",
        "Three",
        "Four",
        "Five",
    ];
    for (index, text) in lines.into_iter().enumerate() {
        let seq = index as u64 + 1;
        input.admit(&policy, SOURCE, seq, text, 0).unwrap();
        let mut frame = policy
            .line(
                ROUND,
                HOST,
                live::Kind::Final,
                text,
                live::Redaction::Cleared,
                0,
            )
            .unwrap();
        assert_eq!(frame.for_viewer(MEMBER), Ok(text));
        assert_eq!(
            frame.for_viewer(Identity::Guest(MEMBER_ID)),
            Err(live::Refusal::Forbidden)
        );
        assert!(frame.take_translation().is_none());
        assert!(frame.transcript(live::LegalHold::Active).unwrap().is_none());
        assert_eq!(
            input.admit(&policy, SOURCE, seq, text, 0),
            Err(stream::Denial::InvalidSequence)
        );
    }
    assert_eq!(
        input.admit(&policy, SOURCE, 9, "Next", 999),
        Err(stream::Denial::RateLimited)
    );
    assert_eq!(
        input.admit(&policy, SOURCE, 8, "Five", 1000),
        Err(stream::Denial::InvalidSequence)
    );
    input.admit(&policy, SOURCE, 9, "Next", 1000).unwrap();
    let frame = policy
        .line(
            ROUND,
            HOST,
            live::Kind::Final,
            "Next",
            live::Redaction::Mask,
            1000,
        )
        .unwrap();
    assert_eq!(frame.for_viewer(MEMBER), Ok("[redacted]"));
}

#[test]
fn assistive_room_controls_require_the_current_device_and_admission() {
    use room::{Action, Denial, Request, RoomTelephonyGuard};
    let scope = room::Scope {
        tenant: ReferenceId::new(TENANT).unwrap(),
        meeting: MeetingId::new(ROUND.meeting_id).unwrap(),
    };
    let site = SiteRef {
        tenant_id: TENANT,
        site_id: 20,
    };
    let join = Request {
        actor: ActorId::new(MEMBER_ID).unwrap(),
        client: room::Client::Human,
        binding: HandoffBinding {
            operation: OperationId([1; 16]),
            meeting: scope.meeting,
            query: CapabilityQuery {
                tenant_id: TENANT,
                provider_id: 21,
                capability: Capability::MeetingRoom,
            },
            site,
            device: DeviceRef {
                site,
                device_id: 22,
            },
        },
        action: Action::Join,
        payload_digest: Digest([1; 32]),
    };
    let grant = |allowed| room::Grant {
        allowed,
        authorized_approver: None,
    };
    let apply =
        |guard: &mut RoomTelephonyGuard, request| guard.apply(request, Some(&grant(request)), None);
    let mut disabled = RoomTelephonyGuard::new(scope, room::Capabilities::default(), 1).unwrap();
    assert_eq!(apply(&mut disabled, join), Err(Denial::Unavailable));
    let capabilities = room::Capabilities {
        meeting_room: true,
        telephony: false,
    };
    let mut guard = RoomTelephonyGuard::new(scope, capabilities, 1).unwrap();
    let control = Request {
        action: Action::Control {
            admission: join.binding.operation,
        },
        binding: HandoffBinding {
            operation: OperationId([2; 16]),
            ..join.binding
        },
        payload_digest: Digest([2; 32]),
        ..join
    };
    for device_id in [-1, 0] {
        let mut invalid = join;
        invalid.binding.device.device_id = device_id;
        assert_eq!(apply(&mut guard, invalid), Err(Denial::InvalidBinding));
    }
    let mut foreign = join;
    foreign.binding.device.site.tenant_id += 1;
    assert_eq!(apply(&mut guard, foreign), Err(Denial::InvalidBinding));
    apply(&mut guard, join).unwrap();
    assert_eq!(
        guard.apply(control, Some(&grant(join)), None),
        Err(Denial::Forbidden)
    );
    apply(&mut guard, control).unwrap();
    guard.depart(&join).unwrap();

    let mut reconnect = join;
    reconnect.binding.operation = OperationId([3; 16]);
    apply(&mut guard, reconnect).unwrap();
    assert_eq!(guard.depart(&join), Err(Denial::Inactive));
    assert_eq!(apply(&mut guard, control), Err(Denial::Inactive));
    let mut current = control;
    current.action = Action::Control {
        admission: reconnect.binding.operation,
    };
    current.binding.operation = OperationId([4; 16]);
    current.payload_digest = Digest([4; 32]);
    let mut redirected = current;
    redirected.binding.device.device_id += 1;
    redirected.binding.operation = OperationId([5; 16]);
    redirected.payload_digest = Digest([5; 32]);
    assert_eq!(apply(&mut guard, redirected), Err(Denial::Inactive));
    assert_eq!(apply(&mut guard, current), Ok(()));
}
