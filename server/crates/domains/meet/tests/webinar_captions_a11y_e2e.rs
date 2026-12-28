//! Exercise the public Meet policies with committed facts for one webinar.
//! The caller applies revocation to each policy and dispatches RTC actions.

use setjoin_meet::artifact_authz::{self as artifact, Permissions, SessionState};
use setjoin_meet::host_transfer_guard::Membership;
use setjoin_meet::participant_role_cap::{Participant, Scope};
use setjoin_meet::webinar_policy::{Denial, MediaAction, Role, WebinarPolicy};
use setjoin_meet::webinar_recap_scope_guard::{self as controlled, Scoped};
use setjoin_meet::{
    caption_redact_guard as segment, caption_stream_rate_guard as stream,
    live_caption_policy as live, rtc_session_policy as rtc, webinar_policy as webinar,
    webinar_recap_guard as recap,
};

const EVENT: recap::Scope = recap::Scope {
    tenant_id: 11,
    meeting_id: 12,
    owner_id: 13,
    generation: 4,
};
const HOST: Participant = Participant {
    scope: Scope {
        tenant_id: EVENT.tenant_id,
        meeting_id: EVENT.meeting_id,
    },
    identity: rtc::Identity::User(EVENT.owner_id),
    admission: rtc::Role::Host,
};
const MEMBER_ID: i64 = 14;
const MEMBER: Participant = Participant {
    scope: HOST.scope,
    identity: rtc::Identity::User(MEMBER_ID),
    admission: rtc::Role::Member,
};

fn scoped<T>(value: T) -> Scoped<T> {
    Scoped {
        account: controlled::Account {
            mailbox_id: 21,
            company_id: 22,
        },
        value,
    }
}

fn principal(role: recap::Role) -> Scoped<recap::Principal> {
    scoped(recap::Principal {
        binding: recap::Binding {
            scope: EVENT,
            principal_id: MEMBER_ID,
            role,
        },
        membership: Membership::TenantMember,
        state: SessionState::Active,
    })
}

fn claims(binding: recap::Binding, purpose: recap::Purpose) -> recap::Token {
    recap::Token {
        binding,
        purpose,
        revoked: false,
        issued_at_secs: 100,
        expires_at_secs: 200,
    }
}

fn new_webinar() -> WebinarPolicy {
    WebinarPolicy::new(
        webinar::WebinarConfig {
            scope: HOST.scope,
            max_attendees: 10,
            max_presenters: 1,
            registration_mode: webinar::RegistrationMode::ApprovalRequired,
            qa_moderated: true,
            lobby_required_for_external: true,
            recording_notice_required: true,
        },
        HOST,
    )
    .unwrap()
}

#[test]
fn registration_and_admission_do_not_bypass_host_approval_or_media_roles() {
    let actor = principal(recap::Role::Attendee);
    let window = scoped(controlled::RegistrationWindow {
        scope: EVENT,
        open: true,
    });
    let grant = scoped(controlled::RegistrationGrant {
        binding: actor.value.binding,
        state: SessionState::Active,
        issued_at_secs: 90,
        expires_at_secs: 110,
    });
    actor
        .authorize_registration(&window, Some(&grant), 100)
        .unwrap();
    let mut event = new_webinar();
    let mut registration = event.register(MEMBER).unwrap();
    let seats = recap::Webinar {
        scope: EVENT,
        open: true,
        max_attendees: 10,
        max_presenters: 1,
        attendees: 0,
        presenters: 0,
        organizer_present: true,
    };
    let token = claims(actor.value.binding, recap::Purpose::Admission);
    for role in [recap::Role::Presenter, recap::Role::Organizer] {
        assert_eq!(
            seats.authorize_admission(&actor.value, &token, role, 101),
            Err(recap::Denial::Forbidden)
        );
    }
    seats
        .authorize_admission(&actor.value, &token, recap::Role::Attendee, 101)
        .unwrap();
    assert_eq!(
        event.join(MEMBER, &mut registration, Role::Attendee, true),
        Err(Denial::RegistrationRequired)
    );
    event
        .review_registration(HOST, &mut registration, true)
        .unwrap();
    assert_eq!(
        event.join(MEMBER, &mut registration, Role::Presenter, true),
        Err(Denial::Forbidden)
    );
    assert_eq!(
        event.join(MEMBER, &mut registration, Role::Attendee, false),
        Err(Denial::RecordingNoticeRequired)
    );
    event
        .join(MEMBER, &mut registration, Role::Attendee, true)
        .unwrap();
    assert_eq!(
        event.set_role(MEMBER, MEMBER, Role::Presenter),
        Err(Denial::Forbidden)
    );
    let check_media = |event: &WebinarPolicy, expected| {
        for action in [MediaAction::Unmute, MediaAction::ShareScreen] {
            assert_eq!(event.authorize_media(MEMBER, action), expected);
        }
    };
    check_media(&event, Err(Denial::Forbidden));
    event.set_role(HOST, MEMBER, Role::Presenter).unwrap();
    check_media(&event, Ok(()));
    event.set_role(HOST, MEMBER, Role::Attendee).unwrap();
    check_media(&event, Err(Denial::Forbidden));
}

#[test]
fn presenter_needs_separate_transcript_view_and_recap_rights_for_each_source() {
    use recap::{Purpose::Read, ReadAction, Source};
    let actor = principal(recap::Role::Presenter);
    let binding = actor.value.binding;
    let source = Source::Transcript(31);
    let item = scoped(recap::ArchiveItem {
        scope: EVENT,
        source,
        state: SessionState::Active,
        tenant_recording_consent: true,
    });
    let mut token = scoped(claims(binding, Read(ReadAction::Recap, source)));
    let mut grant = scoped(recap::RecapGrant {
        binding,
        source,
        active: true,
        permissions: Permissions {
            live_captions_view: true,
            ..Permissions::default()
        },
        recap: true,
        search: true,
    });
    let read = |token: &Scoped<recap::Token>, grant: &Scoped<recap::RecapGrant>| {
        actor.authorize_recap(&item, token, Some(grant), 120)
    };
    let viewer = artifact::Session {
        scope: artifact::Scope {
            tenant_id: EVENT.tenant_id,
            meeting_id: EVENT.meeting_id,
            principal_id: MEMBER_ID,
        },
        role: artifact::Role::Attendee,
        state: SessionState::Active,
        tenant_recording_consent: true,
        live_participant: true,
    };
    let live_grant = artifact::Grant {
        scope: viewer.scope,
        permissions: grant.value.permissions,
    };
    viewer
        .authorize(
            &live_grant,
            artifact::Artifact::LiveCaptions,
            artifact::Action::View,
        )
        .unwrap();
    let denied = Err(controlled::Denial::Forbidden);
    assert_eq!(read(&token, &grant), denied);
    grant.value.permissions.transcript_view = true;
    assert_eq!(read(&token, &grant), Ok(()));

    let search = scoped(claims(binding, Read(ReadAction::Search, source)));
    item.value
        .authorize(
            &actor.value,
            &search.value,
            &grant.value,
            ReadAction::Search,
            120,
        )
        .unwrap();
    assert_eq!(read(&search, &grant), denied);
    grant.value.recap = false;
    assert_eq!(read(&token, &grant), denied);
    grant.value.recap = true;
    grant.value.source = Source::Recording(31);
    assert_eq!(read(&token, &grant), denied);
    grant.value.source = source;
    grant.account.company_id += 1;
    assert_eq!(read(&token, &grant), denied);
    grant.account = actor.account;
    assert_eq!(read(&token, &grant), Ok(()));
    token.value.revoked = true;
    assert_eq!(read(&token, &grant), denied);
}

const ROUND: live::Scope = live::Scope {
    meeting_id: EVENT.meeting_id,
    room: 41,
    generation: 5,
};
const STREAM: stream::Scope = stream::Scope {
    tenant_id: EVENT.tenant_id,
    round: ROUND,
    speaker: MEMBER.identity,
};

fn captions() -> live::LiveCaptionPolicy {
    let grant = live::MeetingGrant {
        scope: ROUND,
        feature_enabled: true,
        meeting_enabled: true,
        allow_translation: false,
        allow_transcript: true,
        allow_guest_viewing: false,
    };
    let roster = [HOST, MEMBER].map(|p| live::Participant {
        room: ROUND.room,
        identity: p.identity,
        role: p.admission,
    });
    let options = live::Options {
        translate: false,
        retention: live::Retention::Transcript { days: 7 },
    };
    let mut policy =
        live::LiveCaptionPolicy::enable(grant, HOST.identity, options, &roster).unwrap();
    let consent = live::Consent::Grant(options);
    assert_eq!(
        policy.consent(ROUND, HOST.identity, consent),
        Ok(live::State::AwaitingConsent)
    );
    assert_eq!(
        policy.authorize_audio(ROUND, MEMBER.identity),
        Err(live::Refusal::ConsentRequired)
    );
    assert_eq!(
        policy.consent(ROUND, MEMBER.identity, consent),
        Ok(live::State::Live)
    );
    policy
}

#[test]
fn rejected_caption_metadata_preserves_sequence_and_utf8_byte_budget() {
    use stream::Denial::{
        ByteLimit, ChunkTooLarge, InvalidScope, InvalidSequence, InvalidText, InvalidTime,
        SequenceGap,
    };
    let mut policy = captions();
    let mut guard = stream::CaptionStreamRateGuard::new(STREAM).unwrap();
    let mut stale = STREAM;
    stale.round.generation -= 1;
    assert_eq!(
        guard.admit(&policy, stale, 1, "hello", 0),
        Err(InvalidScope)
    );
    let line = "é".repeat(live::MAX_LINE_BYTES / 2);
    let too_long = format!("{line}!");
    for (seq, text, time, reason) in [
        (0, "hello", 0, InvalidSequence),
        (stream::MAX_SEQUENCE_STEP + 1, "hello", 0, SequenceGap),
        (1, "hello", -1, InvalidTime),
        (1, "a\u{202e}b", 0, InvalidText),
        (1, too_long.as_str(), 0, ChunkTooLarge),
    ] {
        assert_eq!(guard.admit(&policy, STREAM, seq, text, time), Err(reason));
    }
    let count = stream::MAX_BYTES_PER_SECOND / line.len();
    for seq in 1..=count as u64 {
        guard.admit(&policy, STREAM, seq, &line, 0).unwrap();
        let frame = policy
            .line(
                ROUND,
                STREAM.speaker,
                live::Kind::Partial,
                &line,
                live::Redaction::Cleared,
                0,
            )
            .unwrap();
        assert_eq!(frame.for_viewer(HOST.identity), Ok(line.as_str()));
        assert!(frame.transcript(live::LegalHold::Clear).unwrap().is_none());
    }
    let next = count as u64 + 1;
    assert_eq!(guard.admit(&policy, STREAM, next, "x", 999), Err(ByteLimit));
    guard.admit(&policy, STREAM, next, "x", 1000).unwrap();
    assert_eq!(
        guard.admit(&policy, STREAM, next, "x", 1000),
        Err(InvalidSequence)
    );
}

#[test]
fn masked_final_keeps_bounded_timing_and_is_purged_on_speaker_removal() {
    use segment::{CaptionGuard, Denial::InvalidWindow, MAX_SEGMENT_MS, MAX_STREAM_MS};
    let mut policy = captions();
    let mut stream = stream::CaptionStreamRateGuard::new(STREAM).unwrap();
    let text = "unreviewed speech";
    stream.admit(&policy, STREAM, 1, text, 100).unwrap();
    let frame = policy
        .line(
            ROUND,
            STREAM.speaker,
            live::Kind::Final,
            text,
            live::Redaction::Mask,
            100,
        )
        .unwrap();
    assert_eq!(frame.for_viewer(HOST.identity), Ok("[redacted]"));
    assert_eq!(
        frame.for_viewer(rtc::Identity::User(99)),
        Err(live::Refusal::Forbidden)
    );
    let transcript = frame.transcript(live::LegalHold::Clear).unwrap().unwrap();
    assert_eq!(transcript.text, "[redacted]");
    assert_eq!(
        transcript.disposition,
        live::Disposition::ExpireAfter { days: 7 }
    );

    let mut buffer = CaptionGuard::new(ROUND.room).unwrap();
    let [host, speaker] = [HOST, MEMBER].map(|p| {
        let participant = segment::Participant {
            room: ROUND.room,
            identity: p.identity,
        };
        let permissions = segment::Permissions {
            role: p.admission,
            live_captions: Some(rtc::Consent::Granted),
            transcription: Some(rtc::Consent::Granted),
            consent_from_ms: 0,
            may_export: p.identity == HOST.identity,
        };
        buffer.update(participant, Some(permissions)).unwrap();
        participant
    });
    let start = MAX_STREAM_MS - MAX_SEGMENT_MS;
    for (from, to) in [
        (start, start),
        (start, start - 1),
        (start - 1, MAX_STREAM_MS),
        (start + 1, MAX_STREAM_MS + 1),
    ] {
        assert_eq!(
            buffer.push(speaker, from, to, transcript.text).err(),
            Some(InvalidWindow)
        );
    }
    let retained = buffer
        .push(speaker, start, MAX_STREAM_MS, transcript.text)
        .unwrap();
    let visible = retained.for_viewer(host).unwrap();
    assert_eq!(visible.speaker, speaker);
    assert_eq!((visible.start_ms, visible.end_ms), (start, MAX_STREAM_MS));
    assert_eq!(visible.text, "[redacted]");
    assert_eq!(buffer.export(host).unwrap().len(), 1);
    assert_eq!(
        buffer.export(speaker).err(),
        Some(segment::Denial::Forbidden)
    );
    buffer.update(speaker, None).unwrap();
    assert!(buffer.export(host).unwrap().is_empty());
}

fn admission(p: Participant, room: rtc::RoomId) -> rtc::Admission {
    rtc::Admission {
        room,
        identity: p.identity,
        role: p.admission,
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
fn global_revocation_evicts_active_and_connecting_seats_and_stops_caption_delivery() {
    let mut event = new_webinar();
    let mut registration = event.register(MEMBER).unwrap();
    event
        .review_registration(HOST, &mut registration, true)
        .unwrap();
    event
        .join(HOST, &mut registration, Role::Presenter, true)
        .unwrap();
    event.authorize_media(MEMBER, MediaAction::Unmute).unwrap();

    let mut sessions = rtc::RtcSessionPolicy::default();
    let host = sessions.admit(admission(HOST, ROUND.room), 100).unwrap();
    let main = admission(MEMBER, ROUND.room);
    let child = admission(MEMBER, ROUND.room + 1);
    let active = sessions.admit(main, 100).unwrap();
    sessions.activate(host).unwrap();
    sessions.activate(active).unwrap();
    let connecting = sessions.admit(child, 101).unwrap();
    let mut policy = captions();
    let mut guard = stream::CaptionStreamRateGuard::new(STREAM).unwrap();
    guard.admit(&policy, STREAM, 1, "queued", 1000).unwrap();

    let identity = MEMBER.identity;
    let actions = sessions.revoke_global(identity).unwrap();
    event.depart(MEMBER).unwrap();
    assert_eq!(policy.revoke(), live::State::Stopped);
    assert_eq!(actions.len(), 2);
    for room in [main.room, child.room] {
        assert!(actions.contains(&rtc::Action::RemoveParticipant { room, identity }));
    }
    for session in [active, connecting] {
        assert_eq!(sessions.activate(session), Err(rtc::Refusal::Inactive));
    }
    assert_eq!(sessions.admit(main, 102), Err(rtc::Refusal::Revoked));
    assert!(sessions.revoke_global(identity).unwrap().is_empty());
    sessions.activate(host).unwrap();
    assert_eq!(
        event.authorize_media(MEMBER, MediaAction::Unmute),
        Err(Denial::Inactive)
    );
    assert_eq!(
        guard.admit(&policy, STREAM, 2, "later", 1001),
        Err(stream::Denial::Consent(live::Refusal::Stopped))
    );
    assert_eq!(
        policy
            .line(
                ROUND,
                identity,
                live::Kind::Final,
                "queued",
                live::Redaction::Cleared,
                1002
            )
            .err(),
        Some(live::Refusal::Stopped)
    );
}
