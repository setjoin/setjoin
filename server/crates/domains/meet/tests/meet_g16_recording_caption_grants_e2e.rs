//! G16 (#1188) checks consent at capture and current grants at delivery.

use setjoin_meet::artifact_authz::{
    Action::{Download, Export, View},
    Artifact::{LiveCaptions, Recording, Transcript},
    Denial::{ConsentRequired, Forbidden, InactiveSession, InvalidScope, NotLive},
    Grant, Permissions, Role, Scope, Session, SessionState,
};
use setjoin_meet::host_transfer_guard::Membership;
use setjoin_meet::rtc_session_policy::{
    Consent, Identity::User, RecordingAccess, Role as RoomRole,
};
use setjoin_meet::{
    live_caption_policy as live, record_quorum_gate as rec, webinar_recap_guard as recap,
};

const SCOPE: Scope = Scope {
    tenant_id: 11,
    meeting_id: 22,
    principal_id: 33,
};
const HOST_ID: i64 = 44;

fn meeting() -> (live::MeetingGrant, [live::Participant; 2]) {
    let room = 55;
    let grant = live::MeetingGrant {
        scope: live::Scope {
            meeting_id: SCOPE.meeting_id,
            room,
            generation: 1,
        },
        feature_enabled: true,
        meeting_enabled: true,
        allow_translation: false,
        allow_transcript: false,
        allow_guest_viewing: false,
    };
    let roster = [
        live::Participant {
            room,
            identity: User(HOST_ID),
            role: RoomRole::Host,
        },
        live::Participant {
            room,
            identity: User(SCOPE.principal_id),
            role: RoomRole::Member,
        },
    ];
    (grant, roster)
}

#[test]
fn recording_consent_and_withdrawal_leave_live_caption_consent_independent() {
    let (grant, roster) = meeting();
    let [host, member] = roster.map(|p| p.identity);
    let room = grant.scope.room;
    let access = RecordingAccess {
        room,
        live_parent: true,
        recording_enabled: true,
        drive_enabled: true,
        egress_ready: true,
    };
    let mut recording = rec::RecordQuorumGate::new(SCOPE.meeting_id, room, 0).unwrap();
    let round = recording.request(host, access, &roster).unwrap();
    for actor in [host, member] {
        recording.consent(round, actor, Consent::Granted).unwrap();
    }
    recording.start_or_resume(round, host, access).unwrap();
    assert_eq!(recording.authorize_capture(round), Ok(()));

    let ephemeral = live::Options::default();
    let mut captions = live::LiveCaptionPolicy::enable(grant, host, ephemeral, &roster).unwrap();
    let vote = live::Consent::Grant(ephemeral);
    captions.consent(grant.scope, host, vote).unwrap();
    assert_eq!(
        captions.authorize_audio(grant.scope, member),
        Err(live::Refusal::ConsentRequired)
    );
    assert_eq!(
        captions.consent(grant.scope, member, vote),
        Ok(live::State::Live)
    );

    assert_eq!(
        recording.consent(round, member, Consent::Withdrawn),
        Ok(rec::State::Stopped)
    );
    assert_eq!(recording.pending_stop(), Some(round));
    assert_eq!(
        recording.authorize_capture(round),
        Err(rec::Refusal::WrongState)
    );
    recording.confirm_stopped(round).unwrap();
    let line = captions
        .line(
            grant.scope,
            member,
            live::Kind::Final,
            "live only",
            live::Redaction::Cleared,
            100,
        )
        .unwrap();
    assert_eq!(line.for_viewer(host), Ok("live only"));
    assert!(line.transcript(live::LegalHold::Active).unwrap().is_none());
    assert_eq!(captions.revoke(), live::State::Stopped);
}

#[test]
fn transcript_retention_requires_both_meeting_permission_and_exact_participant_consent() {
    let (mut grant, roster) = meeting();
    let [host, member] = roster.map(|p| p.identity);
    let retained = live::Options {
        translate: false,
        retention: live::Retention::Transcript { days: 7 },
    };
    assert!(matches!(
        live::LiveCaptionPolicy::enable(grant, host, retained, &roster),
        Err(live::Refusal::Forbidden)
    ));
    grant.allow_transcript = true;
    let vote = live::Consent::Grant(retained);
    let mut captions = live::LiveCaptionPolicy::enable(grant, host, retained, &roster).unwrap();
    captions.consent(grant.scope, host, vote).unwrap();
    let live_only = live::Consent::Grant(live::Options::default());
    assert_eq!(
        captions.consent(grant.scope, member, live_only),
        Ok(live::State::Stopped)
    );
    assert_eq!(
        captions.authorize_audio(grant.scope, member),
        Err(live::Refusal::Stopped)
    );

    grant.scope.generation += 1;
    let mut captions = live::LiveCaptionPolicy::enable(grant, host, retained, &roster).unwrap();
    assert_eq!(
        captions.consent(grant.scope, host, vote),
        Ok(live::State::AwaitingConsent)
    );
    assert_eq!(
        captions.consent(grant.scope, member, vote),
        Ok(live::State::Live)
    );
    let line = captions
        .line(
            grant.scope,
            member,
            live::Kind::Final,
            "retained",
            live::Redaction::Cleared,
            200,
        )
        .unwrap();
    let entry = line.transcript(live::LegalHold::Clear).unwrap().unwrap();
    assert_eq!(entry.text, "retained");
    assert_eq!(
        entry.disposition,
        live::Disposition::ExpireAfter { days: 7 }
    );
}

fn session(role: Role) -> Session {
    Session {
        scope: SCOPE,
        role,
        state: SessionState::Active,
        tenant_recording_consent: true,
        live_participant: true,
    }
}

// Keep the recap entitlement and source binding valid while changing only artifact rights.
fn read_recap(source: recap::Source, permissions: Permissions) -> Result<(), recap::Denial> {
    let scope = recap::Scope {
        tenant_id: SCOPE.tenant_id,
        meeting_id: SCOPE.meeting_id,
        owner_id: HOST_ID,
        generation: 1,
    };
    let binding = recap::Binding {
        scope,
        principal_id: SCOPE.principal_id,
        role: recap::Role::Attendee,
    };
    let viewer = recap::Principal {
        binding,
        membership: Membership::TenantMember,
        state: SessionState::Active,
    };
    let item = recap::ArchiveItem {
        scope,
        source,
        state: SessionState::Active,
        tenant_recording_consent: true,
    };
    let action = recap::ReadAction::Recap;
    let token = recap::Token {
        binding,
        purpose: recap::Purpose::Read(action, source),
        revoked: false,
        issued_at_secs: 100,
        expires_at_secs: 200,
    };
    let grant = recap::RecapGrant {
        binding,
        source,
        active: true,
        permissions,
        recap: true,
        search: false,
    };
    item.authorize(&viewer, &token, &grant, action, 150)
}

#[test]
fn switching_the_only_view_grant_changes_both_direct_and_recap_access() {
    let viewer = session(Role::Attendee);
    let mut grant = Grant {
        scope: SCOPE,
        permissions: Permissions::default(),
    };
    let views = |grant: &Grant| {
        [Recording, Transcript, LiveCaptions].map(|kind| viewer.authorize(grant, kind, View))
    };
    let recaps = |grant: &Grant| {
        [recap::Source::Recording(61), recap::Source::Transcript(61)]
            .map(|source| read_recap(source, grant.permissions))
    };
    let denied = Err(recap::Denial::Forbidden);
    assert_eq!(views(&grant), [Err(Forbidden); 3]);
    assert_eq!(recaps(&grant), [denied; 2]);

    grant.permissions.live_captions_view = true;
    assert_eq!(views(&grant), [Err(Forbidden), Err(Forbidden), Ok(())]);
    assert_eq!(recaps(&grant), [denied; 2]);

    grant.permissions.live_captions_view = false;
    grant.permissions.recording_view = true;
    assert_eq!(views(&grant), [Ok(()), Err(Forbidden), Err(Forbidden)]);
    assert_eq!(recaps(&grant), [Ok(()), denied]);

    grant.permissions.recording_view = false;
    grant.permissions.transcript_view = true;
    assert_eq!(views(&grant), [Err(Forbidden), Ok(()), Err(Forbidden)]);
    assert_eq!(recaps(&grant), [denied, Ok(())]);
}

#[test]
fn consent_departure_and_revocation_restrict_different_deliveries() {
    let mut viewer = session(Role::Organizer);
    let mut grant = Grant {
        scope: SCOPE,
        permissions: Permissions {
            recording_view: true,
            transcript_view: true,
            live_captions_view: true,
            ..Permissions::default()
        },
    };
    assert_eq!(
        viewer.authorize(&grant, Recording, Download),
        Err(Forbidden)
    );
    assert_eq!(viewer.authorize(&grant, Transcript, Export), Err(Forbidden));
    grant.permissions.recording_download = true;
    assert_eq!(viewer.authorize(&grant, Recording, Download), Ok(()));
    assert_eq!(viewer.authorize(&grant, Transcript, Export), Err(Forbidden));
    grant.permissions.transcript_export = true;
    assert_eq!(viewer.authorize(&grant, Transcript, Export), Ok(()));
    assert_eq!(viewer.authorize(&grant, LiveCaptions, View), Ok(()));

    viewer.live_participant = false;
    assert_eq!(viewer.authorize(&grant, LiveCaptions, View), Err(NotLive));
    assert_eq!(viewer.authorize(&grant, Recording, View), Ok(()));
    assert_eq!(viewer.authorize(&grant, Transcript, View), Ok(()));

    viewer.tenant_recording_consent = false;
    for action in [View, Download] {
        assert_eq!(
            viewer.authorize(&grant, Recording, action),
            Err(ConsentRequired)
        );
    }
    assert_eq!(viewer.authorize(&grant, Transcript, Export), Ok(()));

    viewer.role = Role::Attendee;
    assert_eq!(viewer.authorize(&grant, Transcript, Export), Err(Forbidden));
    assert_eq!(viewer.authorize(&grant, Transcript, View), Ok(()));
    let other_meeting = Grant {
        scope: Scope {
            meeting_id: SCOPE.meeting_id + 1,
            ..SCOPE
        },
        permissions: grant.permissions,
    };
    assert_eq!(
        viewer.authorize(&other_meeting, Transcript, View),
        Err(InvalidScope)
    );
    viewer.state = SessionState::Revoked;
    assert_eq!(
        viewer.authorize(&grant, Transcript, View),
        Err(InactiveSession)
    );
}
