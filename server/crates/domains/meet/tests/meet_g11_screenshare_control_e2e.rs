//! G11 (#1186) exercises presenter control at Meet's media delivery boundary.

use setjoin_meet::{
    record_quorum_gate::{Participant, RecordQuorumGate},
    rtc_session_policy::{Consent, Identity, RecordingAccess, Role},
    screen_share_guard::{Admission, Denial, Publication, Safeguards, ScreenShareGuard, Video},
    screen_share_office_policy::{
        Denial as ShareDenial, DocumentState, Intent, RecordingSync, Sensitivity, Share, ShareMode,
        ShareRequest, Transition,
    },
    screen_share_policy_guard::{self as policy, ScreenSharePolicyGuard},
};

const CALL: policy::Scope = policy::Scope {
    tenant_id: 3,
    meeting_id: 7,
    room: 11,
};
const HOST: Participant = Participant {
    room: CALL.room,
    identity: Identity::User(1),
    role: Role::Host,
};
const MEMBER: Participant = Participant {
    identity: Identity::User(2),
    role: Role::Member,
    ..HOST
};
const VIDEO: Video = Video {
    width: 1920,
    height: 1080,
    fps: 15,
};

fn call() -> (ScreenShareGuard, RecordQuorumGate) {
    (
        ScreenShareGuard::new(CALL.meeting_id, CALL.room).unwrap(),
        RecordQuorumGate::new(CALL.meeting_id, CALL.room, 0).unwrap(),
    )
}

fn facts(recording: &RecordQuorumGate) -> Safeguards<'_> {
    Safeguards {
        recording,
        recording_consent: None,
        watermark_consent: None,
        watermarked: false,
    }
}

fn screen(expected_epoch: u64) -> ShareRequest {
    ShareRequest {
        expected_epoch,
        intent: Intent::StartOrUpdate,
        document: DocumentState::Inactive,
        sensitivity: Sensitivity::Normal,
        requested_bps: 2_000_000,
    }
}

fn sharing(admission: &Admission) -> Share {
    let RecordingSync::Sharing(share) = admission.transition.recording_sync else {
        panic!("the recorder must receive the new presenter");
    };
    assert_eq!(share.mode, ShareMode::ScreenVideo);
    share
}

fn frame(epoch: u64) -> Publication {
    Publication {
        epoch,
        mode: ShareMode::ScreenVideo,
        sensitivity: Sensitivity::Normal,
        video: Some(VIDEO),
        bitrate_bps: 2_000_000,
    }
}

#[test]
fn member_can_resume_sharing_after_the_host_takes_over_and_stops() {
    let (mut guard, recording) = call();
    let live = facts(&recording);
    let host = guard.admit(HOST).unwrap();
    let member = guard.admit(MEMBER).unwrap();
    let peer = guard
        .admit(Participant {
            identity: Identity::User(3),
            ..MEMBER
        })
        .unwrap();
    let first = guard.share(&member, screen(0), Some(VIDEO), live).unwrap();
    assert_eq!(first.transition.evict, None);
    let original = sharing(&first);
    assert_eq!(original.presenter.participant_id, 2);
    let queued = frame(original.epoch);
    assert!(guard.permits(&member, queued, live));

    let takeover = ShareRequest {
        intent: Intent::TakeOver,
        ..screen(original.epoch)
    };
    for (actor, request, reason) in [
        (&peer, takeover, ShareDenial::HostRequired),
        (&host, screen(original.epoch), ShareDenial::PresenterBusy),
        (
            &host,
            ShareRequest {
                expected_epoch: 0,
                ..takeover
            },
            ShareDenial::StaleEpoch,
        ),
    ] {
        assert_eq!(
            guard.share(actor, request, Some(VIDEO), live),
            Err(Denial::Share(reason))
        );
        assert_eq!(guard.epoch(), original.epoch);
        assert!(guard.permits(&member, queued, live));
    }

    let replacement = guard.share(&host, takeover, Some(VIDEO), live).unwrap();
    assert_eq!(replacement.transition.evict, Some(original));
    let current = sharing(&replacement);
    assert_eq!(current.presenter.participant_id, 1);
    assert_eq!(current.epoch, original.epoch + 1);
    assert!(!guard.permits(&member, queued, live));
    assert!(!guard.permits(&member, frame(current.epoch), live));
    assert_eq!(
        guard.stop(&member, original.epoch),
        Err(Denial::Share(ShareDenial::StaleEpoch))
    );
    assert_eq!(
        guard.stop(&member, current.epoch),
        Err(Denial::Share(ShareDenial::NotPresenter))
    );
    assert!(guard.permits(&host, frame(current.epoch), live));

    let stopped = current.epoch + 1;
    assert_eq!(
        guard.stop(&host, current.epoch),
        Ok(Transition {
            evict: Some(current),
            recording_sync: RecordingSync::Stopped { epoch: stopped },
        })
    );
    assert!(!guard.permits(&host, frame(current.epoch), live));
    let resumed = guard
        .share(&member, screen(stopped), Some(VIDEO), live)
        .unwrap();
    assert_eq!(resumed.transition.evict, None);
    assert!(guard.permits(&member, frame(sharing(&resumed).epoch), live));
    assert!(!guard.permits(&member, queued, live));
}

#[test]
fn capture_limits_and_revocation_apply_to_queued_frames_across_reconnect() {
    let (mut guard, recording) = call();
    let live = facts(&recording);
    let mut member = guard.admit(MEMBER).unwrap();
    let request = ShareRequest {
        requested_bps: 4_000_000,
        ..screen(0)
    };
    let capture = Video {
        width: 3840,
        height: 2160,
        fps: 60,
    };
    let start = guard.share(&member, request, Some(capture), live).unwrap();
    let active = sharing(&start);
    assert_eq!(start.limits.max_video, Some(VIDEO));
    assert_eq!(active.max_bps, 2_000_000);
    let queued = frame(active.epoch);
    assert!(guard.permits(&member, queued, live));
    for video in [
        None,
        Some(Video {
            width: 1921,
            ..VIDEO
        }),
        Some(Video {
            height: 1081,
            ..VIDEO
        }),
        Some(Video { fps: 16, ..VIDEO }),
    ] {
        assert!(!guard.permits(&member, Publication { video, ..queued }, live));
    }
    for bitrate_bps in [0, 2_000_001] {
        assert!(!guard.permits(
            &member,
            Publication {
                bitrate_bps,
                ..queued
            },
            live
        ));
    }

    let next = active.epoch + 1;
    assert_eq!(
        guard.revoke(&mut member),
        Ok(Some(Transition {
            evict: Some(active),
            recording_sync: RecordingSync::Stopped { epoch: next },
        }))
    );
    assert!(!guard.permits(&member, queued, live));
    assert_eq!(
        guard.share(&member, screen(next), Some(VIDEO), live),
        Err(Denial::Share(ShareDenial::Revoked))
    );
    let rejoined = guard.admit(MEMBER).unwrap();
    let restart = guard
        .share(&rejoined, screen(next), Some(VIDEO), live)
        .unwrap();
    let fresh = sharing(&restart);
    assert_ne!(fresh.presenter.grant_id, active.presenter.grant_id);
    assert_eq!(guard.revoke(&mut member), Ok(None));
    assert!(!guard.permits(&rejoined, queued, live));
    assert!(!guard.permits(&member, frame(fresh.epoch), live));
    assert!(guard.permits(&rejoined, frame(fresh.epoch), live));
}

#[test]
fn sensitive_share_requires_confirmed_recording_stop_before_recovery() {
    fn protected(recording: &RecordQuorumGate) -> Safeguards<'_> {
        Safeguards {
            watermark_consent: Some(Consent::Granted),
            watermarked: true,
            ..facts(recording)
        }
    }

    let (mut guard, mut recording) = call();
    let member = guard.admit(MEMBER).unwrap();
    let access = RecordingAccess {
        room: CALL.room,
        live_parent: true,
        recording_enabled: true,
        drive_enabled: true,
        egress_ready: true,
    };
    let round = recording
        .request(HOST.identity, access, &[HOST, MEMBER])
        .unwrap();
    for seat in [HOST, MEMBER] {
        recording
            .consent(round, seat.identity, Consent::Granted)
            .unwrap();
    }
    recording
        .start_or_resume(round, HOST.identity, access)
        .unwrap();
    let live = Safeguards {
        recording_consent: Some(round),
        ..protected(&recording)
    };
    let request = ShareRequest {
        sensitivity: Sensitivity::Sensitive,
        ..screen(0)
    };
    let start = guard.share(&member, request, Some(VIDEO), live).unwrap();
    assert_eq!(start.limits.recording, Some(round));
    let active = sharing(&start);
    assert!(active.watermark_required);
    let queued = Publication {
        sensitivity: Sensitivity::Sensitive,
        ..frame(active.epoch)
    };
    assert!(guard.permits(&member, queued, live));
    assert!(!guard.permits(
        &member,
        queued,
        Safeguards {
            watermarked: false,
            ..live
        }
    ));

    recording
        .consent(round, MEMBER.identity, Consent::Withdrawn)
        .unwrap();
    assert_eq!(recording.pending_stop(), Some(round));
    let previous = Safeguards {
        recording_consent: Some(round),
        ..protected(&recording)
    };
    assert!(!guard.permits(&member, queued, previous));
    let update = ShareRequest {
        expected_epoch: active.epoch,
        ..request
    };
    assert_eq!(
        guard.share(&member, update, Some(VIDEO), protected(&recording)),
        Err(Denial::RecordingNotSynchronized)
    );
    recording.confirm_stopped(round).unwrap();
    let idle = protected(&recording);
    assert!(!guard.permits(&member, queued, idle));
    let withdrawn = Safeguards {
        watermark_consent: Some(Consent::Withdrawn),
        ..idle
    };
    assert_eq!(
        guard.share(&member, update, Some(VIDEO), withdrawn),
        Err(Denial::WatermarkRequired)
    );
    let resumed = guard.share(&member, update, Some(VIDEO), idle).unwrap();
    assert_eq!(resumed.transition.evict, Some(active));
    assert_eq!(resumed.limits.recording, None);
    let fresh = Publication {
        epoch: sharing(&resumed).epoch,
        ..queued
    };
    assert!(guard.permits(&member, fresh, idle));
    assert!(!guard.permits(&member, queued, idle));
}

#[test]
fn host_must_target_the_live_stream_after_a_session_change() {
    use policy::{Actor, Denial, Intent, Policy, PresenterMode};

    let mut room = ScreenSharePolicyGuard::new(CALL, 0).unwrap();
    let policy = Policy {
        scope: CALL,
        host_user_id: 1,
        presenters: PresenterMode::AllMembers,
        guests_disabled: true,
        max_streams: 1,
        allow_host_takeover: true,
        watermark_required: false,
    };
    let member = Actor {
        scope: CALL,
        identity: MEMBER.identity,
        session_id: 20,
        role: MEMBER.role,
        active: true,
        can_share: true,
        recording_consent: None,
        watermark_consent: None,
        watermarked: false,
    };
    let host = Actor {
        identity: HOST.identity,
        role: HOST.role,
        session_id: 10,
        ..member
    };
    let rejoined = Actor {
        session_id: 21,
        ..member
    };
    let permits = |room: &ScreenSharePolicyGuard, actor, stream: &policy::Stream| {
        ScreenSharePolicyGuard::permits(policy, actor, stream, |scope| {
            (scope == CALL).then_some(room)
        })
    };
    let old =
        ScreenSharePolicyGuard::start(policy, member, Intent::Start, |_| Some(&mut room)).unwrap();
    assert!(permits(&room, member, &old));
    for denied in [
        rejoined,
        Actor {
            can_share: false,
            ..member
        },
        Actor {
            active: false,
            ..member
        },
        Actor {
            scope: policy::Scope { room: 12, ..CALL },
            ..member
        },
    ] {
        assert!(!permits(&room, denied, &old));
    }
    room.revoke(&old);
    let current =
        ScreenSharePolicyGuard::start(policy, rejoined, Intent::Start, |_| Some(&mut room))
            .unwrap();
    assert!(!permits(&room, member, &old));
    assert!(permits(&room, rejoined, &current));

    let locked = Policy {
        allow_host_takeover: false,
        ..policy
    };
    for (rules, intent, reason) in [
        (policy, Intent::Start, Denial::StreamLimit),
        (locked, Intent::TakeOver(&current), Denial::Forbidden),
        (policy, Intent::TakeOver(&old), Denial::StaleStream),
    ] {
        assert_eq!(
            ScreenSharePolicyGuard::start(rules, host, intent, |_| Some(&mut room)).err(),
            Some(reason)
        );
        assert!(permits(&room, rejoined, &current));
    }
    let replacement =
        ScreenSharePolicyGuard::start(policy, host, Intent::TakeOver(&current), |_| {
            Some(&mut room)
        })
        .unwrap();
    assert!(!permits(&room, rejoined, &current));
    room.revoke(&current);
    assert!(permits(&room, host, &replacement));
    room.revoke(&replacement);
    assert!(!permits(&room, host, &replacement));
}
