//! One guard per live meeting, serialized with its recording quorum and media
//! delivery. Feed committed membership, document and consent facts for the
//! verified connection. Revoke on departure, authority loss or role change.
//! Apply evictions before publishing replacements and forward each transition
//! to the recorder. Recheck every publication, including queued media.
#![forbid(unsafe_code)]

use super::record_quorum_gate::{Participant, RecordQuorumGate, Scope, State};
use super::rtc_session_policy::{Consent, Identity, Role, RoomId};
use super::screen_share_office_policy::{
    self as office, BandwidthCaps, DocumentState, Grant, Sensitivity, ShareArbiter, ShareMode,
    ShareRequest, Transition,
};

/// Screen capture follows the Meet client's 1080p15 preset. Office decks use
/// only page and annotation sync, with no video track.
pub const MAX_VIDEO: Video = Video {
    width: 1920,
    height: 1080,
    fps: 15,
};
pub const BANDWIDTH: BandwidthCaps = BandwidthCaps {
    screen_video_bps: 2_000_000,
    office_deck_bps: 128_000,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Video {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
}

impl Video {
    fn capped(self, cap: Self) -> Option<Self> {
        if self.width == 0 || self.height == 0 || self.fps == 0 {
            return None;
        }
        Some(Self {
            width: self.width.min(cap.width),
            height: self.height.min(cap.height),
            fps: self.fps.min(cap.fps),
        })
    }
}

/// Fresh server evidence for this presenter. Supply the meeting's live gate
/// even when stopped. A recording grant names the exact round the presenter
/// accepted. Watermark consent and actual application are independent checks.
#[derive(Clone, Copy)]
pub struct Safeguards<'a> {
    pub recording: &'a RecordQuorumGate,
    pub recording_consent: Option<Scope>,
    pub watermark_consent: Option<Consent>,
    pub watermarked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_video: Option<Video>,
    pub recording: Option<Scope>,
}

#[must_use = "apply the negotiated limits, eviction and recording transition"]
#[derive(Debug, Eq, PartialEq)]
pub struct Admission {
    pub limits: Limits,
    /// Includes the source, epoch, maximum bitrate and watermark requirement.
    pub transition: Transition,
}

#[derive(Clone, Copy, Debug)]
pub struct Publication {
    pub epoch: u64,
    pub mode: ShareMode,
    /// Current classification from authority. A change requires a new admission.
    pub sensitivity: Sensitivity,
    pub video: Option<Video>,
    pub bitrate_bps: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Share(office::Denial),
    WrongRoom,
    InvalidVideo,
    RecordingNotSynchronized,
    WatermarkRequired,
}

impl From<office::Denial> for Denial {
    fn from(reason: office::Denial) -> Self {
        Self::Share(reason)
    }
}

pub struct ScreenShareGuard {
    meeting_id: i64,
    room: RoomId,
    arbiter: ShareArbiter,
    limits: Option<Limits>,
}

impl ScreenShareGuard {
    pub fn new(meeting_id: i64, room: RoomId) -> Result<Self, Denial> {
        if room == 0 {
            return Err(Denial::WrongRoom);
        }
        Ok(Self {
            meeting_id,
            room,
            arbiter: ShareArbiter::new(meeting_id, BANDWIDTH)?,
            limits: None,
        })
    }

    /// Only live, verified participants with publishing rights may be admitted.
    pub fn admit(&mut self, participant: Participant) -> Result<Grant, Denial> {
        if participant.room != self.room {
            return Err(Denial::WrongRoom);
        }
        let (id, role) = match (participant.identity, participant.role) {
            (Identity::User(id), Role::Host) => (id, office::Role::Host),
            (Identity::User(id), Role::Member) => (id, office::Role::Member),
            _ => return Err(office::Denial::GuestSharingDisabled.into()),
        };
        Ok(self.arbiter.admit(id, role)?)
    }

    pub fn epoch(&self) -> u64 {
        self.arbiter.epoch()
    }

    fn check(&self, facts: Safeguards<'_>, watermark_required: bool) -> Result<(), Denial> {
        if watermark_required
            && (facts.watermark_consent != Some(Consent::Granted) || !facts.watermarked)
        {
            return Err(Denial::WatermarkRequired);
        }
        let gate = facts.recording;
        if gate.meeting_id() != self.meeting_id
            || gate.room() != self.room
            || gate.pending_stop().is_some()
        {
            return Err(Denial::RecordingNotSynchronized);
        }
        match facts.recording_consent {
            None if gate.state() == State::Stopped => Ok(()),
            Some(scope) => gate
                .authorize_capture(scope)
                .map_err(|_| Denial::RecordingNotSynchronized),
            _ => Err(Denial::RecordingNotSynchronized),
        }
    }

    /// Negotiate ceilings before changing the presenter lock. Only an explicit
    /// host takeover at the current epoch can replace another connection.
    pub fn share(
        &mut self,
        grant: &Grant,
        request: ShareRequest,
        video: Option<Video>,
        facts: Safeguards<'_>,
    ) -> Result<Admission, Denial> {
        self.check(facts, request.sensitivity == Sensitivity::Sensitive)?;
        let max_video = match (request.document, video) {
            (DocumentState::Inactive, Some(v)) => {
                Some(v.capped(MAX_VIDEO).ok_or(Denial::InvalidVideo)?)
            }
            (DocumentState::Active { .. }, None) => None,
            (DocumentState::Unavailable, _) => {
                return Err(office::Denial::DocumentUnavailable.into())
            }
            _ => return Err(Denial::InvalidVideo),
        };
        let transition = self.arbiter.share(grant, request)?;
        let limits = Limits {
            max_video,
            recording: facts.recording_consent,
        };
        self.limits = Some(limits);
        Ok(Admission { limits, transition })
    }

    /// Check measured settings without clamping. Starting, stopping or changing
    /// recording rounds requires a fresh share transition for the recorder.
    pub fn permits(&self, grant: &Grant, media: Publication, facts: Safeguards<'_>) -> bool {
        let (Some(limits), Some(share)) = (self.limits, self.arbiter.active()) else {
            return false;
        };
        let valid_video = match (media.video, limits.max_video) {
            (Some(actual), Some(cap)) => actual.capped(cap) == Some(actual),
            (None, None) => true,
            _ => false,
        };
        valid_video
            && share.watermark_required == (media.sensitivity == Sensitivity::Sensitive)
            && limits.recording == facts.recording_consent
            && self.check(facts, share.watermark_required).is_ok()
            && self.arbiter.permits(
                grant,
                media.epoch,
                media.mode,
                media.bitrate_bps,
                facts.watermarked,
            )
    }

    pub fn stop(&mut self, grant: &Grant, epoch: u64) -> Result<Transition, Denial> {
        let transition = self.arbiter.stop(grant, epoch)?;
        self.limits = None;
        Ok(transition)
    }

    pub fn revoke(&mut self, grant: &mut Grant) -> Result<Option<Transition>, Denial> {
        let eviction = self.arbiter.revoke(grant)?;
        if eviction.is_some() {
            self.limits = None;
        }
        Ok(eviction)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rtc_session_policy::RecordingAccess;
    use office::{Intent, RecordingSync};

    const HOST: Participant = Participant {
        room: 7,
        identity: Identity::User(1),
        role: Role::Host,
    };
    const MEMBER: Participant = Participant {
        identity: Identity::User(2),
        role: Role::Member,
        ..HOST
    };
    const REQUEST: ShareRequest = ShareRequest {
        expected_epoch: 0,
        intent: Intent::StartOrUpdate,
        document: DocumentState::Inactive,
        sensitivity: Sensitivity::Normal,
        requested_bps: u32::MAX,
    };
    const SCREEN: Publication = Publication {
        epoch: 1,
        mode: ShareMode::ScreenVideo,
        sensitivity: Sensitivity::Normal,
        video: Some(MAX_VIDEO),
        bitrate_bps: 2_000_000,
    };

    fn setup() -> Result<(ScreenShareGuard, RecordQuorumGate), Denial> {
        let guard = ScreenShareGuard::new(5, HOST.room)?;
        let gate =
            RecordQuorumGate::new(5, HOST.room, 0).map_err(|_| Denial::RecordingNotSynchronized)?;
        Ok((guard, gate))
    }

    fn facts(recording: &RecordQuorumGate) -> Safeguards<'_> {
        Safeguards {
            recording,
            recording_consent: None,
            watermark_consent: None,
            watermarked: false,
        }
    }

    #[test]
    fn guests_and_wrong_room_cannot_get_a_grant() -> Result<(), Denial> {
        assert!(ScreenShareGuard::new(0, 7).is_err());
        assert!(ScreenShareGuard::new(5, 0).is_err());
        let (mut guard, _) = setup()?;
        for (identity, role) in [
            (Identity::User(1), Role::GuestAccount),
            (Identity::Guest(1), Role::PublicGuest),
            (Identity::Guest(1), Role::Host),
        ] {
            assert!(matches!(
                guard.admit(Participant {
                    identity,
                    role,
                    ..HOST
                }),
                Err(Denial::Share(office::Denial::GuestSharingDisabled))
            ));
        }
        assert!(matches!(
            guard.admit(Participant { room: 8, ..MEMBER }),
            Err(Denial::WrongRoom)
        ));
        assert_eq!(guard.epoch(), 0);
        Ok(())
    }

    #[test]
    fn only_valid_host_takeover_evicts_and_late_revoke_cannot_stop_it() -> Result<(), Denial> {
        let (mut guard, gate) = setup()?;
        let mut owner = guard.admit(MEMBER)?;
        let other = guard.admit(Participant {
            identity: Identity::User(3),
            ..MEMBER
        })?;
        let mut host = guard.admit(HOST)?;
        let live = facts(&gate);
        let start = guard.share(&owner, REQUEST, SCREEN.video, live)?;
        let update = ShareRequest {
            expected_epoch: 1,
            ..REQUEST
        };
        let takeover = ShareRequest {
            intent: Intent::TakeOver,
            ..update
        };
        assert_eq!(
            guard.share(&host, update, SCREEN.video, live),
            Err(Denial::Share(office::Denial::PresenterBusy))
        );
        assert_eq!(
            guard.share(&other, takeover, SCREEN.video, live),
            Err(Denial::Share(office::Denial::HostRequired))
        );
        assert_eq!(
            guard.share(&host, takeover, None, live),
            Err(Denial::InvalidVideo)
        );
        assert!(guard.permits(&owner, SCREEN, live));
        let next = guard.share(&host, takeover, SCREEN.video, live)?;
        let retired = next.transition.evict.ok_or(Denial::InvalidVideo)?;
        assert_eq!(
            start.transition.recording_sync,
            RecordingSync::Sharing(retired)
        );
        assert!(!guard.permits(&owner, SCREEN, live));
        assert!(guard.stop(&owner, 1).is_err());
        assert_eq!(guard.revoke(&mut owner)?, None);
        let replacement = Publication { epoch: 2, ..SCREEN };
        assert!(guard.permits(&host, replacement, live));
        let stop = guard.revoke(&mut host)?.ok_or(Denial::InvalidVideo)?;
        assert_eq!(stop.recording_sync, RecordingSync::Stopped { epoch: 3 });
        assert!(!guard.permits(&host, replacement, live));
        Ok(())
    }

    #[test]
    fn negotiate_video_but_reject_zero_and_over_limit_publications() -> Result<(), Denial> {
        let (mut guard, gate) = setup()?;
        let member = guard.admit(MEMBER)?;
        let live = facts(&gate);
        let huge = Video {
            width: u32::MAX,
            height: u32::MAX,
            fps: u32::MAX,
        };
        let start = guard.share(&member, REQUEST, Some(huge), live)?;
        assert_eq!(
            start.limits.max_video,
            Some(Video {
                width: 1920,
                height: 1080,
                fps: 15
            })
        );
        assert!(guard.permits(&member, SCREEN, live));
        for video in [
            Video {
                width: 1921,
                ..MAX_VIDEO
            },
            Video {
                height: 1081,
                ..MAX_VIDEO
            },
            Video {
                fps: 16,
                ..MAX_VIDEO
            },
        ] {
            assert!(!guard.permits(
                &member,
                Publication {
                    video: Some(video),
                    ..SCREEN
                },
                live
            ));
        }
        for bitrate_bps in [0, 2_000_001] {
            assert!(!guard.permits(
                &member,
                Publication {
                    bitrate_bps,
                    ..SCREEN
                },
                live
            ));
        }
        let update = ShareRequest {
            expected_epoch: 1,
            requested_bps: 32_000,
            ..REQUEST
        };
        for video in [
            Video {
                width: 0,
                ..MAX_VIDEO
            },
            Video {
                height: 0,
                ..MAX_VIDEO
            },
            Video {
                fps: 0,
                ..MAX_VIDEO
            },
        ] {
            assert_eq!(
                guard.share(&member, update, Some(video), live),
                Err(Denial::InvalidVideo)
            );
            assert!(!guard.permits(
                &member,
                Publication {
                    video: Some(video),
                    ..SCREEN
                },
                live
            ));
        }
        let small = Some(Video {
            width: 640,
            height: 480,
            fps: 5,
        });
        let reduced = guard.share(&member, update, small, live)?;
        assert_eq!(reduced.limits.max_video, small);
        let media = Publication {
            epoch: 2,
            video: small,
            bitrate_bps: 32_000,
            ..SCREEN
        };
        assert!(guard.permits(&member, media, live));
        assert!(!guard.permits(
            &member,
            Publication {
                video: SCREEN.video,
                ..media
            },
            live
        ));
        assert!(!guard.permits(
            &member,
            Publication {
                bitrate_bps: 32_001,
                ..media
            },
            live
        ));
        Ok(())
    }

    #[test]
    fn sensitivity_change_fences_the_old_screen_even_if_update_fails() -> Result<(), Denial> {
        let (mut guard, gate) = setup()?;
        let host = guard.admit(HOST)?;
        let live = facts(&gate);
        let _start = guard.share(&host, REQUEST, SCREEN.video, live)?;
        let sensitive = ShareRequest {
            expected_epoch: 1,
            sensitivity: Sensitivity::Sensitive,
            ..REQUEST
        };
        let media = Publication {
            sensitivity: sensitive.sensitivity,
            ..SCREEN
        };
        assert_eq!(
            guard.share(&host, sensitive, SCREEN.video, live),
            Err(Denial::WatermarkRequired)
        );
        assert!(!guard.permits(&host, media, live));
        let approved = Safeguards {
            watermark_consent: Some(Consent::Granted),
            watermarked: true,
            ..live
        };
        assert!(!guard.permits(&host, media, approved));
        let _update = guard.share(&host, sensitive, SCREEN.video, approved)?;
        let updated = Publication { epoch: 2, ..media };
        assert!(guard.permits(&host, updated, approved));
        assert!(!guard.permits(&host, updated, live));
        Ok(())
    }

    #[test]
    fn sensitive_deck_requires_watermark_and_excludes_video() -> Result<(), Denial> {
        let (mut guard, gate) = setup()?;
        let member = guard.admit(MEMBER)?;
        let deck = ShareRequest {
            document: DocumentState::Active {
                presentation_id: 6,
                manifest_generation: 9,
            },
            sensitivity: Sensitivity::Sensitive,
            ..REQUEST
        };
        let media = Publication {
            mode: ShareMode::OfficeDeck {
                presentation_id: 6,
                manifest_generation: 9,
            },
            sensitivity: deck.sensitivity,
            video: None,
            bitrate_bps: 128_000,
            ..SCREEN
        };
        let allowed = Safeguards {
            watermark_consent: Some(Consent::Granted),
            watermarked: true,
            ..facts(&gate)
        };
        let blocked = [
            Safeguards {
                watermark_consent: None,
                ..allowed
            },
            Safeguards {
                watermark_consent: Some(Consent::Declined),
                ..allowed
            },
            Safeguards {
                watermark_consent: Some(Consent::Withdrawn),
                ..allowed
            },
            Safeguards {
                watermarked: false,
                ..allowed
            },
        ];
        for missing in blocked {
            assert_eq!(
                guard.share(&member, deck, None, missing),
                Err(Denial::WatermarkRequired)
            );
        }
        assert_eq!(
            guard.share(&member, deck, SCREEN.video, allowed),
            Err(Denial::InvalidVideo)
        );
        let start = guard.share(&member, deck, None, allowed)?;
        assert_eq!(start.limits.max_video, None);
        assert!(guard.permits(&member, media, allowed));
        for missing in blocked {
            assert!(!guard.permits(&member, media, missing));
        }
        assert!(!guard.permits(
            &member,
            Publication {
                bitrate_bps: 128_001,
                ..media
            },
            allowed
        ));
        assert!(!guard.permits(
            &member,
            Publication {
                video: SCREEN.video,
                ..media
            },
            allowed
        ));
        assert!(!guard.permits(&member, SCREEN, allowed));
        Ok(())
    }

    #[test]
    fn stopped_gate_must_match_meeting_and_room_for_share_and_publication() -> Result<(), Denial> {
        for (meeting_id, room) in [(6, HOST.room), (5, 8)] {
            let (mut guard, gate) = setup()?;
            let member = guard.admit(MEMBER)?;
            let foreign = RecordQuorumGate::new(meeting_id, room, 0)
                .map_err(|_| Denial::RecordingNotSynchronized)?;
            assert_eq!(
                guard.share(&member, REQUEST, SCREEN.video, facts(&foreign)),
                Err(Denial::RecordingNotSynchronized)
            );
            assert_eq!(guard.epoch(), 0);
            let _start = guard.share(&member, REQUEST, SCREEN.video, facts(&gate))?;
            assert!(!guard.permits(&member, SCREEN, facts(&foreign)));
            assert!(guard.permits(&member, SCREEN, facts(&gate)));
        }
        Ok(())
    }

    #[test]
    fn recording_changes_require_exact_consent_and_a_new_transition() -> Result<(), Denial> {
        let (mut guard, mut gate) = setup()?;
        let member = guard.admit(MEMBER)?;
        let _start = guard.share(&member, REQUEST, SCREEN.video, facts(&gate))?;
        let access = RecordingAccess {
            room: HOST.room,
            live_parent: true,
            recording_enabled: true,
            drive_enabled: true,
            egress_ready: true,
        };
        let scope = gate
            .request(HOST.identity, access, &[HOST, MEMBER])
            .map_err(|_| Denial::RecordingNotSynchronized)?;
        assert!(!guard.permits(&member, SCREEN, facts(&gate)));
        for actor in [HOST.identity, MEMBER.identity] {
            gate.consent(scope, actor, Consent::Granted)
                .map_err(|_| Denial::RecordingNotSynchronized)?;
        }
        gate.start_or_resume(scope, HOST.identity, access)
            .map_err(|_| Denial::RecordingNotSynchronized)?;
        let update = ShareRequest {
            expected_epoch: 1,
            ..REQUEST
        };
        for recording_consent in [
            None,
            Some(Scope {
                meeting_id: 6,
                ..scope
            }),
            Some(Scope { room: 8, ..scope }),
            Some(Scope {
                generation: 2,
                ..scope
            }),
        ] {
            let invalid = Safeguards {
                recording_consent,
                ..facts(&gate)
            };
            assert_eq!(
                guard.share(&member, update, SCREEN.video, invalid),
                Err(Denial::RecordingNotSynchronized)
            );
        }
        let approved = Safeguards {
            recording_consent: Some(scope),
            ..facts(&gate)
        };
        assert!(!guard.permits(&member, SCREEN, approved));
        let synced = guard.share(&member, update, SCREEN.video, approved)?;
        assert_eq!(synced.limits.recording, Some(scope));
        let media = Publication { epoch: 2, ..SCREEN };
        assert!(guard.permits(&member, media, approved));
        assert!(!guard.permits(&member, media, facts(&gate)));
        gate.consent(scope, MEMBER.identity, Consent::Withdrawn)
            .map_err(|_| Denial::RecordingNotSynchronized)?;
        let resume = ShareRequest {
            expected_epoch: 2,
            ..REQUEST
        };
        assert_eq!(
            guard.share(&member, resume, SCREEN.video, facts(&gate)),
            Err(Denial::RecordingNotSynchronized)
        );
        gate.confirm_stopped(scope)
            .map_err(|_| Denial::RecordingNotSynchronized)?;
        assert!(!guard.permits(&member, media, facts(&gate)));
        let stop = guard.stop(&member, 2)?;
        assert_eq!(stop.recording_sync, RecordingSync::Stopped { epoch: 3 });
        Ok(())
    }
}
