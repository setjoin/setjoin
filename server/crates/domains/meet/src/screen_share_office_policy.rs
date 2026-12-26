//! In-memory arbitration for one live meeting. The host supplies committed
//! membership, document access and sensitivity facts, never client assertions.
//! Keep one arbiter for the meeting lifetime and serialize changes with media
//! admission. On loss of authority, revoke the grant immediately.
//!
//! The caller applies evictions before enabling a replacement and forwards each
//! transition to any active recorder. This module performs no I/O.
#![forbid(unsafe_code)]

use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Host,
    Member,
    Guest,
}

/// A meeting participant can reconnect with a distinct grant. Delayed eviction
/// of an old connection must not tear down the replacement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Presenter {
    pub meeting_id: i64,
    pub participant_id: i64,
    pub grant_id: u64,
}

/// One handle per authorized connection. Revocation invalidates the handle even
/// when the connection is idle. Rejoining requires a new admission.
pub struct Grant {
    issuer: Arc<()>,
    presenter: Presenter,
    role: Role,
    revoked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DocumentState {
    /// Confirmed absence of a document is the only path to screen capture.
    Inactive,
    /// An authorized native Office rendition ready for page and annotation sync.
    Active {
        presentation_id: i64,
        manifest_generation: i64,
    },
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sensitivity {
    Normal,
    Sensitive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Intent {
    StartOrUpdate,
    TakeOver,
}

#[derive(Clone, Copy, Debug)]
pub struct ShareRequest {
    pub expected_epoch: u64,
    pub intent: Intent,
    pub document: DocumentState,
    pub sensitivity: Sensitivity,
    pub requested_bps: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct BandwidthCaps {
    pub screen_video_bps: u32,
    pub office_deck_bps: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShareMode {
    ScreenVideo,
    OfficeDeck {
        presentation_id: i64,
        manifest_generation: i64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Share {
    pub presenter: Presenter,
    pub epoch: u64,
    pub mode: ShareMode,
    pub max_bps: u32,
    pub watermark_required: bool,
}

/// The recorder switches between video and semantic deck events at this epoch.
/// Stopping a share leaves the meeting recording running.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordingSync {
    Sharing(Share),
    Stopped { epoch: u64 },
}

#[must_use = "evict the old publication and synchronize any active recording"]
#[derive(Debug, Eq, PartialEq)]
pub struct Transition {
    /// Retire exactly this publication, including on a same-presenter switch.
    pub evict: Option<Share>,
    pub recording_sync: RecordingSync,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidIdentity,
    GuestSharingDisabled,
    Revoked,
    StaleEpoch,
    PresenterBusy,
    NotPresenter,
    HostRequired,
    NoOtherPresenter,
    DocumentUnavailable,
    InvalidBandwidth,
    Exhausted,
}

pub struct ShareArbiter {
    // One allocation per arbiter. Counter values can repeat after recreation,
    // but this identity stays unique while any old grant exists.
    issuer: Arc<()>,
    meeting_id: i64,
    caps: BandwidthCaps,
    last_grant_id: u64,
    epoch: u64,
    active: Option<Share>,
}

impl ShareArbiter {
    pub fn new(meeting_id: i64, caps: BandwidthCaps) -> Result<Self, Denial> {
        if meeting_id <= 0 {
            return Err(Denial::InvalidIdentity);
        }
        if caps.office_deck_bps == 0 || caps.office_deck_bps >= caps.screen_video_bps {
            return Err(Denial::InvalidBandwidth);
        }
        Ok(Self {
            issuer: Arc::new(()),
            meeting_id,
            caps,
            last_grant_id: 0,
            epoch: 0,
            active: None,
        })
    }

    /// Call only for a verified, live participant with publishing rights.
    pub fn admit(&mut self, participant_id: i64, role: Role) -> Result<Grant, Denial> {
        if participant_id <= 0 {
            return Err(Denial::InvalidIdentity);
        }
        if role == Role::Guest {
            return Err(Denial::GuestSharingDisabled);
        }
        self.last_grant_id = self.last_grant_id.checked_add(1).ok_or(Denial::Exhausted)?;
        Ok(Grant {
            issuer: Arc::clone(&self.issuer),
            presenter: Presenter {
                meeting_id: self.meeting_id,
                participant_id,
                grant_id: self.last_grant_id,
            },
            role,
            revoked: false,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn active(&self) -> Option<Share> {
        self.active
    }

    fn check_issuer(&self, grant: &Grant) -> Result<(), Denial> {
        if !Arc::ptr_eq(&self.issuer, &grant.issuer) {
            return Err(Denial::InvalidIdentity);
        }
        Ok(())
    }

    fn check(&self, grant: &Grant, expected_epoch: u64) -> Result<(), Denial> {
        self.check_issuer(grant)?;
        if grant.revoked {
            return Err(Denial::Revoked);
        }
        if expected_epoch != self.epoch {
            return Err(Denial::StaleEpoch);
        }
        Ok(())
    }

    /// Every successful change fences the prior publication, even if only its
    /// sensitivity or bitrate changed. Denials leave the current share intact.
    pub fn share(&mut self, grant: &Grant, request: ShareRequest) -> Result<Transition, Denial> {
        self.check(grant, request.expected_epoch)?;
        let occupied_by_other = self.active.is_some_and(|s| s.presenter != grant.presenter);
        match request.intent {
            Intent::StartOrUpdate if occupied_by_other => return Err(Denial::PresenterBusy),
            Intent::TakeOver if grant.role != Role::Host => return Err(Denial::HostRequired),
            Intent::TakeOver if !occupied_by_other => return Err(Denial::NoOtherPresenter),
            _ => {}
        }

        let (mode, cap) = match request.document {
            DocumentState::Inactive => (ShareMode::ScreenVideo, self.caps.screen_video_bps),
            DocumentState::Active {
                presentation_id,
                manifest_generation,
            } if presentation_id > 0 && manifest_generation > 0 => (
                ShareMode::OfficeDeck {
                    presentation_id,
                    manifest_generation,
                },
                self.caps.office_deck_bps,
            ),
            _ => return Err(Denial::DocumentUnavailable),
        };
        if request.requested_bps == 0 {
            return Err(Denial::InvalidBandwidth);
        }
        // Reserve the final epoch for unconditional stop or revocation.
        let epoch = self
            .epoch
            .checked_add(1)
            .filter(|e| *e < u64::MAX)
            .ok_or(Denial::Exhausted)?;
        let share = Share {
            presenter: grant.presenter,
            epoch,
            mode,
            max_bps: request.requested_bps.min(cap),
            watermark_required: request.sensitivity == Sensitivity::Sensitive,
        };
        self.epoch = epoch;
        Ok(Transition {
            evict: self.active.replace(share),
            recording_sync: RecordingSync::Sharing(share),
        })
    }

    /// Check actual encoder or deck publisher settings before forwarding.
    pub fn permits(
        &self,
        grant: &Grant,
        epoch: u64,
        mode: ShareMode,
        bitrate_bps: u32,
        watermarked: bool,
    ) -> bool {
        self.check(grant, epoch).is_ok()
            && self.active.is_some_and(|s| {
                s.presenter == grant.presenter
                    && s.mode == mode
                    && (1..=s.max_bps).contains(&bitrate_bps)
                    && (!s.watermark_required || watermarked)
            })
    }

    pub fn stop(&mut self, grant: &Grant, expected_epoch: u64) -> Result<Transition, Denial> {
        self.check(grant, expected_epoch)?;
        self.evict(grant.presenter).ok_or(Denial::NotPresenter)
    }

    /// An authoritative revocation bypasses the request epoch. It applies to
    /// every mode of this connection, including a concurrent source switch.
    pub fn revoke(&mut self, grant: &mut Grant) -> Result<Option<Transition>, Denial> {
        self.check_issuer(grant)?;
        grant.revoked = true;
        Ok(self.evict(grant.presenter))
    }

    fn evict(&mut self, presenter: Presenter) -> Option<Transition> {
        let share = self.active.filter(|s| s.presenter == presenter)?;
        // Admission reserves this increment even for the last possible share.
        self.epoch = share.epoch.checked_add(1)?;
        self.active = None;
        Some(Transition {
            evict: Some(share),
            recording_sync: RecordingSync::Stopped { epoch: self.epoch },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPS: BandwidthCaps = BandwidthCaps {
        screen_video_bps: 2_000_000,
        office_deck_bps: 128_000,
    };
    const DECK: DocumentState = DocumentState::Active {
        presentation_id: 42,
        manifest_generation: 3,
    };

    fn request(expected_epoch: u64, document: DocumentState) -> ShareRequest {
        ShareRequest {
            expected_epoch,
            intent: Intent::StartOrUpdate,
            document,
            sensitivity: Sensitivity::Normal,
            requested_bps: u32::MAX,
        }
    }

    #[test]
    fn document_switch_retires_video_and_syncs_the_pinned_deck() -> Result<(), Denial> {
        let mut room = ShareArbiter::new(1, CAPS)?;
        let member = room.admit(2, Role::Member)?;
        let start = room.share(&member, request(0, DocumentState::Inactive))?;
        let video = Share {
            presenter: member.presenter,
            epoch: 1,
            mode: ShareMode::ScreenVideo,
            max_bps: CAPS.screen_video_bps,
            watermark_required: false,
        };
        assert_eq!(start.evict, None);
        assert_eq!(start.recording_sync, RecordingSync::Sharing(video));
        assert!(room.permits(&member, 1, video.mode, video.max_bps, false));

        let switch = room.share(&member, request(1, DECK))?;
        let deck = Share {
            epoch: 2,
            mode: ShareMode::OfficeDeck {
                presentation_id: 42,
                manifest_generation: 3,
            },
            max_bps: CAPS.office_deck_bps,
            ..video
        };
        assert_eq!(switch.evict, Some(video));
        assert_eq!(switch.recording_sync, RecordingSync::Sharing(deck));
        assert_eq!(room.active(), Some(deck));
        assert!(!room.permits(&member, 1, video.mode, 1, true));
        assert!(!room.permits(&member, 2, video.mode, 1, true));
        assert!(room.permits(&member, 2, deck.mode, deck.max_bps, false));
        let stale_deck = ShareMode::OfficeDeck {
            presentation_id: 42,
            manifest_generation: 2,
        };
        assert!(!room.permits(&member, 2, stale_deck, 1, true));

        let resume = room.share(&member, request(2, DocumentState::Inactive))?;
        assert_eq!(resume.evict, Some(deck));
        assert_eq!(
            resume.recording_sync,
            RecordingSync::Sharing(Share { epoch: 3, ..video })
        );
        Ok(())
    }

    #[test]
    fn both_modes_enforce_sensitive_watermark_and_lower_requested_rate() -> Result<(), Denial> {
        for source in [DocumentState::Inactive, DECK] {
            let mut room = ShareArbiter::new(1, CAPS)?;
            let host = room.admit(1, Role::Host)?;
            let mut sensitive = request(0, source);
            sensitive.requested_bps = 64_000;
            sensitive.sensitivity = Sensitivity::Sensitive;
            let change = room.share(&host, sensitive)?;
            let share = room.active().ok_or(Denial::NotPresenter)?;
            assert_eq!(change.recording_sync, RecordingSync::Sharing(share));
            assert!(share.watermark_required);
            assert_eq!(share.max_bps, 64_000);
            assert!(!room.permits(&host, 1, share.mode, 64_000, false));
            assert!(!room.permits(&host, 1, share.mode, 64_001, true));
            assert!(!room.permits(&host, 1, share.mode, 0, true));
            assert!(room.permits(&host, 1, share.mode, 64_000, true));
        }
        Ok(())
    }

    #[test]
    fn takeover_requires_host_intent_and_exact_epoch() -> Result<(), Denial> {
        let mut room = ShareArbiter::new(1, CAPS)?;
        let presenter = room.admit(1, Role::Member)?;
        let member = room.admit(2, Role::Member)?;
        let host = room.admit(3, Role::Host)?;
        let mut takeover = request(0, DECK);
        takeover.intent = Intent::TakeOver;
        assert_eq!(room.share(&host, takeover), Err(Denial::NoOtherPresenter));
        let _start = room.share(&presenter, request(0, DocumentState::Inactive))?;
        let prior = room.active();
        assert_eq!(room.share(&host, takeover), Err(Denial::StaleEpoch));
        assert_eq!(
            room.share(&host, request(1, DECK)),
            Err(Denial::PresenterBusy)
        );
        takeover.expected_epoch = 1;
        assert_eq!(room.share(&member, takeover), Err(Denial::HostRequired));
        assert_eq!(room.stop(&member, 1), Err(Denial::NotPresenter));
        assert_eq!(room.active(), prior);

        let change = room.share(&host, takeover)?;
        assert_eq!(change.evict, prior);
        let current = room.active().ok_or(Denial::NotPresenter)?;
        assert_eq!(current.presenter, host.presenter);
        assert_eq!(current.epoch, 2);
        assert_eq!(change.recording_sync, RecordingSync::Sharing(current));
        assert_eq!(room.share(&host, takeover), Err(Denial::StaleEpoch));
        assert_eq!(room.stop(&presenter, 1), Err(Denial::StaleEpoch));
        assert_eq!(room.stop(&presenter, 2), Err(Denial::NotPresenter));
        assert!(!room.permits(&presenter, 2, current.mode, 1, true));
        assert_eq!(
            room.stop(&host, 2)?.recording_sync,
            RecordingSync::Stopped { epoch: 3 }
        );
        assert_eq!(
            room.share(&presenter, request(2, DECK)),
            Err(Denial::StaleEpoch)
        );
        Ok(())
    }

    #[test]
    fn revocation_is_immediate_terminal_and_scoped_to_one_grant() -> Result<(), Denial> {
        for source in [DocumentState::Inactive, DECK] {
            let mut room = ShareArbiter::new(1, CAPS)?;
            let mut old = room.admit(2, Role::Member)?;
            let _start = room.share(&old, request(0, source))?;
            let prior = room.active().ok_or(Denial::NotPresenter)?;
            assert_eq!(
                room.revoke(&mut old)?,
                Some(Transition {
                    evict: Some(prior),
                    recording_sync: RecordingSync::Stopped { epoch: 2 },
                })
            );
            assert_eq!(room.active(), None);
            assert!(!room.permits(&old, 1, prior.mode, 1, true));
            assert_eq!(room.share(&old, request(2, source)), Err(Denial::Revoked));

            let replacement = room.admit(2, Role::Member)?;
            let _restart = room.share(&replacement, request(2, source))?;
            assert_eq!(room.revoke(&mut old)?, None);
            assert!(room.permits(&replacement, 3, prior.mode, 1, true));
        }
        Ok(())
    }

    #[test]
    fn guests_foreign_grants_and_revoked_idle_grants_cannot_share() -> Result<(), Denial> {
        let mut room = ShareArbiter::new(1, CAPS)?;
        assert!(matches!(
            room.admit(1, Role::Guest),
            Err(Denial::GuestSharingDisabled)
        ));
        assert!(matches!(
            room.admit(0, Role::Host),
            Err(Denial::InvalidIdentity)
        ));
        let mut other = ShareArbiter::new(2, CAPS)?;
        let mut host = other.admit(1, Role::Host)?;
        assert_eq!(
            room.share(&host, request(0, DECK)),
            Err(Denial::InvalidIdentity)
        );
        assert_eq!(room.revoke(&mut host), Err(Denial::InvalidIdentity));
        assert_eq!(other.revoke(&mut host)?, None);
        assert_eq!(other.share(&host, request(0, DECK)), Err(Denial::Revoked));
        assert_eq!(room.epoch(), 0);
        Ok(())
    }

    #[test]
    fn restarting_the_same_meeting_cannot_revalidate_an_old_grant() -> Result<(), Denial> {
        let mut old = ShareArbiter::new(1, CAPS)?.admit(2, Role::Host)?;
        let mut room = ShareArbiter::new(1, CAPS)?;
        let new = room.admit(2, Role::Member)?;
        assert_eq!(old.presenter, new.presenter);
        let _start = room.share(&new, request(0, DocumentState::Inactive))?;
        assert!(!room.permits(&old, 1, ShareMode::ScreenVideo, 1, true));
        assert_eq!(
            room.share(&old, request(1, DECK)),
            Err(Denial::InvalidIdentity)
        );
        assert_eq!(room.revoke(&mut old), Err(Denial::InvalidIdentity));
        assert!(room.permits(&new, 1, ShareMode::ScreenVideo, 1, true));
        Ok(())
    }

    #[test]
    fn invalid_sources_and_budgets_never_enable_video() -> Result<(), Denial> {
        assert!(ShareArbiter::new(0, CAPS).is_err());
        for office_deck_bps in [0, CAPS.screen_video_bps, u32::MAX] {
            assert!(matches!(
                ShareArbiter::new(
                    1,
                    BandwidthCaps {
                        office_deck_bps,
                        ..CAPS
                    }
                ),
                Err(Denial::InvalidBandwidth)
            ));
        }
        let mut room = ShareArbiter::new(1, CAPS)?;
        let host = room.admit(2, Role::Host)?;
        for source in [
            DocumentState::Unavailable,
            DocumentState::Active {
                presentation_id: -1,
                manifest_generation: 1,
            },
            DocumentState::Active {
                presentation_id: 1,
                manifest_generation: 0,
            },
        ] {
            assert_eq!(
                room.share(&host, request(0, source)),
                Err(Denial::DocumentUnavailable)
            );
        }
        let mut zero = request(0, DocumentState::Inactive);
        zero.requested_bps = 0;
        assert_eq!(room.share(&host, zero), Err(Denial::InvalidBandwidth));
        assert_eq!(room.active(), None);
        assert_eq!(room.epoch(), 0);
        Ok(())
    }

    #[test]
    fn exhaustion_never_wraps_or_blocks_eviction() -> Result<(), Denial> {
        let mut room = ShareArbiter::new(1, CAPS)?;
        let mut member = room.admit(2, Role::Member)?;
        room.last_grant_id = u64::MAX;
        assert!(matches!(room.admit(3, Role::Host), Err(Denial::Exhausted)));
        room.epoch = u64::MAX - 2;
        let _start = room.share(&member, request(room.epoch(), DECK))?;
        assert_eq!(
            room.share(&member, request(room.epoch(), DECK)),
            Err(Denial::Exhausted)
        );
        assert!(room.revoke(&mut member)?.is_some());
        assert_eq!(room.epoch(), u64::MAX);
        assert_eq!(room.active(), None);
        Ok(())
    }
}
