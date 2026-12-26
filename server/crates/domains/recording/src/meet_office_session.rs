//! One in-memory Meet presentation and its recording overlay. The caller
//! authenticates presenters, authorizes handoffs and verifies the deck and
//! rendered stills against their SHA-256 digests before supplying the manifest.
//! All timestamps use the same recording clock in microseconds.
#![forbid(unsafe_code)]

use crate::office_deck_broadcast::{
    Action, BroadcastError, BroadcastState, OfficeDeckBroadcast, Position, PresenterCommand,
    RecordingCue, SnapshotFrame,
};
use crate::slide_overlay_plan::{
    plan_slide_overlay, PlanError, SlideAsset, SlideEvent, SlideOverlayPlan, MAX_SLIDE_EVENTS,
};
use setjoin_contracts::ids::{ActorId, Digest};
use std::collections::BTreeMap;
use std::mem::{discriminant, Discriminant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    MissingDeckDigest,
    EmptyManifest,
    ManifestTooLarge,
    DuplicatePosition,
    UnmappedPosition,
    Broadcast(BroadcastError),
    Overlay(PlanError),
    NotFinished,
}

impl From<BroadcastError> for SessionError {
    fn from(error: BroadcastError) -> Self {
        Self::Broadcast(error)
    }
}

impl From<PlanError> for SessionError {
    fn from(error: PlanError) -> Self {
        Self::Overlay(error)
    }
}

/// The renderer must use the same revision as the live presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordingOverlay {
    pub sha256: Digest,
    pub plan: SlideOverlayPlan,
}

// A manifest has exactly one position kind. Keep the full viewport for sheets.
fn coordinates(position: Position) -> (u32, u32, u32) {
    match position {
        Position::Slide { index } | Position::DocumentPage { index } => (index, 0, 0),
        Position::Sheet { index, row, column } => (index, row, column),
    }
}

/// A single-use broadcast. The manifest and recorded visual intervals are
/// each bounded by [`MAX_SLIDE_EVENTS`]. At capacity the current still can
/// remain on screen, and end and revocation can always close the recording.
pub struct MeetOfficeSession {
    sha256: Digest,
    kind: Discriminant<Position>,
    assets: BTreeMap<(u32, u32, u32), SlideAsset>,
    broadcast: OfficeDeckBroadcast,
    // Consume cues as they arrive. The broadcast replay window can roll over.
    events: Vec<SlideEvent>,
    open: Option<(u64, SlideAsset)>,
}

impl MeetOfficeSession {
    /// Pin an immutable mapping from absolute Office positions to rendered
    /// stills. Stable slide IDs need not follow page order. Each distinct
    /// worksheet viewport can have its own still and stable ID.
    pub fn new(sha256: Digest, manifest: &[(Position, SlideAsset)]) -> Result<Self, SessionError> {
        if sha256.0 == [0; 32] {
            return Err(SessionError::MissingDeckDigest);
        }
        let (first, _) = manifest.first().ok_or(SessionError::EmptyManifest)?;
        if manifest.len() > MAX_SLIDE_EVENTS {
            return Err(SessionError::ManifestTooLarge);
        }
        let kind = discriminant(first);
        let mut assets = BTreeMap::new();
        let mut bindings = BTreeMap::new();
        for (index, &(position, slide)) in manifest.iter().enumerate() {
            if discriminant(&position) != kind {
                return Err(BroadcastError::RevisionMismatch.into());
            }
            // Match the broadcast's private Position::validate for every binding.
            let valid = match position {
                Position::Slide { index } | Position::DocumentPage { index } => index < 500,
                Position::Sheet { row, column, .. } => row < 1_048_576 && column < 16_384,
            };
            if !valid {
                return Err(BroadcastError::InvalidPosition.into());
            }
            if assets.insert(coordinates(position), slide).is_some() {
                return Err(SessionError::DuplicatePosition);
            }
            // Reject unusable bindings before any frame can go live.
            if slide.slide_id == 0 {
                return Err(PlanError::InvalidSlideId { index }.into());
            }
            if slide.slide_sha256 == [0; 32] {
                return Err(PlanError::MissingSlideDigest { index }.into());
            }
            if slide.asset_sha256 == [0; 32] {
                return Err(PlanError::MissingAssetDigest { index }.into());
            }
            if *bindings.entry(slide.slide_id).or_insert(slide) != slide {
                return Err(PlanError::ConflictingBinding { index }.into());
            }
        }
        Ok(Self {
            sha256,
            kind,
            assets,
            broadcast: OfficeDeckBroadcast::default(),
            events: Vec::new(),
            open: None,
        })
    }

    pub fn state(&self) -> BroadcastState {
        self.broadcast.state()
    }

    pub fn snapshot(&self) -> Option<SnapshotFrame> {
        self.broadcast.snapshot()
    }

    fn asset(&self, position: Position) -> Result<SlideAsset, SessionError> {
        if discriminant(&position) != self.kind {
            return Err(BroadcastError::RevisionMismatch.into());
        }
        self.assets
            .get(&coordinates(position))
            .copied()
            .ok_or(SessionError::UnmappedPosition)
    }

    pub fn start(
        &mut self,
        presenter: ActorId,
        sha256: Digest,
        position: Position,
        pts_us: u64,
    ) -> Result<RecordingCue, SessionError> {
        if self.state() != BroadcastState::Idle {
            return Err(BroadcastError::InvalidTransition.into());
        }
        if sha256 != self.sha256 {
            return Err(BroadcastError::RevisionMismatch.into());
        }
        let slide = self.asset(position)?;
        let cue = self.broadcast.start(presenter, sha256, position, pts_us)?;
        self.open = Some((cue.pts_us, slide));
        Ok(cue)
    }

    /// Preflight recording constraints before committing a live change.
    /// Pause, resume, handoff and repeated positions hold the visible still.
    pub fn apply(
        &mut self,
        actor: ActorId,
        command: PresenterCommand,
        pts_us: u64,
    ) -> Result<RecordingCue, SessionError> {
        // Only live and paused grants have snapshots. Preserve the broadcast's
        // rejection order before exposing manifest or recording capacity errors.
        let frame = self
            .broadcast
            .snapshot()
            .ok_or(BroadcastError::InvalidTransition)?;
        if command.epoch != frame.epoch {
            return Err(BroadcastError::StaleEpoch.into());
        }
        if frame.presenter != Some(actor) {
            return Err(BroadcastError::WrongPresenter.into());
        }
        if command.sha256 != frame.sha256 {
            return Err(BroadcastError::RevisionMismatch.into());
        }
        if command.sequence <= frame.sequence {
            return Err(BroadcastError::StaleSequence.into());
        }
        let next = match command.action {
            Action::Navigate(position) => {
                if frame.state != BroadcastState::Presenting {
                    return Err(BroadcastError::InvalidTransition.into());
                }
                Some(self.asset(position)?)
            }
            _ => None,
        }
        .filter(|slide| self.open.is_some_and(|(_, current)| current != *slide));
        // Both the current hold and its replacement must fit, even if
        // revocation immediately follows navigation.
        if next.is_some()
            && self
                .events
                .len()
                .checked_add(2)
                .is_none_or(|n| n > MAX_SLIDE_EVENTS)
        {
            return Err(PlanError::TooManyEvents.into());
        }
        let cue = self.broadcast.apply(actor, command, pts_us)?;
        if let Some(slide) = next {
            self.close_hold(cue.pts_us);
            self.open = Some((cue.pts_us, slide));
        } else if command.action == Action::End {
            self.close_hold(cue.pts_us);
        }
        Ok(cue)
    }

    /// Withdraw the exact live grant immediately. The broadcast may advance
    /// a stalled clock, so always close at the effective revocation PTS.
    pub fn revoke(
        &mut self,
        presenter: ActorId,
        epoch: u64,
        pts_us: u64,
    ) -> Result<RecordingCue, SessionError> {
        let cue = self.broadcast.revoke(presenter, epoch, pts_us)?;
        self.close_hold(cue.pts_us);
        Ok(cue)
    }

    fn close_hold(&mut self, end_pts_us: u64) {
        if let Some((pts_us, slide)) = self.open.take() {
            self.events.push(SlideEvent {
                pts_us,
                end_pts_us,
                slide,
            });
        }
    }

    /// Mux the complete half-open presentation window after end or eviction.
    pub fn recording_overlay(&self) -> Result<RecordingOverlay, SessionError> {
        if !matches!(
            self.state(),
            BroadcastState::Ended | BroadcastState::Revoked
        ) {
            return Err(SessionError::NotFinished);
        }
        let first = self.events.first().ok_or(SessionError::NotFinished)?;
        let last = self.events.last().ok_or(SessionError::NotFinished)?;
        let plan = plan_slide_overlay(first.pts_us..last.end_pts_us, &self.events)?;
        Ok(RecordingOverlay {
            sha256: self.sha256,
            plan,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::office_deck_broadcast::{CueEvent, MAX_CUES};

    const DECK: Digest = Digest([9; 32]);
    const FIRST: Position = Position::Slide { index: 0 };
    const SECOND: Position = Position::Slide { index: 1 };
    const UNMAPPED: Position = Position::Slide { index: 2 };
    const A: SlideAsset = SlideAsset {
        slide_id: 400,
        slide_sha256: [1; 32],
        asset_sha256: [2; 32],
    };
    const B: SlideAsset = SlideAsset {
        slide_id: 256,
        slide_sha256: [3; 32],
        asset_sha256: [4; 32],
    };

    fn alice() -> ActorId {
        ActorId::new(1).unwrap()
    }

    fn bob() -> ActorId {
        ActorId::new(2).unwrap()
    }

    fn command(epoch: u64, sequence: u64, action: Action) -> PresenterCommand {
        PresenterCommand {
            sha256: DECK,
            epoch,
            sequence,
            action,
        }
    }

    fn session() -> MeetOfficeSession {
        MeetOfficeSession::new(DECK, &[(SECOND, B), (FIRST, A)]).unwrap()
    }

    fn event(pts_us: u64, end_pts_us: u64, slide: SlideAsset) -> SlideEvent {
        SlideEvent {
            pts_us,
            end_pts_us,
            slide,
        }
    }

    #[test]
    fn mux_follows_live_navigation_across_paused_handoff_and_revisit() -> Result<(), SessionError> {
        let mut s = session();
        assert_eq!(s.recording_overlay(), Err(SessionError::NotFinished));
        let started = s.start(alice(), DECK, FIRST, 10)?;
        assert_eq!(s.snapshot(), Some(started.frame));
        s.apply(alice(), command(1, 3, Action::Navigate(SECOND)), 20)?;
        s.apply(alice(), command(1, 4, Action::Pause), 30)?;
        let handoff = s.apply(alice(), command(1, 5, Action::Handoff(bob())), 40)?;
        assert_eq!(s.snapshot(), Some(handoff.frame));
        assert_eq!(handoff.frame.state, BroadcastState::Paused);
        assert_eq!(handoff.frame.presenter, Some(bob()));
        assert_eq!((handoff.frame.epoch, handoff.frame.sequence), (2, 0));
        assert_eq!(s.recording_overlay(), Err(SessionError::NotFinished));
        s.apply(bob(), command(2, 1, Action::Resume), 50)?;
        s.apply(bob(), command(2, 2, Action::Navigate(SECOND)), 55)?;
        s.apply(bob(), command(2, 3, Action::Navigate(FIRST)), 60)?;
        s.apply(bob(), command(2, 4, Action::End), 70)?;
        assert_eq!(s.state(), BroadcastState::Ended);
        assert_eq!(s.snapshot(), None);
        let overlay = s.recording_overlay()?;
        assert_eq!(overlay.sha256, DECK);
        assert_eq!(
            overlay.plan.keyframes(),
            [event(10, 20, A), event(20, 60, B), event(60, 70, A)]
        );
        assert_eq!(overlay.plan.slide_at(9), None);
        assert_eq!(overlay.plan.slide_at(20), Some(&B));
        assert_eq!(overlay.plan.slide_at(59), Some(&B));
        assert_eq!(overlay.plan.slide_at(60), Some(&A));
        assert_eq!(overlay.plan.slide_at(70), None);
        assert!(s.start(alice(), DECK, FIRST, 80).is_err());
        assert_eq!(s.recording_overlay()?, overlay);
        Ok(())
    }

    #[test]
    fn stale_grants_are_fenced_even_at_clock_exhaustion() -> Result<(), SessionError> {
        let mut s = session();
        s.start(alice(), DECK, FIRST, 5)?;
        s.apply(alice(), command(1, 1, Action::Handoff(bob())), 6)?;
        s.apply(bob(), command(2, 1, Action::Handoff(alice())), 7)?;
        let current = s.snapshot();
        let stale = Err(SessionError::Broadcast(BroadcastError::StaleEpoch));
        assert_eq!(
            s.apply(alice(), command(1, 99, Action::Navigate(SECOND)), 8),
            stale
        );
        assert_eq!(s.revoke(alice(), 1, 8), stale);
        assert_eq!(
            s.revoke(bob(), 3, 8),
            Err(SessionError::Broadcast(BroadcastError::WrongPresenter))
        );
        assert_eq!(s.snapshot(), current);
        s.apply(
            alice(),
            command(3, u64::MAX, Action::Pause),
            u64::MAX.checked_sub(1).unwrap(),
        )?;
        let revoked = s.revoke(alice(), 3, 0)?;
        assert_eq!(
            (revoked.event, revoked.pts_us),
            (CueEvent::Revoked, u64::MAX)
        );
        assert_eq!(s.state(), BroadcastState::Revoked);
        assert_eq!(s.snapshot(), None);
        assert!(s
            .apply(alice(), command(3, 1, Action::Resume), u64::MAX)
            .is_err());
        assert!(s.revoke(alice(), 3, u64::MAX).is_err());
        let overlay = s.recording_overlay()?;
        assert_eq!(overlay.plan.keyframes(), [event(5, u64::MAX, A)]);
        assert_eq!(overlay.plan.slide_at(u64::MAX), None);
        Ok(())
    }

    #[test]
    fn invalid_manifest_cannot_go_live() {
        assert!(matches!(
            MeetOfficeSession::new(Digest([0; 32]), &[(FIRST, A)]),
            Err(SessionError::MissingDeckDigest)
        ));
        assert!(matches!(
            MeetOfficeSession::new(DECK, &[]),
            Err(SessionError::EmptyManifest)
        ));
        assert!(matches!(
            MeetOfficeSession::new(DECK, &[(FIRST, A), (FIRST, B)]),
            Err(SessionError::DuplicatePosition)
        ));
        assert!(matches!(
            MeetOfficeSession::new(
                DECK,
                &[(FIRST, A), (Position::DocumentPage { index: 1 }, B)]
            ),
            Err(SessionError::Broadcast(BroadcastError::RevisionMismatch))
        ));
        let oversized = vec![(FIRST, A); MAX_SLIDE_EVENTS.checked_add(1).unwrap()];
        assert!(matches!(
            MeetOfficeSession::new(DECK, &oversized),
            Err(SessionError::ManifestTooLarge)
        ));
        for (slide, error) in [
            (
                SlideAsset { slide_id: 0, ..B },
                PlanError::InvalidSlideId { index: 1 },
            ),
            (
                SlideAsset {
                    slide_sha256: [0; 32],
                    ..B
                },
                PlanError::MissingSlideDigest { index: 1 },
            ),
            (
                SlideAsset {
                    asset_sha256: [0; 32],
                    ..B
                },
                PlanError::MissingAssetDigest { index: 1 },
            ),
            (
                SlideAsset {
                    asset_sha256: B.asset_sha256,
                    ..A
                },
                PlanError::ConflictingBinding { index: 1 },
            ),
            (
                SlideAsset {
                    slide_sha256: B.slide_sha256,
                    ..A
                },
                PlanError::ConflictingBinding { index: 1 },
            ),
        ] {
            assert_eq!(
                MeetOfficeSession::new(DECK, &[(FIRST, A), (SECOND, slide)]).err(),
                Some(SessionError::Overlay(error))
            );
        }
    }

    #[test]
    fn manifest_checks_page_and_viewport_bounds_before_start() {
        let sheet = |row, column| Position::Sheet {
            index: 1,
            row,
            column,
        };
        for (last, invalid) in [
            (
                Position::Slide { index: 499 },
                Position::Slide { index: 500 },
            ),
            (
                Position::DocumentPage { index: 499 },
                Position::DocumentPage { index: 500 },
            ),
            (sheet(1_048_575, 16_383), sheet(1_048_576, 0)),
            (sheet(1_048_575, 16_383), sheet(0, 16_384)),
        ] {
            assert!(MeetOfficeSession::new(DECK, &[(last, A)]).is_ok());
            assert_eq!(
                MeetOfficeSession::new(DECK, &[(last, A), (invalid, B)]).err(),
                Some(SessionError::Broadcast(BroadcastError::InvalidPosition))
            );
        }
    }

    fn assert_navigation_fenced(s: &mut MeetOfficeSession, next: Position, n: u64) {
        let frame = s.snapshot().unwrap();
        for position in [next, UNMAPPED] {
            let navigate = command(frame.epoch, n, Action::Navigate(position));
            for (actor, cmd, error) in [
                (
                    alice(),
                    PresenterCommand {
                        epoch: 0,
                        ..navigate
                    },
                    BroadcastError::StaleEpoch,
                ),
                (bob(), navigate, BroadcastError::WrongPresenter),
                (
                    alice(),
                    PresenterCommand {
                        sha256: Digest([8; 32]),
                        ..navigate
                    },
                    BroadcastError::RevisionMismatch,
                ),
                (
                    alice(),
                    PresenterCommand {
                        sequence: frame.sequence,
                        ..navigate
                    },
                    BroadcastError::StaleSequence,
                ),
            ] {
                assert_eq!(s.apply(actor, cmd, n), Err(SessionError::Broadcast(error)));
            }
        }
        assert_eq!(s.snapshot(), Some(frame));
    }

    #[test]
    fn navigation_and_restart_cannot_probe_the_manifest() -> Result<(), SessionError> {
        let invalid = Err(SessionError::Broadcast(BroadcastError::InvalidTransition));
        for terminal in [BroadcastState::Revoked, BroadcastState::Ended] {
            let mut s = session();
            s.start(alice(), DECK, FIRST, 0)?;
            assert_navigation_fenced(&mut s, SECOND, 1);
            s.apply(alice(), command(1, 1, Action::Pause), 1)?;
            for position in [SECOND, UNMAPPED] {
                assert_eq!(
                    s.apply(alice(), command(1, 2, Action::Navigate(position)), 2),
                    invalid
                );
            }
            if terminal == BroadcastState::Revoked {
                s.revoke(alice(), 1, 2)?;
            } else {
                s.apply(alice(), command(1, 2, Action::End), 2)?;
            }
            for position in [SECOND, UNMAPPED] {
                assert_eq!(
                    s.apply(alice(), command(1, 3, Action::Navigate(position)), 3),
                    invalid
                );
                assert_eq!(s.start(alice(), DECK, position, 3), invalid);
                assert_eq!(s.start(alice(), Digest([8; 32]), position, 3), invalid);
            }
            assert_eq!(s.state(), terminal);
            assert_eq!(s.recording_overlay()?.plan.keyframes(), [event(0, 2, A)]);
        }
        Ok(())
    }

    #[test]
    fn rejected_commands_leave_both_streams_unchanged() -> Result<(), SessionError> {
        let mut s = session();
        let other = Digest([8; 32]);
        let mismatch = Err(SessionError::Broadcast(BroadcastError::RevisionMismatch));
        assert_eq!(s.start(alice(), other, FIRST, 0), mismatch);
        assert_eq!(s.state(), BroadcastState::Idle);
        let started = s.start(alice(), DECK, FIRST, 10)?;
        let move_to_b = command(1, 1, Action::Navigate(SECOND));
        assert_eq!(
            s.apply(
                alice(),
                PresenterCommand {
                    sha256: other,
                    ..move_to_b
                },
                11
            ),
            mismatch
        );
        assert_eq!(
            s.apply(
                alice(),
                command(1, 1, Action::Navigate(Position::DocumentPage { index: 0 })),
                11
            ),
            mismatch
        );
        assert_eq!(
            s.apply(alice(), command(1, 1, Action::Navigate(UNMAPPED)), 11),
            Err(SessionError::UnmappedPosition)
        );
        assert_eq!(
            s.apply(bob(), move_to_b, 11),
            Err(SessionError::Broadcast(BroadcastError::WrongPresenter))
        );
        for pts in [9, 10] {
            assert_eq!(
                s.apply(alice(), move_to_b, pts),
                Err(SessionError::Broadcast(BroadcastError::NonMonotonicPts))
            );
        }
        assert_eq!(s.snapshot(), Some(started.frame));
        s.apply(alice(), move_to_b, 12)?;
        assert_eq!(
            s.apply(alice(), command(1, 1, Action::Navigate(FIRST)), 13),
            Err(SessionError::Broadcast(BroadcastError::StaleSequence))
        );
        s.apply(alice(), command(1, 2, Action::End), 15)?;
        assert_eq!(
            s.recording_overlay()?.plan.keyframes(),
            [event(10, 12, A), event(12, 15, B)]
        );
        Ok(())
    }

    #[test]
    fn document_pages_and_sheet_viewports_have_distinct_stills() -> Result<(), SessionError> {
        for (first, second) in [
            (
                Position::DocumentPage { index: 0 },
                Position::DocumentPage { index: 499 },
            ),
            (
                Position::Sheet {
                    index: 1,
                    row: 4,
                    column: 2,
                },
                Position::Sheet {
                    index: 1,
                    row: 4,
                    column: 3,
                },
            ),
        ] {
            let mut s = MeetOfficeSession::new(DECK, &[(first, A), (second, B)])?;
            s.start(alice(), DECK, first, 0)?;
            s.apply(alice(), command(1, 1, Action::Navigate(second)), 10)?;
            assert_eq!(s.snapshot().map(|f| f.position), Some(second));
            s.revoke(alice(), 1, 10)?;
            assert_eq!(
                s.recording_overlay()?.plan.keyframes(),
                [event(0, 10, A), event(10, 11, B)]
            );
        }
        Ok(())
    }

    #[test]
    fn replay_rollover_and_capacity_preserve_eviction() -> Result<(), SessionError> {
        let mut s = session();
        s.start(alice(), DECK, FIRST, 0)?;
        let limit = u64::try_from(MAX_SLIDE_EVENTS).unwrap();
        for n in 1..limit {
            let position = if n % 2 == 0 { FIRST } else { SECOND };
            s.apply(alice(), command(1, n, Action::Navigate(position)), n)?;
        }
        let current = s.snapshot();
        let next = if limit % 2 == 0 { FIRST } else { SECOND };
        assert_eq!(s.events.len().checked_add(1), Some(MAX_SLIDE_EVENTS));
        assert_navigation_fenced(&mut s, next, limit);
        assert_eq!(
            s.apply(alice(), command(1, limit, Action::Navigate(next)), limit),
            Err(SessionError::Overlay(PlanError::TooManyEvents))
        );
        assert_eq!(s.snapshot(), current);
        s.revoke(alice(), 1, 0)?;
        for position in [next, UNMAPPED] {
            assert_eq!(
                s.apply(
                    alice(),
                    command(1, limit, Action::Navigate(position)),
                    limit
                ),
                Err(SessionError::Broadcast(BroadcastError::InvalidTransition))
            );
        }
        let overlay = s.recording_overlay()?;
        assert_eq!(overlay.plan.keyframes().len(), MAX_SLIDE_EVENTS);
        assert!(overlay.plan.keyframes().len() > MAX_CUES);
        for (n, frame) in (0..limit).zip(overlay.plan.keyframes()) {
            let slide = if n % 2 == 0 { A } else { B };
            assert_eq!(*frame, event(n, n.checked_add(1).unwrap(), slide));
        }
        Ok(())
    }
}
