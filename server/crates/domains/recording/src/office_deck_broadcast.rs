//! One in-memory Meet broadcast per presentation. Viewers render the pinned
//! Office revision locally. Frames carry only absolute positions and control data.
//! The caller verifies the content digest, authenticates actors, authorizes
//! presentation grants and supplies timestamps from the recording clock.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, Digest};
use std::collections::VecDeque;

/// Short replay window. The recorder consumes each returned cue as it happens.
pub const MAX_CUES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BroadcastState {
    Idle,
    Presenting,
    Paused,
    Ended,
    Revoked,
}

/// Zero-based page or worksheet viewport in the pinned revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    Slide { index: u32 },
    Sheet { index: u32, row: u32, column: u32 },
    DocumentPage { index: u32 },
}

impl Position {
    fn validate(self) -> Result<(), BroadcastError> {
        // Meet page indices are in 0..500. Sheet anchors use the XLSX grid.
        let valid = match self {
            Self::Slide { index } | Self::DocumentPage { index } => index < 500,
            Self::Sheet { row, column, .. } => row < 1_048_576 && column < 16_384,
        };
        valid.then_some(()).ok_or(BroadcastError::InvalidPosition)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Navigate(Position),
    Pause,
    Resume,
    Handoff(ActorId),
    End,
}

/// Sequence numbers strictly increase within an epoch. Gaps are safe because
/// navigation carries an absolute position. The actor comes from the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresenterCommand {
    pub sha256: Digest,
    pub epoch: u64,
    pub sequence: u64,
    pub action: Action,
}

/// Post-transition state. A new presenter starts at sequence zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotFrame {
    pub sha256: Digest,
    pub position: Position,
    pub state: BroadcastState,
    pub presenter: Option<ActorId>,
    pub epoch: u64,
    pub sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CueEvent {
    Started,
    Navigated,
    Paused,
    Resumed,
    HandedOff { from: ActorId, sequence: u64 },
    Ended,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordingCue {
    pub pts_us: u64,
    pub event: CueEvent,
    pub frame: SnapshotFrame,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BroadcastError {
    InvalidTransition,
    InvalidPosition,
    RevisionMismatch,
    WrongPresenter,
    StaleEpoch,
    StaleSequence,
    SamePresenter,
    EpochExhausted,
    NonMonotonicPts,
    ClockExhausted,
}

/// The newest cue is the authoritative frame, so a rejected transition can
/// never advance the live view independently of the recording timeline.
#[derive(Default)]
pub struct OfficeDeckBroadcast {
    cues: VecDeque<RecordingCue>,
}

impl OfficeDeckBroadcast {
    pub fn state(&self) -> BroadcastState {
        self.cues
            .back()
            .map_or(BroadcastState::Idle, |cue| cue.frame.state)
    }

    /// Late joiners receive the current live or paused frame without replay.
    pub fn snapshot(&self) -> Option<SnapshotFrame> {
        let frame = self.cues.back()?.frame;
        frame.presenter.map(|_| frame)
    }

    /// Recorder-only history in increasing PTS order, including terminal cues.
    pub fn cues(&self) -> impl ExactSizeIterator<Item = &RecordingCue> {
        self.cues.iter()
    }

    pub fn start(
        &mut self,
        presenter: ActorId,
        sha256: Digest,
        position: Position,
        pts_us: u64,
    ) -> Result<RecordingCue, BroadcastError> {
        if self.state() != BroadcastState::Idle {
            return Err(BroadcastError::InvalidTransition);
        }
        if sha256.0 == [0; 32] {
            return Err(BroadcastError::RevisionMismatch);
        }
        position.validate()?;
        let frame = SnapshotFrame {
            sha256,
            position,
            state: BroadcastState::Presenting,
            presenter: Some(presenter),
            epoch: 1,
            sequence: 0,
        };
        self.emit(frame, CueEvent::Started, pts_us)
    }

    fn current(&self, actor: ActorId, epoch: u64) -> Result<RecordingCue, BroadcastError> {
        let cue = self.cues.back().ok_or(BroadcastError::InvalidTransition)?;
        let presenter = cue
            .frame
            .presenter
            .ok_or(BroadcastError::InvalidTransition)?;
        if cue.frame.epoch != epoch {
            return Err(BroadcastError::StaleEpoch);
        }
        if presenter != actor {
            return Err(BroadcastError::WrongPresenter);
        }
        Ok(*cue)
    }

    pub fn apply(
        &mut self,
        actor: ActorId,
        command: PresenterCommand,
        pts_us: u64,
    ) -> Result<RecordingCue, BroadcastError> {
        let mut frame = self.current(actor, command.epoch)?.frame;
        if command.sha256 != frame.sha256 {
            return Err(BroadcastError::RevisionMismatch);
        }
        if command.sequence <= frame.sequence {
            return Err(BroadcastError::StaleSequence);
        }
        frame.sequence = command.sequence;
        let event = match command.action {
            Action::Navigate(position) if frame.state == BroadcastState::Presenting => {
                if std::mem::discriminant(&position) != std::mem::discriminant(&frame.position) {
                    return Err(BroadcastError::RevisionMismatch);
                }
                position.validate()?;
                frame.position = position;
                CueEvent::Navigated
            }
            Action::Pause if frame.state == BroadcastState::Presenting => {
                frame.state = BroadcastState::Paused;
                CueEvent::Paused
            }
            Action::Resume if frame.state == BroadcastState::Paused => {
                frame.state = BroadcastState::Presenting;
                CueEvent::Resumed
            }
            Action::Handoff(next) => {
                if next == actor {
                    return Err(BroadcastError::SamePresenter);
                }
                frame.epoch = frame
                    .epoch
                    .checked_add(1)
                    .ok_or(BroadcastError::EpochExhausted)?;
                frame.presenter = Some(next);
                frame.sequence = 0;
                CueEvent::HandedOff {
                    from: actor,
                    sequence: command.sequence,
                }
            }
            Action::End => {
                frame.state = BroadcastState::Ended;
                frame.presenter = None;
                CueEvent::Ended
            }
            _ => return Err(BroadcastError::InvalidTransition),
        };
        self.emit(frame, event, pts_us)
    }

    /// Trusted grant withdrawal bypasses the presenter command stream. Fence
    /// delayed notifications against the precise grant being withdrawn. Evict
    /// immediately, dating the cue one microsecond later if the clock stalls.
    pub fn revoke(
        &mut self,
        presenter: ActorId,
        epoch: u64,
        pts_us: u64,
    ) -> Result<RecordingCue, BroadcastError> {
        let last = self.current(presenter, epoch)?;
        let earliest = last
            .pts_us
            .checked_add(1)
            .ok_or(BroadcastError::ClockExhausted)?;
        let mut frame = last.frame;
        frame.presenter = None;
        frame.state = BroadcastState::Revoked;
        self.emit(frame, CueEvent::Revoked, pts_us.max(earliest))
    }

    fn emit(
        &mut self,
        frame: SnapshotFrame,
        event: CueEvent,
        pts_us: u64,
    ) -> Result<RecordingCue, BroadcastError> {
        if self.cues.back().is_some_and(|last| pts_us <= last.pts_us) {
            return Err(BroadcastError::NonMonotonicPts);
        }
        // Reserve a strictly later timestamp for unconditional revocation.
        if frame.presenter.is_some() && pts_us == u64::MAX {
            return Err(BroadcastError::ClockExhausted);
        }
        let cue = RecordingCue {
            pts_us,
            event,
            frame,
        };
        if self.cues.len() == MAX_CUES {
            self.cues.pop_front();
        }
        self.cues.push_back(cue);
        Ok(cue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REVISION: Digest = Digest([17; 32]);
    const FIRST: Position = Position::Slide { index: 0 };
    const SECOND: Position = Position::Slide { index: 1 };

    fn alice() -> ActorId {
        ActorId::new(1).unwrap()
    }

    fn bob() -> ActorId {
        ActorId::new(2).unwrap()
    }

    fn command(epoch: u64, sequence: u64, action: Action) -> PresenterCommand {
        PresenterCommand {
            sha256: REVISION,
            epoch,
            sequence,
            action,
        }
    }

    fn live() -> OfficeDeckBroadcast {
        let mut broadcast = OfficeDeckBroadcast::default();
        broadcast.start(alice(), REVISION, FIRST, 0).unwrap();
        broadcast
    }

    #[test]
    fn snapshots_and_recording_follow_the_same_lifecycle() {
        let mut b = OfficeDeckBroadcast::default();
        assert_eq!(b.state(), BroadcastState::Idle);
        assert_eq!(b.snapshot(), None);
        assert_eq!(
            b.apply(alice(), command(1, 1, Action::End), 0),
            Err(BroadcastError::InvalidTransition)
        );
        let start = b.start(alice(), REVISION, FIRST, 0).unwrap();
        assert_eq!(b.snapshot(), Some(start.frame));
        assert_eq!(
            b.start(bob(), REVISION, FIRST, 1),
            Err(BroadcastError::InvalidTransition)
        );
        let moved = b
            .apply(alice(), command(1, 3, Action::Navigate(SECOND)), 10)
            .unwrap();
        let paused = b.apply(alice(), command(1, 4, Action::Pause), 20).unwrap();
        for action in [Action::Pause, Action::Navigate(FIRST)] {
            assert_eq!(
                b.apply(alice(), command(1, 5, action), 30),
                Err(BroadcastError::InvalidTransition)
            );
        }
        assert_eq!(
            b.snapshot(),
            Some(SnapshotFrame {
                sha256: REVISION,
                position: SECOND,
                state: BroadcastState::Paused,
                presenter: Some(alice()),
                epoch: 1,
                sequence: 4,
            })
        );
        let resumed = b.apply(alice(), command(1, 5, Action::Resume), 30).unwrap();
        assert_eq!(resumed.frame.state, BroadcastState::Presenting);
        let end = b.apply(alice(), command(1, 6, Action::End), 40).unwrap();
        assert_eq!(end.frame.presenter, None);
        assert_eq!(b.state(), BroadcastState::Ended);
        assert_eq!(b.snapshot(), None);
        assert_eq!(
            b.start(alice(), REVISION, FIRST, 50),
            Err(BroadcastError::InvalidTransition)
        );
        assert_eq!(
            b.revoke(alice(), 1, 50),
            Err(BroadcastError::InvalidTransition)
        );
        assert!(b.cues().copied().eq([start, moved, paused, resumed, end]));
        assert!(b.cues().map(|cue| (cue.event, cue.pts_us)).eq([
            (CueEvent::Started, 0),
            (CueEvent::Navigated, 10),
            (CueEvent::Paused, 20),
            (CueEvent::Resumed, 30),
            (CueEvent::Ended, 40),
        ]));
    }

    #[test]
    fn missing_deck_digest_leaves_start_available() -> Result<(), BroadcastError> {
        let mut b = OfficeDeckBroadcast::default();
        assert_eq!(
            b.start(alice(), Digest([0; 32]), FIRST, 0),
            Err(BroadcastError::RevisionMismatch)
        );
        assert_eq!(b.state(), BroadcastState::Idle);
        assert_eq!(b.snapshot(), None);
        assert_eq!(b.cues().len(), 0);

        let start = b.start(alice(), REVISION, FIRST, 0)?;
        assert_eq!(start.event, CueEvent::Started);
        assert_eq!(start.frame.sha256, REVISION);
        assert!(b.cues().copied().eq([start]));
        Ok(())
    }

    #[test]
    fn revision_and_position_kind_are_bound_for_every_format() {
        let sheet = Position::Sheet {
            index: 2,
            row: 3,
            column: 4,
        };
        let page = Position::DocumentPage { index: 9 };
        for (initial, next, other) in [
            (FIRST, SECOND, sheet),
            (
                sheet,
                Position::Sheet {
                    index: 3,
                    row: 1_048_575,
                    column: 16_383,
                },
                page,
            ),
            (page, Position::DocumentPage { index: 499 }, FIRST),
        ] {
            let mut b = OfficeDeckBroadcast::default();
            let start = b.start(alice(), REVISION, initial, 0).unwrap();
            let mut wrong = command(1, 1, Action::Pause);
            wrong.sha256 = Digest([18; 32]);
            for input in [wrong, command(1, 1, Action::Navigate(other))] {
                assert_eq!(
                    b.apply(alice(), input, 1),
                    Err(BroadcastError::RevisionMismatch)
                );
            }
            assert_eq!(b.snapshot(), Some(start.frame));
            let cue = b
                .apply(alice(), command(1, 1, Action::Navigate(next)), 1)
                .unwrap();
            assert_eq!(cue.frame.position, next);
            assert_eq!(cue.frame.sha256, REVISION);
            assert_eq!(b.cues().len(), 2);
        }
    }

    #[test]
    fn out_of_range_positions_do_not_advance_the_stream() {
        let mut b = OfficeDeckBroadcast::default();
        for position in [
            Position::DocumentPage { index: 500 },
            Position::Sheet {
                index: 0,
                row: 1_048_576,
                column: 0,
            },
            Position::Sheet {
                index: 0,
                row: 0,
                column: 16_384,
            },
        ] {
            assert_eq!(
                b.start(alice(), REVISION, position, 0),
                Err(BroadcastError::InvalidPosition)
            );
        }
        let start = b.start(alice(), REVISION, FIRST, 0).unwrap();
        let invalid = Action::Navigate(Position::Slide { index: u32::MAX });
        assert_eq!(
            b.apply(alice(), command(1, 1, invalid), 1),
            Err(BroadcastError::InvalidPosition)
        );
        assert!(b.cues().copied().eq([start]));
    }

    #[test]
    fn sequence_and_timestamp_failures_are_atomic() {
        let mut b = live();
        let moved = b
            .apply(alice(), command(1, 7, Action::Navigate(SECOND)), 100)
            .unwrap();
        for seq in [0, 6, 7] {
            assert_eq!(
                b.apply(alice(), command(1, seq, Action::Pause), 101),
                Err(BroadcastError::StaleSequence)
            );
        }
        let handoff = command(1, 8, Action::Handoff(bob()));
        for pts in [99, 100] {
            assert_eq!(
                b.apply(alice(), handoff, pts),
                Err(BroadcastError::NonMonotonicPts)
            );
        }
        assert_eq!(b.snapshot(), Some(moved.frame));
        assert_eq!(b.cues().len(), 2);
        assert!(b.apply(alice(), handoff, 101).is_ok());
    }

    #[test]
    fn paused_handoff_fences_even_a_returning_presenter() {
        let mut b = live();
        b.apply(alice(), command(1, 1, Action::Pause), 1).unwrap();
        assert_eq!(
            b.apply(alice(), command(1, 2, Action::Handoff(alice())), 2),
            Err(BroadcastError::SamePresenter)
        );
        let handoff = b
            .apply(alice(), command(1, 2, Action::Handoff(bob())), 2)
            .unwrap();
        assert_eq!(
            handoff.event,
            CueEvent::HandedOff {
                from: alice(),
                sequence: 2
            }
        );
        assert_eq!(
            b.snapshot(),
            Some(SnapshotFrame {
                sha256: REVISION,
                position: FIRST,
                state: BroadcastState::Paused,
                presenter: Some(bob()),
                epoch: 2,
                sequence: 0,
            })
        );
        assert_eq!(
            b.apply(alice(), command(2, 1, Action::Resume), 3),
            Err(BroadcastError::WrongPresenter)
        );
        b.apply(bob(), command(2, 1, Action::Resume), 3).unwrap();
        b.apply(bob(), command(2, 2, Action::Handoff(alice())), 4)
            .unwrap();
        assert_eq!(
            b.apply(alice(), command(1, 99, Action::End), 5),
            Err(BroadcastError::StaleEpoch)
        );
        assert_eq!(b.revoke(alice(), 1, 5), Err(BroadcastError::StaleEpoch));
        assert_eq!(b.revoke(bob(), 3, 5), Err(BroadcastError::WrongPresenter));
        assert!(b.apply(alice(), command(3, 1, Action::End), 5).is_ok());
    }

    #[test]
    fn revocation_evicts_immediately_even_with_exhausted_sequence_and_clock() {
        let mut b = live();
        let pause = command(1, u64::MAX, Action::Pause);
        assert_eq!(
            b.apply(alice(), pause, u64::MAX),
            Err(BroadcastError::ClockExhausted)
        );
        b.apply(alice(), pause, u64::MAX - 1).unwrap();
        let revoked = b.revoke(alice(), 1, 0).unwrap();
        assert_eq!(revoked.pts_us, u64::MAX);
        assert_eq!(revoked.event, CueEvent::Revoked);
        assert_eq!(revoked.frame.presenter, None);
        assert_eq!(b.snapshot(), None);
        assert_eq!(b.state(), BroadcastState::Revoked);
        assert_eq!(
            b.apply(alice(), command(1, 2, Action::Resume), 1),
            Err(BroadcastError::InvalidTransition)
        );
        assert_eq!(
            b.start(bob(), REVISION, FIRST, 1),
            Err(BroadcastError::InvalidTransition)
        );
        assert_eq!(b.cues().len(), 3);
    }

    #[test]
    fn history_discards_only_the_oldest_cues() {
        let mut b = live();
        let limit = u64::try_from(MAX_CUES).unwrap();
        for n in 1..=limit {
            let position = if n % 2 == 0 { FIRST } else { SECOND };
            b.apply(alice(), command(1, n, Action::Navigate(position)), n)
                .unwrap();
        }
        assert_eq!(b.cues().len(), MAX_CUES);
        assert!(b.cues().map(|cue| cue.pts_us).eq(1..=limit));
        assert_eq!(b.snapshot(), b.cues().last().map(|cue| cue.frame));
        let terminal = b.revoke(alice(), 1, limit).unwrap();
        assert_eq!(b.cues().len(), MAX_CUES);
        assert!(b.cues().map(|cue| cue.pts_us).eq(2..=terminal.pts_us));
        assert_eq!(b.snapshot(), None);
    }
}
