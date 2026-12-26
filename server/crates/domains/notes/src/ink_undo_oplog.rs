//! Owner-private, in-memory ink for one fixed canvas. Assign a unique nonzero
//! replica ID to each writer and supply verified live access on every call.
//! Only complete replica prefixes can merge. This keeps undo and redo local
//! to their author even when concurrent edits arrive in a different order.
//! No history is evicted. A full log requires an externally coordinated reset
//! so a delayed replica cannot bring back erased ink.
#![forbid(unsafe_code)]

use crate::ink_stroke_model::{
    InkCanvas, InkColor, InkError, InkStroke, OwnerOnly, Point, Tool, MAX_STROKES, MAX_TOTAL_POINTS,
};
use std::collections::{BTreeMap, BTreeSet};

/// Includes draws, tombstones, undo and redo. Each entry has fixed metadata
/// and only a draw owns samples. All retained samples share MAX_TOTAL_POINTS.
pub const MAX_OPS: usize = 4 * MAX_STROKES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub page_id: [u8; 16],
}

/// Bind these values to the authenticated actor, resolved page and current
/// permission to use private ink, independently of the requested stroke.
#[derive(Clone, Copy)]
pub struct Access {
    pub tenant_id: i64,
    pub actor_id: i64,
    pub page_id: [u8; 16],
    pub ink_allowed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogError {
    Denied,
    InvalidReplica,
    ReplicaConflict,
    CanvasMismatch,
    Ink(InkError),
    UnknownStroke,
    NothingToUndo,
    NothingToRedo,
    ClockOverflow,
    OpLimit,
}

/// Field order defines paint order. Concurrent counters tie-break by writer.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Clock {
    pub counter: u64,
    pub replica: u64,
}

/// A stroke keeps its original draw clock across undo and redo.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StrokeId {
    pub scope: Scope,
    pub clock: Clock,
}

#[derive(Clone, PartialEq)]
struct Stroke {
    tool: Tool,
    color: InkColor,
    width: f32,
    points: Box<[Point]>,
}

impl Stroke {
    fn view(&self) -> InkStroke<'_> {
        InkStroke {
            tool: self.tool,
            color: self.color,
            width: self.width,
            points: &self.points,
        }
    }
}

#[derive(Clone, PartialEq)]
enum Action {
    Draw(Stroke),
    Erase(Clock),
    Undo,
    Redo,
}

#[derive(Clone, PartialEq)]
struct Entry {
    clock: Clock,
    action: Action,
}

#[derive(Default, Clone, Copy)]
struct Budget {
    ops: usize,
    strokes: usize,
    points: usize,
}

impl Budget {
    fn charge(&mut self, action: &Action) -> Result<(), LogError> {
        self.ops = self.ops.checked_add(1).ok_or(LogError::OpLimit)?;
        if self.ops > MAX_OPS {
            return Err(LogError::OpLimit);
        }
        if let Action::Draw(stroke) = action {
            self.strokes = self
                .strokes
                .checked_add(1)
                .filter(|&n| n <= MAX_STROKES)
                .ok_or(LogError::Ink(InkError::StrokeLimit))?;
            self.points = self
                .points
                .checked_add(stroke.points.len())
                .filter(|&n| n <= MAX_TOTAL_POINTS)
                .ok_or(LogError::Ink(InkError::PointLimit))?;
        }
        Ok(())
    }
}

/// Each edit has at most one stack index. Undo and redo move the index,
/// keeping the immutable entry and its samples in their original position.
#[derive(Default)]
struct Stream {
    entries: Vec<Entry>,
    active: Vec<usize>,
    redo: Vec<usize>,
}

impl Stream {
    fn active_entries(&self) -> impl Iterator<Item = Result<&Entry, LogError>> {
        self.active
            .iter()
            .map(|&index| self.entries.get(index).ok_or(LogError::ReplicaConflict))
    }
}

pub struct InkOpLog {
    scope: Scope,
    replica: u64,
    width: f64,
    height: f64,
    counter: u64,
    budget: Budget,
    streams: BTreeMap<u64, Stream>,
}

impl InkOpLog {
    pub fn new(scope: Scope, replica: u64, width: f64, height: f64) -> Result<Self, LogError> {
        if scope.owner_id <= 0 || scope.tenant_id <= 0 || scope.page_id == [0; 16] {
            return Err(LogError::Denied);
        }
        if replica == 0 {
            return Err(LogError::InvalidReplica);
        }
        let log = Self {
            scope,
            replica,
            width,
            height,
            counter: 0,
            budget: Budget::default(),
            streams: BTreeMap::new(),
        };
        log.validate(&[])?;
        Ok(log)
    }

    fn authorize(&self, access: Access) -> Result<(), LogError> {
        if !access.ink_allowed
            || access.actor_id != self.scope.owner_id
            || access.tenant_id != self.scope.tenant_id
            || access.page_id != self.scope.page_id
        {
            return Err(LogError::Denied);
        }
        Ok(())
    }

    fn validate(&self, strokes: &[InkStroke<'_>]) -> Result<(), LogError> {
        InkCanvas {
            scope: OwnerOnly,
            width: self.width,
            height: self.height,
            strokes,
        }
        .canonicalize()
        .map(|_| ())
        .map_err(LogError::Ink)
    }

    fn stream(&self, replica: u64) -> &[Entry] {
        self.streams
            .get(&replica)
            .map_or(&[], |s| s.entries.as_slice())
    }

    fn active_entries(&self) -> impl Iterator<Item = Result<&Entry, LogError>> {
        self.streams.values().flat_map(Stream::active_entries)
    }

    fn append(&mut self, action: Action) -> Result<Clock, LogError> {
        let mut budget = self.budget;
        budget.charge(&action)?;
        let clock = Clock {
            counter: self.counter.checked_add(1).ok_or(LogError::ClockOverflow)?,
            replica: self.replica,
        };
        let stream = match action {
            Action::Draw(_) | Action::Erase(_) => {
                let stream = self.streams.entry(self.replica).or_default();
                stream.active.push(stream.entries.len());
                stream.redo.clear();
                stream
            }
            Action::Undo => {
                let stream = self
                    .streams
                    .get_mut(&self.replica)
                    .ok_or(LogError::NothingToUndo)?;
                stream
                    .redo
                    .push(stream.active.pop().ok_or(LogError::NothingToUndo)?);
                stream
            }
            Action::Redo => {
                let stream = self
                    .streams
                    .get_mut(&self.replica)
                    .ok_or(LogError::NothingToRedo)?;
                stream
                    .active
                    .push(stream.redo.pop().ok_or(LogError::NothingToRedo)?);
                stream
            }
        };
        stream.entries.push(Entry { clock, action });
        self.counter = clock.counter;
        self.budget = budget;
        Ok(clock)
    }

    pub fn draw(&mut self, access: Access, stroke: InkStroke<'_>) -> Result<StrokeId, LogError> {
        self.authorize(access)?;
        self.validate(&[stroke])?;
        // Copy only the validated slice. Canonical bytes alone would still
        // leave signed zeros in the live rendering and replay projections.
        let normalize = |v: f32| if v == 0.0 { 0.0 } else { v };
        let points = stroke
            .points
            .iter()
            .map(|p| Point {
                x: normalize(p.x),
                y: normalize(p.y),
                pressure: normalize(p.pressure),
            })
            .collect();
        let clock = self.append(Action::Draw(Stroke {
            tool: stroke.tool,
            color: stroke.color,
            width: stroke.width,
            points,
        }))?;
        Ok(StrokeId {
            scope: self.scope,
            clock,
        })
    }

    /// Return None for an already hidden stroke. A retry consumes neither a
    /// clock tick nor an undo slot, even at capacity.
    pub fn erase(&mut self, access: Access, id: StrokeId) -> Result<Option<Clock>, LogError> {
        self.authorize(access)?;
        if id.scope != self.scope {
            return Err(LogError::Denied);
        }
        let entries = self.stream(id.clock.replica);
        let draw = entries
            .binary_search_by_key(&id.clock, |e| e.clock)
            .ok()
            .and_then(|index| entries.get(index));
        if !matches!(draw.map(|e| &e.action), Some(Action::Draw(_))) {
            return Err(LogError::UnknownStroke);
        }
        let mut active = false;
        for entry in self.active_entries() {
            let entry = entry?;
            if matches!(entry.action, Action::Erase(target) if target == id.clock) {
                return Ok(None);
            }
            active |= entry.clock == id.clock;
        }
        if !active {
            return Ok(None);
        }
        self.append(Action::Erase(id.clock)).map(Some)
    }

    pub fn undo(&mut self, access: Access) -> Result<Clock, LogError> {
        self.authorize(access)?;
        self.append(Action::Undo)
    }

    pub fn redo(&mut self, access: Access) -> Result<Clock, LogError> {
        self.authorize(access)?;
        self.append(Action::Redo)
    }

    /// Idempotent union of complete histories. A reused writer ID with a
    /// divergent prefix is a conflict, even if its latest counter is higher.
    /// Check the entire union before copying any suffix or advancing time.
    pub fn merge(&mut self, access: Access, other: &Self) -> Result<(), LogError> {
        self.authorize(access)?;
        other.authorize(access)?;
        if self.width != other.width || self.height != other.height {
            return Err(LogError::CanvasMismatch);
        }
        let mut budget = self.budget;
        for (&replica, incoming) in &other.streams {
            let local = self.stream(replica);
            if local.iter().zip(&incoming.entries).any(|(a, b)| a != b) {
                return Err(LogError::ReplicaConflict);
            }
            for entry in incoming.entries.iter().skip(local.len()) {
                budget.charge(&entry.action)?;
            }
        }
        for (&replica, incoming) in &other.streams {
            let local = self.streams.entry(replica).or_default();
            if incoming.entries.len() > local.entries.len() {
                local
                    .entries
                    .extend(incoming.entries.iter().skip(local.entries.len()).cloned());
                local.active.clone_from(&incoming.active);
                local.redo.clone_from(&incoming.redo);
            }
        }
        self.counter = self.counter.max(other.counter);
        self.budget = budget;
        Ok(())
    }

    /// Project in original paint order. Each active erase independently hides
    /// its target, so undoing one erase cannot cancel another writer's erase.
    pub fn visible(&self, access: Access) -> Result<Vec<(StrokeId, InkStroke<'_>)>, LogError> {
        self.authorize(access)?;
        let mut drawn = BTreeMap::new();
        let mut erased = BTreeSet::new();
        for entry in self.active_entries() {
            let entry = entry?;
            match &entry.action {
                Action::Draw(stroke) => {
                    drawn.insert(entry.clock, stroke.view());
                }
                Action::Erase(target) => {
                    erased.insert(*target);
                }
                Action::Undo | Action::Redo => return Err(LogError::ReplicaConflict),
            }
        }
        Ok(drawn
            .into_iter()
            .filter(|(clock, _)| !erased.contains(clock))
            .map(|(clock, stroke)| {
                (
                    StrokeId {
                        scope: self.scope,
                        clock,
                    },
                    stroke,
                )
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ink_stroke_model::{MAX_CANVAS_SIDE, MAX_POINTS_PER_STROKE};

    const PAGE: Scope = Scope {
        tenant_id: 1,
        owner_id: 2,
        page_id: [3; 16],
    };
    const OWNER: Access = Access {
        tenant_id: PAGE.tenant_id,
        actor_id: PAGE.owner_id,
        page_id: PAGE.page_id,
        ink_allowed: true,
    };
    const DOT: Point = Point {
        x: 640.0,
        y: 480.0,
        pressure: 1.0,
    };
    const PEN: InkStroke<'static> = InkStroke {
        tool: Tool::Pen,
        color: InkColor::Blue,
        width: 2.0,
        points: &[DOT],
    };

    fn log(replica: u64) -> InkOpLog {
        InkOpLog::new(PAGE, replica, 640.0, 480.0).unwrap()
    }

    fn ids(log: &InkOpLog) -> Vec<StrokeId> {
        log.visible(OWNER)
            .unwrap()
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    }

    #[test]
    fn checks_live_access_and_scoped_ids_before_every_operation() {
        let mut local = log(1);
        let id = local.draw(OWNER, PEN).unwrap();
        let peer = log(2);
        for denied in [
            Access {
                actor_id: 8,
                ..OWNER
            },
            Access {
                tenant_id: 9,
                ..OWNER
            },
            Access {
                page_id: [4; 16],
                ..OWNER
            },
            Access {
                ink_allowed: false,
                ..OWNER
            },
        ] {
            assert_eq!(local.visible(denied).err(), Some(LogError::Denied));
            assert_eq!(local.draw(denied, PEN), Err(LogError::Denied));
            assert_eq!(local.erase(denied, id), Err(LogError::Denied));
            assert_eq!(local.undo(denied), Err(LogError::Denied));
            assert_eq!(local.redo(denied), Err(LogError::Denied));
            assert_eq!(local.merge(denied, &peer), Err(LogError::Denied));
        }
        for scope in [
            Scope {
                owner_id: 5,
                ..PAGE
            },
            Scope {
                tenant_id: 5,
                ..PAGE
            },
            Scope {
                page_id: [5; 16],
                ..PAGE
            },
        ] {
            let foreign = InkOpLog::new(scope, 1, 640.0, 480.0).unwrap();
            assert_eq!(local.merge(OWNER, &foreign), Err(LogError::Denied));
            assert_eq!(
                local.erase(OWNER, StrokeId { scope, ..id }),
                Err(LogError::Denied)
            );
        }
        assert_eq!(ids(&local), [id]);
        assert_eq!(local.counter, 1);
    }

    #[test]
    fn invalid_identities_and_canvas_are_rejected() {
        for scope in [
            Scope {
                owner_id: -1,
                ..PAGE
            },
            Scope {
                tenant_id: 0,
                ..PAGE
            },
            Scope {
                page_id: [0; 16],
                ..PAGE
            },
        ] {
            assert_eq!(
                InkOpLog::new(scope, 1, 1.0, 1.0).err(),
                Some(LogError::Denied)
            );
        }
        assert_eq!(
            InkOpLog::new(PAGE, 0, 1.0, 1.0).err(),
            Some(LogError::InvalidReplica)
        );
        for side in [0.0, f64::NAN, f64::INFINITY, -1.0, MAX_CANVAS_SIDE + 1.0] {
            for (w, h) in [(side, 1.0), (1.0, side)] {
                assert_eq!(
                    InkOpLog::new(PAGE, 1, w, h).err(),
                    Some(LogError::Ink(InkError::InvalidDimensions))
                );
            }
        }
        let other = InkOpLog::new(PAGE, 2, 640.0, 481.0).unwrap();
        assert_eq!(log(1).merge(OWNER, &other), Err(LogError::CanvasMismatch));
    }

    #[test]
    fn invalid_samples_never_advance_time_or_discard_redo() {
        let mut local = log(1);
        let id = local.draw(OWNER, PEN).unwrap();
        local.undo(OWNER).unwrap();
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.1, 641.0] {
            for (p, error) in [
                (Point { x: bad, ..DOT }, InkError::InvalidCoordinate),
                (Point { y: bad, ..DOT }, InkError::InvalidCoordinate),
                (
                    Point {
                        pressure: bad,
                        ..DOT
                    },
                    InkError::InvalidPressure,
                ),
            ] {
                assert_eq!(
                    local.draw(
                        OWNER,
                        InkStroke {
                            points: &[p],
                            ..PEN
                        }
                    ),
                    Err(LogError::Ink(error))
                );
            }
            assert_eq!(
                local.draw(OWNER, InkStroke { width: bad, ..PEN }),
                Err(LogError::Ink(InkError::InvalidWidth))
            );
        }
        assert_eq!(
            local.draw(OWNER, InkStroke { points: &[], ..PEN }),
            Err(LogError::Ink(InkError::EmptyStroke))
        );
        let points = vec![DOT; MAX_POINTS_PER_STROKE + 1];
        assert_eq!(
            local.draw(
                OWNER,
                InkStroke {
                    points: &points,
                    ..PEN
                }
            ),
            Err(LogError::Ink(InkError::PointLimit))
        );
        assert_eq!(local.redo(OWNER).unwrap().counter, 3);
        assert_eq!(ids(&local), [id]);
    }

    #[test]
    fn normalized_path_and_style_survive_erase_undo_and_merge() {
        let mut local = log(1);
        let zero = Point {
            x: -0.0,
            y: -0.0,
            pressure: -0.0,
        };
        let path = [zero, DOT];
        let stroke = InkStroke {
            tool: Tool::Highlighter,
            color: InkColor::Yellow,
            width: 8.0,
            points: &path,
        };
        let id = local.draw(OWNER, stroke).unwrap();
        local.erase(OWNER, id).unwrap();
        local.undo(OWNER).unwrap();
        let mut peer = log(2);
        peer.merge(OWNER, &local).unwrap();
        let visible = peer.visible(OWNER).unwrap();
        let [(key, restored)] = visible.as_slice() else {
            panic!("expected one restored stroke")
        };
        assert_eq!(*key, id);
        assert_eq!(restored.tool, stroke.tool);
        assert_eq!(restored.color, stroke.color);
        assert_eq!(restored.width, stroke.width);
        assert_eq!(restored.points, path);
        let origin = restored.points.first().unwrap();
        assert_eq!(
            [origin.x, origin.y, origin.pressure].map(f32::to_bits),
            [0; 3]
        );
    }

    #[test]
    fn undo_redo_preserve_paint_order_and_branch_only_on_new_edits() {
        let mut local = log(1);
        assert_eq!(local.undo(OWNER), Err(LogError::NothingToUndo));
        let a = local.draw(OWNER, PEN).unwrap();
        let b = local.draw(OWNER, PEN).unwrap();
        let erase = local.erase(OWNER, a).unwrap().unwrap();
        assert_eq!(local.erase(OWNER, a), Ok(None));
        assert_eq!(
            local.erase(OWNER, StrokeId { clock: erase, ..a }),
            Err(LogError::UnknownStroke)
        );
        assert_eq!(ids(&local), [b]);
        assert_eq!(local.undo(OWNER).unwrap().counter, 4);
        assert_eq!(ids(&local), [a, b]);
        local.undo(OWNER).unwrap();
        assert_eq!(ids(&local), [a]);
        local.redo(OWNER).unwrap();
        local.redo(OWNER).unwrap();
        assert_eq!(ids(&local), [b]);
        local.undo(OWNER).unwrap();
        let c = local.draw(OWNER, PEN).unwrap();
        assert_eq!(local.redo(OWNER), Err(LogError::NothingToRedo));
        assert_eq!(ids(&local), [a, b, c]);
        assert_eq!(c.clock.counter, 9);
    }

    #[test]
    fn concurrent_draws_converge_and_late_prefixes_cannot_rewind_time() {
        let (mut left, mut right) = (log(1), log(2));
        let a = left.draw(OWNER, PEN).unwrap();
        let b = right.draw(OWNER, PEN).unwrap();
        let c = right.draw(OWNER, PEN).unwrap();
        let mut observer = log(3);
        observer.merge(OWNER, &right).unwrap();
        observer.merge(OWNER, &left).unwrap();
        left.merge(OWNER, &right).unwrap();
        right.merge(OWNER, &left).unwrap();
        for replica in [&observer, &left, &right] {
            assert_eq!(ids(replica), [a, b, c]);
            assert_eq!(replica.budget.ops, 3);
        }
        assert_eq!(observer.undo(OWNER), Err(LogError::NothingToUndo));
        assert_eq!(left.undo(OWNER).unwrap().counter, 3);
        left.merge(OWNER, &observer).unwrap();
        assert_eq!(ids(&left), [b, c]);
        let d = right.draw(OWNER, PEN).unwrap();
        left.merge(OWNER, &right).unwrap();
        assert_eq!(left.redo(OWNER).unwrap().counter, 4);
        assert_eq!(ids(&left), [a, b, c, d]);
    }

    #[test]
    fn concurrent_tombstones_are_independent_and_replay_is_idempotent() {
        let (mut author, mut left, mut right) = (log(1), log(2), log(3));
        let id = author.draw(OWNER, PEN).unwrap();
        for replica in [&mut left, &mut right] {
            replica.merge(OWNER, &author).unwrap();
            replica.erase(OWNER, id).unwrap();
        }
        left.merge(OWNER, &right).unwrap();
        left.undo(OWNER).unwrap();
        assert!(ids(&left).is_empty());
        author.undo(OWNER).unwrap();
        author.merge(OWNER, &left).unwrap();
        author.redo(OWNER).unwrap();
        assert!(ids(&author).is_empty());
        right.undo(OWNER).unwrap();
        author.merge(OWNER, &right).unwrap();
        assert_eq!(ids(&author), [id]);
        author.merge(OWNER, &left).unwrap();
        assert_eq!(ids(&author), [id]);
        assert_eq!(author.budget.ops, 7);
        right.redo(OWNER).unwrap();
        author.merge(OWNER, &right).unwrap();
        assert!(ids(&author).is_empty());
    }

    #[test]
    fn conflicting_writer_and_clock_overflow_fail_atomically() {
        let mut local = log(2);
        let id = local.draw(OWNER, PEN).unwrap();
        let mut fork = log(2);
        fork.draw(
            OWNER,
            InkStroke {
                color: InkColor::Red,
                ..PEN
            },
        )
        .unwrap();
        let mut peer = log(1);
        peer.draw(OWNER, PEN).unwrap();
        fork.merge(OWNER, &peer).unwrap();
        fork.undo(OWNER).unwrap();
        assert_eq!(local.merge(OWNER, &fork), Err(LogError::ReplicaConflict));
        assert_eq!(local.counter, 1);
        assert_eq!(ids(&local), [id]);
        local.counter = u64::MAX;
        assert_eq!(local.undo(OWNER), Err(LogError::ClockOverflow));
        assert_eq!(local.erase(OWNER, id), Err(LogError::ClockOverflow));
        assert_eq!(local.budget.ops, 1);
        assert_eq!(ids(&local), [id]);
    }

    #[test]
    fn erased_and_undone_paths_count_toward_retained_geometry_limits() {
        let mut local = log(1);
        let points = vec![DOT; MAX_POINTS_PER_STROKE];
        for _ in 0..MAX_TOTAL_POINTS / MAX_POINTS_PER_STROKE {
            let id = local
                .draw(
                    OWNER,
                    InkStroke {
                        points: &points,
                        ..PEN
                    },
                )
                .unwrap();
            local.erase(OWNER, id).unwrap();
        }
        assert!(ids(&local).is_empty());
        let mut peer = log(2);
        peer.draw(OWNER, PEN).unwrap();
        let full = LogError::Ink(InkError::PointLimit);
        assert_eq!(local.draw(OWNER, PEN), Err(full));
        assert_eq!(local.merge(OWNER, &peer), Err(full));
        assert!(ids(&local).is_empty());
        assert_eq!(local.budget.points, MAX_TOTAL_POINTS);

        let mut dots = log(3);
        for _ in 0..MAX_STROKES {
            dots.draw(OWNER, PEN).unwrap();
        }
        dots.undo(OWNER).unwrap();
        assert_eq!(
            dots.draw(OWNER, PEN),
            Err(LogError::Ink(InkError::StrokeLimit))
        );
        dots.redo(OWNER).unwrap();
        assert_eq!(ids(&dots).len(), MAX_STROKES);
    }

    #[test]
    fn longer_prefix_restores_redo_and_stale_prefix_cannot_restore_a_discarded_branch() {
        let mut original = log(1);
        let a = original.draw(OWNER, PEN).unwrap();
        let b = original.draw(OWNER, PEN).unwrap();
        original.undo(OWNER).unwrap();

        let mut resumed = log(1);
        resumed.merge(OWNER, &original).unwrap();
        resumed.redo(OWNER).unwrap();
        assert_eq!(ids(&resumed), [a, b]);
        resumed.undo(OWNER).unwrap();
        let c = resumed.draw(OWNER, PEN).unwrap();
        resumed.merge(OWNER, &original).unwrap();
        assert_eq!(resumed.redo(OWNER), Err(LogError::NothingToRedo));
        assert_eq!(resumed.erase(OWNER, b), Ok(None));
        assert_eq!(ids(&resumed), [a, c]);
        assert_eq!(resumed.budget.points, 3);
    }

    #[test]
    fn operation_cap_preserves_tombstones_and_allows_duplicate_delivery() {
        let mut local = log(1);
        let id = local.draw(OWNER, PEN).unwrap();
        local.erase(OWNER, id).unwrap();
        while local.budget.ops < MAX_OPS {
            local.undo(OWNER).unwrap();
            local.redo(OWNER).unwrap();
        }
        assert_eq!(local.undo(OWNER), Err(LogError::OpLimit));
        assert_eq!(local.erase(OWNER, id), Ok(None));
        let mut peer = log(2);
        peer.merge(OWNER, &local).unwrap();
        local.merge(OWNER, &peer).unwrap();
        assert_eq!(local.budget.ops, MAX_OPS);
        assert!(ids(&local).is_empty());
        let mut extra = log(3);
        extra.draw(OWNER, PEN).unwrap();
        assert_eq!(local.merge(OWNER, &extra), Err(LogError::OpLimit));
        assert!(ids(&local).is_empty());
    }
}
