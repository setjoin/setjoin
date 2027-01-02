//! In-memory guard for one atomic Exchange move batch. The caller owns the
//! unique run, authorized inventory, signed checkpoints and live protocol
//! fences. Recheck the same conditions with the durable routing change.
//! This model never copies or deletes data, releases holds or grants access.
//!
//! Use the write-freeze rollback policy. Exchange remains authoritative
//! through delta sync. Both sides stay frozen from the final comparison
//! until rollback or completion, so no target journal needs to be undone.
#![forbid(unsafe_code)]

use crate::mailbox_move_plan::{Holds, SyncPoint};
use crate::migration_shadow::Authority;
use crate::move_throttle_budget::MAX_MOVES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    /// Unique to this inventory and source/target mapping.
    pub batch_id: i64,
    pub authority_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive across the entire batch, including initial copy.
    pub bad_item_limit: u32,
    /// Inclusive total of item positions advanced after initial copy.
    pub delta_item_limit: u64,
    /// Agreed half-open cutover and rollback window, in Unix seconds.
    pub cutover_at: u64,
    pub rollback_until: u64,
}

pub struct Mailbox {
    pub mailbox_id: i64,
    /// Pin the complete litigation and discovery inventory. Even additions
    /// require a new reviewed plan so neither side can silently lose a hold.
    pub holds: Holds,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    /// Dense local item positions, including durably classified bad items.
    /// Zero is an empty mailbox. Never subtract opaque provider cursors.
    pub point: SyncPoint,
    /// Cumulative for this mailbox through the copied position.
    pub bad_items: u32,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub mailbox_id: i64,
    pub source_holds: &'a Holds,
    pub target_holds: &'a Holds,
    pub checkpoint: Checkpoint,
}

/// Supply one complete, consistent observation in inventory order. A frozen
/// side has every production writer fenced and in-flight writes drained.
/// Attest continuous target exclusion since admission, and continuous source
/// exclusion since the final comparison for all post-cutover observations.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub scope: Scope,
    pub source_frozen: bool,
    pub target_frozen: bool,
    /// Both copies retained, counts reconciled, no unexplained loss or
    /// outstanding journal work. Required at every authority decision.
    pub reconciled: bool,
    pub mailboxes: &'a [Snapshot<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    InitialCopy,
    Delta,
    Blocked,
    Cutover,
    Completed,
    Aborted,
    RolledBack,
    ForwardRecovery,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MoveError {
    InvalidPolicy,
    InvalidInventory,
    InvalidTransition,
    StaleScope,
    HoldChanged,
    InvalidCheckpoint,
    BadItemLimitExceeded,
    DeltaLimitExceeded,
    FenceBroken,
    NotReconciled,
    OutsideWindow,
    EpochOverflow,
}

struct Entry<'a> {
    mailbox: &'a Mailbox,
    checkpoint: Checkpoint,
    source_head: u64,
}

pub struct MailboxMoveGuard<'a> {
    scope: Scope,
    policy: Policy,
    entries: Vec<Entry<'a>>,
    delta_items: u64,
    last_observation: u64,
    state: State,
}

impl<'a> MailboxMoveGuard<'a> {
    /// Require strictly increasing mailbox IDs to rule out duplicates and
    /// make every subsequent batch comparison linear and unambiguous.
    pub fn new(scope: Scope, policy: Policy, inventory: &'a [Mailbox]) -> Result<Self, MoveError> {
        if scope.batch_id <= 0
            || scope.authority_epoch == 0
            || policy.cutover_at == 0
            || policy.cutover_at >= policy.rollback_until
        {
            return Err(MoveError::InvalidPolicy);
        }
        // Never transfer authority if a later rollback cannot get a fresh epoch.
        scope
            .authority_epoch
            .checked_add(2)
            .ok_or(MoveError::EpochOverflow)?;
        if inventory.is_empty() || inventory.len() > MAX_MOVES {
            return Err(MoveError::InvalidInventory);
        }
        let mut previous = 0;
        let mut entries = Vec::with_capacity(inventory.len());
        for mailbox in inventory {
            if mailbox.mailbox_id <= previous {
                return Err(MoveError::InvalidInventory);
            }
            previous = mailbox.mailbox_id;
            entries.push(Entry {
                mailbox,
                source_head: 0,
                checkpoint: Checkpoint {
                    point: SyncPoint {
                        source: 0,
                        copied_through: 0,
                    },
                    bad_items: 0,
                },
            });
        }
        Ok(Self {
            scope,
            policy,
            entries,
            delta_items: 0,
            last_observation: policy.cutover_at,
            state: State::InitialCopy,
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn scope(&self) -> Scope {
        self.scope
    }

    /// Routing authority alone never authorizes a production write.
    pub fn authority(&self) -> Authority {
        match self.state {
            State::Cutover | State::Completed | State::ForwardRecovery => Authority::Setjoin,
            State::InitialCopy
            | State::Delta
            | State::Blocked
            | State::Aborted
            | State::RolledBack => Authority::Exchange,
        }
    }

    pub fn checkpoints(&self) -> impl Iterator<Item = (i64, Checkpoint)> + '_ {
        self.entries
            .iter()
            .map(|e| (e.mailbox.mailbox_id, e.checkpoint))
    }

    pub fn delta_items(&self) -> u64 {
        self.delta_items
    }

    fn require(&self, scope: Scope, state: State) -> Result<(), MoveError> {
        if self.scope != scope {
            return Err(MoveError::StaleScope);
        }
        if self.state != state {
            return Err(MoveError::InvalidTransition);
        }
        Ok(())
    }

    fn check_inventory(&self, live: Evidence<'_>) -> Result<(), MoveError> {
        if !live.target_frozen {
            return Err(MoveError::FenceBroken);
        }
        if live.mailboxes.len() != self.entries.len() {
            return Err(MoveError::InvalidInventory);
        }
        for (entry, snapshot) in self.entries.iter().zip(live.mailboxes) {
            if snapshot.mailbox_id != entry.mailbox.mailbox_id {
                return Err(MoveError::InvalidInventory);
            }
            if snapshot.source_holds != &entry.mailbox.holds
                || snapshot.target_holds != &entry.mailbox.holds
            {
                return Err(MoveError::HoldChanged);
            }
        }
        Ok(())
    }

    /// Even a final delta under freeze must pass through accounting first.
    fn check_frozen(&self, live: Evidence<'_>) -> Result<(), MoveError> {
        self.check_inventory(live)?;
        if !live.source_frozen {
            return Err(MoveError::FenceBroken);
        }
        if !live.reconciled {
            return Err(MoveError::NotReconciled);
        }
        for (entry, snapshot) in self.entries.iter().zip(live.mailboxes) {
            let point = entry.checkpoint.point;
            if snapshot.checkpoint != entry.checkpoint
                || point.copied_through != point.source
                || point.source != entry.source_head
            {
                return Err(MoveError::InvalidCheckpoint);
            }
        }
        Ok(())
    }

    /// Validate the entire round before publishing any mailbox progress.
    fn check_progress(&self, live: Evidence<'_>) -> Result<u64, MoveError> {
        self.check_inventory(live)?;
        let mut bad_items = 0_u32;
        let mut delta_items = self.delta_items;
        for (entry, snapshot) in self.entries.iter().zip(live.mailboxes) {
            let old = entry.checkpoint;
            let new = snapshot.checkpoint;
            let copied = new
                .point
                .copied_through
                .checked_sub(old.point.copied_through)
                .ok_or(MoveError::InvalidCheckpoint)?;
            let bad = new
                .bad_items
                .checked_sub(old.bad_items)
                .ok_or(MoveError::InvalidCheckpoint)?;
            if new.point.source < entry.source_head
                || new.point.copied_through > new.point.source
                || u64::from(bad) > copied
            {
                return Err(MoveError::InvalidCheckpoint);
            }
            bad_items = bad_items
                .checked_add(new.bad_items)
                .filter(|&n| n <= self.policy.bad_item_limit)
                .ok_or(MoveError::BadItemLimitExceeded)?;
            if self.state == State::Delta {
                delta_items = delta_items
                    .checked_add(copied)
                    .filter(|&n| n <= self.policy.delta_item_limit)
                    .ok_or(MoveError::DeltaLimitExceeded)?;
            }
        }
        Ok(delta_items)
    }

    fn record(&mut self, live: Evidence<'_>, expected: State) -> Result<(), MoveError> {
        self.require(live.scope, expected)?;
        let total = self.check_progress(live).inspect_err(|error| {
            // A worker cannot retry a safety violation with smaller counts.
            if matches!(
                error,
                MoveError::BadItemLimitExceeded
                    | MoveError::DeltaLimitExceeded
                    | MoveError::HoldChanged
                    | MoveError::FenceBroken
            ) {
                self.state = State::Blocked;
            }
        })?;
        // An interrupted copy can observe newer mail without earning any progress.
        let stalled = expected == State::Delta && total == self.delta_items;
        for (entry, snapshot) in self.entries.iter_mut().zip(live.mailboxes) {
            entry.source_head = snapshot.checkpoint.point.source;
            if !stalled {
                entry.checkpoint = snapshot.checkpoint;
            }
        }
        if stalled {
            return Err(MoveError::InvalidCheckpoint);
        }
        self.delta_items = total;
        self.state = State::Delta;
        Ok(())
    }

    pub fn seed(&mut self, live: Evidence<'_>) -> Result<(), MoveError> {
        self.record(live, State::InitialCopy)
    }

    /// At least one mailbox must advance. Other members may remain idle.
    pub fn delta(&mut self, live: Evidence<'_>) -> Result<(), MoveError> {
        self.record(live, State::Delta)
    }

    fn transfer(&mut self, state: State) -> Result<(), MoveError> {
        self.scope.authority_epoch = self
            .scope
            .authority_epoch
            .checked_add(1)
            .ok_or(MoveError::EpochOverflow)?;
        self.state = state;
        Ok(())
    }

    // Remember even a refused late rollback. A clock rewind cannot reopen
    // the window or place a rollback before the actual transfer.
    fn observe_time(&mut self, now: u64) -> Result<(), MoveError> {
        if now < self.last_observation {
            return Err(MoveError::OutsideWindow);
        }
        self.last_observation = now;
        Ok(())
    }

    pub fn cutover(&mut self, live: Evidence<'_>, now: u64) -> Result<(), MoveError> {
        self.require(live.scope, State::Delta)?;
        self.check_frozen(live)
            .inspect_err(|_| self.state = State::Blocked)?;
        self.observe_time(now)?;
        if now >= self.policy.rollback_until {
            self.state = State::Blocked;
            return Err(MoveError::OutsideWindow);
        }
        self.transfer(State::Cutover)
    }

    /// Stop staging only. Preserve both copies, holds and the last accepted
    /// checkpoints. Abort cannot undo a transfer or authorize cleanup.
    pub fn abort(&mut self, scope: Scope) -> Result<(), MoveError> {
        if self.scope != scope {
            return Err(MoveError::StaleScope);
        }
        if !matches!(
            self.state,
            State::InitialCopy | State::Delta | State::Blocked
        ) {
            return Err(MoveError::InvalidTransition);
        }
        self.state = State::Aborted;
        Ok(())
    }

    fn check_cutover(&mut self, live: Evidence<'_>, now: u64) -> Result<(), MoveError> {
        self.require(live.scope, State::Cutover)?;
        self.check_frozen(live)
            .inspect_err(|_| self.state = State::ForwardRecovery)?;
        self.observe_time(now)
    }

    pub fn rollback(&mut self, live: Evidence<'_>, now: u64) -> Result<(), MoveError> {
        self.check_cutover(live, now)?;
        if now >= self.policy.rollback_until {
            return Err(MoveError::OutsideWindow);
        }
        self.transfer(State::RolledBack)
    }

    /// Keep the freeze through the promised rollback window. A broken fence
    /// or drift after transfer requires incident recovery under Setjoin.
    pub fn complete(&mut self, live: Evidence<'_>, now: u64) -> Result<(), MoveError> {
        self.check_cutover(live, now)?;
        if now < self.policy.rollback_until {
            return Err(MoveError::OutsideWindow);
        }
        self.state = State::Completed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{MoveError::*, *};

    const SCOPE: Scope = Scope {
        batch_id: 8,
        authority_epoch: 11,
    };
    const POLICY: Policy = Policy {
        bad_item_limit: 2,
        delta_item_limit: 3,
        cutover_at: 100,
        rollback_until: 150,
    };

    fn mailbox(mailbox_id: i64) -> Mailbox {
        Mailbox {
            mailbox_id,
            holds: Holds::new(true, &[7, 9]).unwrap(),
        }
    }

    fn snapshot(mailbox: &Mailbox, through: u64, bad_items: u32) -> Snapshot<'_> {
        Snapshot {
            mailbox_id: mailbox.mailbox_id,
            source_holds: &mailbox.holds,
            target_holds: &mailbox.holds,
            checkpoint: Checkpoint {
                point: SyncPoint {
                    source: through,
                    copied_through: through,
                },
                bad_items,
            },
        }
    }

    fn evidence<'a>(mailboxes: &'a [Snapshot<'a>]) -> Evidence<'a> {
        Evidence {
            scope: SCOPE,
            source_frozen: true,
            target_frozen: true,
            reconciled: true,
            mailboxes,
        }
    }

    fn seeded<'a>(inventory: &'a [Mailbox], live: Evidence<'_>) -> MailboxMoveGuard<'a> {
        let mut guard = MailboxMoveGuard::new(SCOPE, POLICY, inventory).unwrap();
        guard
            .seed(Evidence {
                source_frozen: false,
                ..live
            })
            .unwrap();
        guard
    }

    #[test]
    fn rejects_ambiguous_inventory_scope_window_and_exhausted_epoch() {
        for inventory in [
            vec![],
            vec![mailbox(0)],
            vec![mailbox(2), mailbox(2)],
            vec![mailbox(2), mailbox(1)],
        ] {
            assert!(matches!(
                MailboxMoveGuard::new(SCOPE, POLICY, &inventory),
                Err(InvalidInventory)
            ));
        }
        let mut inventory: Vec<_> = (1_i64..).take(MAX_MOVES).map(mailbox).collect();
        assert!(MailboxMoveGuard::new(SCOPE, POLICY, &inventory).is_ok());
        inventory.push(mailbox(i64::MAX));
        assert!(matches!(
            MailboxMoveGuard::new(SCOPE, POLICY, &inventory),
            Err(InvalidInventory)
        ));
        let inventory = [mailbox(1)];
        for scope in [
            Scope {
                authority_epoch: 0,
                ..SCOPE
            },
            Scope {
                batch_id: -1,
                ..SCOPE
            },
        ] {
            assert!(matches!(
                MailboxMoveGuard::new(scope, POLICY, &inventory),
                Err(InvalidPolicy)
            ));
        }
        let expired = Policy {
            rollback_until: POLICY.cutover_at,
            ..POLICY
        };
        assert!(matches!(
            MailboxMoveGuard::new(SCOPE, expired, &inventory),
            Err(InvalidPolicy)
        ));
        for authority_epoch in [u64::MAX - 1, u64::MAX] {
            let scope = Scope {
                authority_epoch,
                ..SCOPE
            };
            assert!(matches!(
                MailboxMoveGuard::new(scope, POLICY, &inventory),
                Err(EpochOverflow)
            ));
        }
    }

    #[test]
    fn exact_limits_allow_cutover_then_only_fresh_epoch_can_roll_back() {
        let inventory = [mailbox(1), mailbox(2)];
        let [a, b] = &inventory;
        let seed = [snapshot(a, 10, 1), snapshot(b, 0, 0)];
        let mut guard = seeded(&inventory, evidence(&seed));
        let first = [snapshot(a, 11, 1), snapshot(b, 0, 0)];
        guard.delta(evidence(&first)).unwrap();
        let last = [snapshot(a, 11, 1), snapshot(b, 2, 1)];
        let live = evidence(&last);
        guard.delta(live).unwrap();
        assert_eq!(guard.delta_items(), 3);
        assert_eq!(guard.seed(live), Err(InvalidTransition));
        assert_eq!(guard.authority(), Authority::Exchange);
        assert_eq!(guard.cutover(live, 99), Err(OutsideWindow));
        guard.cutover(live, 105).unwrap();
        assert_eq!(guard.scope().authority_epoch, 12);
        assert_eq!(guard.authority(), Authority::Setjoin);
        assert_eq!(guard.rollback(live, 110), Err(StaleScope));
        let fresh = Evidence {
            scope: guard.scope(),
            ..live
        };
        assert_eq!(guard.abort(fresh.scope), Err(InvalidTransition));
        assert_eq!(guard.delta(fresh), Err(InvalidTransition));
        assert_eq!(guard.rollback(fresh, 104), Err(OutsideWindow));
        guard.rollback(fresh, 149).unwrap();
        assert_eq!(guard.authority(), Authority::Exchange);
        assert_eq!(guard.scope().authority_epoch, 13);
        assert_eq!(guard.state(), State::RolledBack);
        assert_eq!(guard.abort(guard.scope()), Err(InvalidTransition));
        assert!(guard
            .checkpoints()
            .eq(last.map(|s| (s.mailbox_id, s.checkpoint))));
    }

    #[test]
    fn broken_freeze_or_expired_window_blocks_cutover_retries() {
        let inventory = [mailbox(1)];
        let [a] = &inventory;
        let rows = [snapshot(a, 1, 0)];
        let live = evidence(&rows);
        let unfrozen = Evidence {
            source_frozen: false,
            ..live
        };
        for (attempt, now, error) in [
            (unfrozen, 99, FenceBroken),
            (unfrozen, 150, FenceBroken),
            (live, 150, OutsideWindow),
        ] {
            let mut guard = seeded(&inventory, live);
            assert_eq!(guard.cutover(attempt, now), Err(error));
            assert_eq!(guard.state(), State::Blocked);
            assert_eq!(guard.cutover(live, 100), Err(InvalidTransition));
            assert_eq!(guard.delta(live), Err(InvalidTransition));
            assert_eq!(guard.authority(), Authority::Exchange);
            assert_eq!(guard.abort(SCOPE), Ok(()));
        }
    }

    #[test]
    fn window_cannot_reopen_or_close_early_even_for_empty_mailbox() {
        let inventory = [mailbox(1)];
        let [a] = &inventory;
        let rows = [snapshot(a, 0, 0)];
        let live = evidence(&rows);
        let mut guard = MailboxMoveGuard::new(SCOPE, POLICY, &inventory).unwrap();
        assert_eq!(guard.delta(live), Err(InvalidTransition));
        assert_eq!(guard.cutover(live, 100), Err(InvalidTransition));
        guard.seed(live).unwrap();
        guard.cutover(live, 100).unwrap();
        let fresh = Evidence {
            scope: guard.scope(),
            ..live
        };
        assert_eq!(guard.complete(fresh, 149), Err(OutsideWindow));
        assert_eq!(guard.rollback(fresh, 150), Err(OutsideWindow));
        assert_eq!(guard.rollback(fresh, 149), Err(OutsideWindow));
        guard.complete(fresh, 150).unwrap();
        assert_eq!(guard.authority(), Authority::Setjoin);
        assert_eq!(guard.state(), State::Completed);
        assert_eq!(guard.rollback(fresh, 150), Err(InvalidTransition));
        assert_eq!(guard.complete(fresh, 151), Err(InvalidTransition));
    }

    #[test]
    fn interrupted_delta_cannot_reopen_a_stale_cutover() {
        let inventory = [mailbox(1)];
        let [a] = &inventory;
        let seed = [snapshot(a, 1, 0)];
        let mut lagging = seed;
        lagging[0].checkpoint.point.source = 3;
        let interrupted = || {
            let mut guard = seeded(&inventory, evidence(&seed));
            assert_eq!(guard.delta(evidence(&lagging)), Err(InvalidCheckpoint));
            assert_eq!(guard.delta_items(), 0);
            assert!(guard.checkpoints().eq([(1, seed[0].checkpoint)]));
            guard
        };

        let mut guard = interrupted();
        assert_eq!(guard.cutover(evidence(&seed), 100), Err(InvalidCheckpoint));
        assert_eq!(guard.authority(), Authority::Exchange);

        let mut guard = interrupted();
        assert_eq!(
            guard.delta(evidence(&[snapshot(a, 2, 0)])),
            Err(InvalidCheckpoint)
        );
        let caught_up = [snapshot(a, 3, 0)];
        assert_eq!(guard.delta(evidence(&caught_up)), Ok(()));
        assert_eq!(guard.delta_items(), 2);
        assert_eq!(guard.cutover(evidence(&caught_up), 100), Ok(()));
    }

    #[test]
    fn stale_or_malformed_rounds_never_publish_partial_progress() {
        let inventory = [mailbox(1), mailbox(2)];
        let [a, b] = &inventory;
        let mut lagging = snapshot(b, 3, 1);
        lagging.checkpoint.point.source = 5;
        let seed = [snapshot(a, 1, 0), lagging];
        let mut guard = seeded(&inventory, evidence(&seed));
        let advanced = snapshot(a, 2, 0);
        let foreign = Scope {
            batch_id: 9,
            ..SCOPE
        };
        assert_eq!(guard.abort(foreign), Err(StaleScope));
        assert_eq!(
            guard.delta(Evidence {
                scope: foreign,
                ..evidence(&seed)
            }),
            Err(StaleScope)
        );
        assert_eq!(guard.delta(evidence(&seed)), Err(InvalidCheckpoint));
        assert_eq!(guard.delta(evidence(&[advanced])), Err(InvalidInventory));
        assert_eq!(
            guard.delta(evidence(&[advanced, advanced])),
            Err(InvalidInventory)
        );
        for (source, copied, bad) in [(4, 4, 1), (5, 2, 1), (5, 6, 1), (5, 4, 0), (5, 3, 2)] {
            let mut invalid = snapshot(b, copied, bad);
            invalid.checkpoint.point.source = source;
            assert_eq!(
                guard.delta(evidence(&[advanced, invalid])),
                Err(InvalidCheckpoint)
            );
        }
        assert_eq!(guard.delta_items(), 0);
        assert!(guard
            .checkpoints()
            .eq(seed.map(|s| (s.mailbox_id, s.checkpoint))));
        assert_eq!(guard.cutover(evidence(&seed), 100), Err(InvalidCheckpoint));
        assert_eq!(guard.authority(), Authority::Exchange);
    }

    #[test]
    fn exceeding_either_batch_cap_blocks_retries_and_abort_retains_progress() {
        let inventory = [mailbox(1), mailbox(2)];
        let [a, b] = &inventory;
        let seed = [snapshot(a, 3, 1), snapshot(b, 1, 0)];
        for (last, error) in [
            (snapshot(b, 3, 1), BadItemLimitExceeded),
            (snapshot(b, 4, 0), DeltaLimitExceeded),
        ] {
            let mut guard = seeded(&inventory, evidence(&seed));
            assert_eq!(
                guard.delta(evidence(&[snapshot(a, 4, 2), last])),
                Err(error)
            );
            assert_eq!(guard.state(), State::Blocked);
            assert_eq!(guard.delta(evidence(&seed)), Err(InvalidTransition));
            assert_eq!(guard.cutover(evidence(&seed), 100), Err(InvalidTransition));
            guard.abort(SCOPE).unwrap();
            assert_eq!(guard.state(), State::Aborted);
            assert_eq!(guard.scope(), SCOPE);
            assert_eq!(guard.authority(), Authority::Exchange);
            assert!(guard
                .checkpoints()
                .eq(seed.map(|s| (s.mailbox_id, s.checkpoint))));
            assert_eq!(guard.abort(SCOPE), Err(InvalidTransition));
        }
    }

    #[test]
    fn zero_limits_forbid_skips_and_delta_without_blocking_clean_seed_or_abort() {
        let inventory = [mailbox(1)];
        let [a] = &inventory;
        let policy = Policy {
            bad_item_limit: 0,
            delta_item_limit: 0,
            ..POLICY
        };
        let new = || MailboxMoveGuard::new(SCOPE, policy, &inventory).unwrap();
        let mut guard = new();
        assert_eq!(
            guard.seed(evidence(&[snapshot(a, 1, 1)])),
            Err(BadItemLimitExceeded)
        );
        let rows = [snapshot(a, 1, 0)];
        let live = evidence(&rows);
        let mut guard = new();
        guard.seed(live).unwrap();
        assert_eq!(
            guard.delta(evidence(&[snapshot(a, 2, 0)])),
            Err(DeltaLimitExceeded)
        );
        let mut guard = new();
        guard.seed(live).unwrap();
        guard.abort(SCOPE).unwrap();
        assert_eq!(guard.cutover(live, 100), Err(InvalidTransition));
        assert_eq!(guard.scope(), SCOPE);
        assert_eq!(guard.authority(), Authority::Exchange);
    }

    #[test]
    fn batch_sums_cannot_wrap() {
        let inventory = [mailbox(1), mailbox(2)];
        let [a, b] = &inventory;
        let policy = Policy {
            bad_item_limit: u32::MAX,
            delta_item_limit: u64::MAX,
            ..POLICY
        };
        let mut guard = MailboxMoveGuard::new(SCOPE, policy, &inventory).unwrap();
        let excessive = [snapshot(a, u64::MAX, u32::MAX), snapshot(b, 1, 1)];
        assert_eq!(guard.seed(evidence(&excessive)), Err(BadItemLimitExceeded));
        let mut guard = MailboxMoveGuard::new(SCOPE, policy, &inventory).unwrap();
        guard
            .seed(evidence(&[snapshot(a, 0, 0), snapshot(b, 0, 0)]))
            .unwrap();
        let excessive = [snapshot(a, u64::MAX, 0), snapshot(b, 1, 0)];
        assert_eq!(guard.delta(evidence(&excessive)), Err(DeltaLimitExceeded));
        assert_eq!(guard.delta_items(), 0);
    }

    #[test]
    fn hold_identity_and_exclusion_checked_before_and_during_copy() {
        let inventory = [mailbox(1)];
        let [a] = &inventory;
        let seed = [snapshot(a, 1, 0)];
        let mut guard = MailboxMoveGuard::new(SCOPE, POLICY, &inventory).unwrap();
        let dual = Evidence {
            source_frozen: false,
            target_frozen: false,
            ..evidence(&seed)
        };
        assert_eq!(guard.seed(dual), Err(FenceBroken));
        assert_eq!(guard.state(), State::Blocked);
        for changed in [
            Holds::new(false, &[7, 9]).unwrap(),
            Holds::new(true, &[7, 8]).unwrap(),
        ] {
            let mut guard = seeded(&inventory, evidence(&seed));
            let next = Snapshot {
                source_holds: &changed,
                ..snapshot(a, 2, 0)
            };
            assert_eq!(guard.delta(evidence(&[next])), Err(HoldChanged));
            assert_eq!(guard.state(), State::Blocked);
        }
    }

    #[test]
    fn both_transfers_require_unchanged_frozen_and_reconciled_copies() {
        let inventory = [mailbox(1)];
        let [a] = &inventory;
        let rows = [snapshot(a, 1, 0)];
        let live = evidence(&rows);
        let lost = Holds::new(false, &[]).unwrap();
        let missing = [Snapshot {
            target_holds: &lost,
            ..snapshot(a, 1, 0)
        }];
        let drift = [snapshot(a, 2, 0)];
        for (unsafe_live, error) in [
            (
                Evidence {
                    source_frozen: false,
                    ..live
                },
                FenceBroken,
            ),
            (
                Evidence {
                    target_frozen: false,
                    ..live
                },
                FenceBroken,
            ),
            (
                Evidence {
                    reconciled: false,
                    ..live
                },
                NotReconciled,
            ),
            (evidence(&missing), HoldChanged),
            (evidence(&drift), InvalidCheckpoint),
        ] {
            let mut guard = seeded(&inventory, live);
            assert_eq!(guard.cutover(unsafe_live, 100), Err(error));
            assert_eq!(guard.state(), State::Blocked);
            assert_eq!(guard.scope(), SCOPE);
            let mut guard = seeded(&inventory, live);
            guard.cutover(live, 100).unwrap();
            let scope = guard.scope();
            assert_eq!(
                guard.rollback(
                    Evidence {
                        scope,
                        ..unsafe_live
                    },
                    101
                ),
                Err(error)
            );
            assert_eq!(guard.state(), State::ForwardRecovery);
            assert_eq!(guard.authority(), Authority::Setjoin);
            assert_eq!(guard.scope(), scope);
            assert_eq!(
                guard.complete(Evidence { scope, ..live }, 150),
                Err(InvalidTransition)
            );
        }
    }
}
