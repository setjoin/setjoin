//! RFC 4315 UID EXPUNGE for one writable selection. Serialize observation,
//! admission and purge under the same locks. Resolve only the admitted ranges,
//! intersect with \Deleted and validate the reducer's effects before commit.
//! Discard the selection if commit fails or is uncertain after validation.
//! This guard emits no replies.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
pub use crate::expunge_batch_fence_guard::Binding;
use crate::expunge_vanished_plan::{LiveMessage, UidRange};
use crate::qresync_plan::Checkpoint;
use crate::select_mailbox_acl_guard::Selection;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

pub const MAX_EXPUNGED_UIDS: usize = 10_000;
const MAX_MODSEQ: u64 = i64::MAX as u64;

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_uids: usize,
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<(), Denial> {
        if !(1..=ceiling).contains(&self.max_uids) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted evidence for the original selection. Include protections on any
/// affected message and supply effective rights after negative ACLs.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub checkpoint: Checkpoint,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub revoked: bool,
    pub eligible: bool,
    pub read_only: bool,
    pub grant: Grant<'a>,
    pub policy: Policy,
}

/// Fixed internal diagnostics. Use a generic refusal on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    UidValidityChanged,
    InvalidTime,
    InvalidPolicy,
    InvalidUidSet,
    LimitExceeded,
    InvalidModSeq,
    UnexpectedRemoval,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
    highest_modseq: u64,
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
) -> Result<(), Denial> {
    let folder = binding.folder;
    if user.domain_id() != Some(folder.tenant_id)
        || user.user().get() != folder.key.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != folder.key.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_mutate()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

impl Guard {
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        selected: &Selection,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        if selected.is_read_only() {
            return Err(Denial::AccessDenied);
        }
        let checkpoint = selected.checkpoint();
        let binding = Binding {
            folder: selected.folder(),
            generation: user.generation(),
            uid_validity: checkpoint.uid_validity,
        };
        require_direct_user(user, mailbox, binding)?;
        Self::bind_verified(binding, checkpoint.highest_modseq, ceiling)
    }

    fn bind_verified(
        binding: Binding,
        highest_modseq: u64,
        ceiling: Policy,
    ) -> Result<Self, Denial> {
        let folder = binding.folder;
        if folder.tenant_id <= 0
            || folder.key.user_id <= 0
            || folder.key.mailbox_id <= 0
            || folder.key.tag_id <= 0
            || binding.generation == Generation(0)
            || binding.uid_validity == 0
        {
            return Err(Denial::AccessDenied);
        }
        ceiling.validate(MAX_EXPUNGED_UIDS)?;
        if !(1..=MAX_MODSEQ).contains(&highest_modseq) {
            return Err(Denial::InvalidModSeq);
        }
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
            highest_modseq,
        })
    }

    /// Accept clockless notifications even after authority is lost. A foreign
    /// snapshot can neither reveal nor install a terminal denial.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.legal_hold {
            Denial::LegalHold
        } else if live.immutable {
            Denial::Immutable
        } else if live.locked {
            Denial::Locked
        } else if live.revoked || matches!(live.grant, Grant::Revoked) {
            Denial::Revoked
        } else if live.checkpoint.uid_validity != self.binding.uid_validity {
            Denial::UidValidityChanged
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Check before resolving any UIDs. Dropping a batch abandons the purge.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        uid_set: &str,
        now: i64,
    ) -> Result<Batch<'_>, Denial> {
        self.admit(live, uid_set, now, || {
            require_direct_user(user, mailbox, live.binding)
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        uid_set: &str,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Batch<'_>, Denial> {
        self.observe(live)?;
        authorize()?;
        let Grant::Active(rights) = live.grant else {
            return Err(Denial::Revoked);
        };
        if !live.eligible
            || live.read_only
            || rights.len() > 11
            || !rights.contains(&Permission::Read)
            || !rights.contains(&Permission::Expunge)
        {
            return Err(Denial::AccessDenied);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        live.policy.validate(self.ceiling.max_uids)?;
        let highest = live.checkpoint.highest_modseq;
        // Reserve room for the reducer's state bump before any lookup.
        if !(self.highest_modseq..MAX_MODSEQ).contains(&highest) {
            return Err(Denial::InvalidModSeq);
        }
        let (ranges, charged) = parse_set(uid_set, live.policy.max_uids)?;
        self.last_now = now;
        self.highest_modseq = highest;
        Ok(Batch {
            guard: self,
            ranges,
            charged,
        })
    }
}

fn nz_number(token: &str) -> Result<u32, Denial> {
    if token.is_empty()
        || token.len() > 10
        || token.starts_with('0')
        || !token.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Denial::InvalidUidSet);
    }
    token.parse().map_err(|_| Denial::InvalidUidSet)
}

/// Charge duplicate, overlapping and missing UIDs before merging. Each
/// accepted token consumes at least one unit, bounding the number of spans.
fn parse_set(set: &str, limit: usize) -> Result<(Vec<UidRange>, usize), Denial> {
    if set.len() > MAX_LINE {
        return Err(Denial::LimitExceeded);
    }
    let mut ranges = Vec::new();
    let mut charged = 0usize;
    for part in set.split(',') {
        let (first, last) = match part.split_once(':') {
            Some((a, b)) => (nz_number(a)?, nz_number(b)?),
            None => {
                let uid = nz_number(part)?;
                (uid, uid)
            }
        };
        let width = last
            .checked_sub(first)
            .ok_or(Denial::InvalidUidSet)?
            .checked_add(1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Denial::LimitExceeded)?;
        charged = charged
            .checked_add(width)
            .filter(|&n| n <= limit)
            .ok_or(Denial::LimitExceeded)?;
        ranges.try_reserve(1).map_err(|_| Denial::Capacity)?;
        ranges.push(UidRange { first, last });
    }
    ranges.sort_unstable_by_key(|range| range.first);
    ranges.dedup_by(|next, prev| {
        if next.first > prev.last {
            return false;
        }
        prev.last = prev.last.max(next.last);
        true
    });
    Ok((ranges, charged))
}

#[must_use = "validate the actual deleted rows and checkpoint before committing"]
pub struct Batch<'a> {
    guard: &'a mut Guard,
    ranges: Vec<UidRange>,
    charged: usize,
}

impl Batch<'_> {
    /// Ascending, disjoint inclusive ranges for the locked lookup.
    pub fn ranges(&self) -> &[UidRange] {
        &self.ranges
    }

    /// Supply the preimages of all removed rows in UID order. Roll back on
    /// error. A nonempty purge advances HIGHESTMODSEQ once or more, while
    /// a no-op must retain the locked snapshot's value.
    pub fn validate_effects(
        self,
        binding: Binding,
        after: Checkpoint,
        removed: &[LiveMessage],
    ) -> Result<(), Denial> {
        if binding != self.guard.binding || after.uid_validity != binding.uid_validity {
            return Err(Denial::AccessDenied);
        }
        if removed.len() > self.charged {
            return Err(Denial::UnexpectedRemoval);
        }
        let before = self.guard.highest_modseq;
        let highest = after.highest_modseq;
        let valid = if removed.is_empty() {
            highest == before
        } else {
            highest > before && highest <= MAX_MODSEQ
        };
        if !valid {
            return Err(Denial::InvalidModSeq);
        }
        let mut spans = self.ranges.into_iter().peekable();
        let mut previous = 0;
        for message in removed {
            let row = message.row;
            if row.key != binding.folder.key || row.uid_validity != binding.uid_validity {
                return Err(Denial::AccessDenied);
            }
            let uid = row.value.uid;
            while spans.peek().is_some_and(|span| span.last < uid) {
                spans.next();
            }
            if !message.deleted
                || uid <= previous
                || spans.peek().is_none_or(|span| uid < span.first)
                || !(1..=before).contains(&row.value.modseq)
            {
                return Err(Denial::UnexpectedRemoval);
            }
            previous = uid;
        }
        self.guard.highest_modseq = highest;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expunge_vanished_plan::UidRow;
    use crate::idle_notify::FolderKey;
    use crate::notify_event_guard::Folder;
    use crate::qresync_plan::UidModSeq;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use Denial::*;
    use Permission::{Expunge, Read, SetDeleted};

    const KEY: FolderKey = FolderKey {
        user_id: 2,
        mailbox_id: 3,
        tag_id: 4,
    };
    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: KEY,
    };
    const BINDING: Binding = Binding {
        folder: FOLDER,
        generation: Generation(5),
        uid_validity: 6,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        checkpoint: checkpoint(7),
        legal_hold: false,
        immutable: false,
        locked: false,
        revoked: false,
        eligible: true,
        read_only: false,
        grant: Grant::Active(&[Read, Expunge]),
        policy: Policy { max_uids: 5 },
    };

    const fn checkpoint(highest_modseq: u64) -> Checkpoint {
        Checkpoint {
            uid_validity: BINDING.uid_validity,
            highest_modseq,
        }
    }

    fn guard() -> Guard {
        Guard::bind_verified(BINDING, 7, LIVE.policy).unwrap()
    }

    fn deleted(uid: u32) -> LiveMessage {
        LiveMessage {
            row: UidRow {
                key: KEY,
                uid_validity: BINDING.uid_validity,
                value: UidModSeq { uid, modseq: 7 },
            },
            deleted: true,
        }
    }

    #[test]
    fn binding_is_checked_before_reading_or_setting_fences() {
        let folder = |folder| Binding { folder, ..BINDING };
        let key = |key| folder(Folder { key, ..FOLDER });
        for n in [0, 9] {
            for binding in [
                folder(Folder {
                    tenant_id: n,
                    ..FOLDER
                }),
                key(FolderKey { user_id: n, ..KEY }),
                key(FolderKey {
                    mailbox_id: n,
                    ..KEY
                }),
                key(FolderKey { tag_id: n, ..KEY }),
                Binding {
                    generation: Generation(n as u64),
                    ..BINDING
                },
                Binding {
                    uid_validity: n as u32,
                    ..BINDING
                },
            ] {
                if n == 0 {
                    assert_eq!(
                        Guard::bind_verified(binding, 7, LIVE.policy).err(),
                        Some(AccessDenied)
                    );
                }
                let mut g = guard();
                let foreign = Snapshot {
                    binding,
                    legal_hold: true,
                    ..LIVE
                };
                assert_eq!(g.observe(foreign), Err(AccessDenied));
                assert_eq!(g.observe(LIVE), Ok(()));
                assert_eq!(
                    g.observe(Snapshot {
                        locked: true,
                        ..LIVE
                    }),
                    Err(Locked)
                );
                assert_eq!(g.observe(foreign), Err(AccessDenied));
                assert_eq!(g.observe(LIVE), Err(Locked));
            }
        }
    }

    #[test]
    fn terminal_priority_survives_lost_authority_bad_clocks_and_policy() {
        let revoked = Snapshot {
            eligible: false,
            read_only: true,
            revoked: true,
            policy: Policy { max_uids: 0 },
            ..LIVE
        };
        let locked = Snapshot {
            locked: true,
            ..revoked
        };
        let immutable = Snapshot {
            immutable: true,
            ..locked
        };
        let held = Snapshot {
            legal_hold: true,
            ..immutable
        };
        let changed = Snapshot {
            checkpoint: Checkpoint {
                uid_validity: 9,
                ..LIVE.checkpoint
            },
            ..LIVE
        };
        for (live, reason) in [
            (held, LegalHold),
            (immutable, Immutable),
            (locked, Locked),
            (revoked, Revoked),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..LIVE
                },
                Revoked,
            ),
            (changed, UidValidityChanged),
        ] {
            let mut g = guard();
            assert_eq!(
                g.admit(live, "*", -1, || Err(AccessDenied)).err(),
                Some(reason)
            );
            assert_eq!(g.observe(held), Err(reason));
            assert_eq!(g.admit(LIVE, "1", i64::MAX, || Ok(())).err(), Some(reason));
            assert_eq!(g.admit(LIVE, "1", 0, || Ok(())).err(), Some(reason));
            assert_eq!((g.last_now, g.highest_modseq), (0, 7));
        }
    }

    #[test]
    fn transient_denials_do_not_poison_the_selection() {
        let mut g = guard();
        assert_eq!(
            g.admit(LIVE, "1", 99, || Err(AccessDenied)).err(),
            Some(AccessDenied)
        );
        for live in [
            Snapshot {
                eligible: false,
                ..LIVE
            },
            Snapshot {
                read_only: true,
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Read, SetDeleted]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Expunge]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Read; 12]),
                ..LIVE
            },
        ] {
            assert_eq!(g.admit(live, "1", 99, || Ok(())).err(), Some(AccessDenied));
        }
        for max_uids in [0, MAX_EXPUNGED_UIDS + 1, usize::MAX] {
            assert_eq!(
                Guard::bind_verified(BINDING, 7, Policy { max_uids }).err(),
                Some(InvalidPolicy)
            );
        }
        for max_uids in [0, 6, MAX_EXPUNGED_UIDS + 1, usize::MAX] {
            let live = Snapshot {
                checkpoint: checkpoint(99),
                policy: Policy { max_uids },
                ..LIVE
            };
            assert_eq!(
                g.admit(live, "1", i64::MAX - 1, || Ok(())).err(),
                Some(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(g.admit(LIVE, "1", now, || Ok(())).err(), Some(InvalidTime));
        }
        assert_eq!(
            g.admit(LIVE, "1:6", 99, || Ok(())).err(),
            Some(LimitExceeded)
        );
        assert_eq!((g.last_now, g.highest_modseq), (0, 7));
        assert!(g.admit(LIVE, "1:5", 3, || Ok(())).is_ok());
        assert_eq!(g.admit(LIVE, "1", 2, || Ok(())).err(), Some(InvalidTime));
        assert!(g.admit(LIVE, "1", 3, || Ok(())).is_ok());
    }

    #[test]
    fn only_explicit_nz_numbers_and_ascending_spans_are_admitted() {
        for set in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            "1:*",
            "*",
            "1:",
            ":2",
            "1:2:3",
            "1:0",
            "2:1",
            "1:02",
            "1,",
            ",1",
            "1,,2",
            "1, 2",
            "1\r\n",
            "1\0",
            "1\u{c}",
            "1\u{a0}",
            "1\u{115f}",
            "1\u{1160}",
            "1\u{3164}",
            "1\u{ffa0}",
            "1\u{fe0f}",
            "1\u{e0100}",
            "1\u{202e}",
            "１",
            "4294967296",
            "1:4294967296",
            "1,private-folder",
        ] {
            assert_eq!(parse_set(set, 5), Err(InvalidUidSet));
        }
        assert_eq!(
            format!("{:?}", parse_set("1,private-folder", 5)),
            "Err(InvalidUidSet)"
        );
    }

    #[test]
    fn charge_full_width_without_expanding_or_clamping() {
        let policy = Policy {
            max_uids: MAX_EXPUNGED_UIDS,
        };
        let mut g = Guard::bind_verified(BINDING, 7, policy).unwrap();
        let live = Snapshot { policy, ..LIVE };
        for set in ["1:4294967295", "1:10001", "1:10000,1", "1:5001,1:5001"] {
            assert_eq!(g.admit(live, set, 0, || Ok(())).err(), Some(LimitExceeded));
        }
        assert_eq!(parse_set(&"1".repeat(MAX_LINE + 1), 5), Err(LimitExceeded));
        let batch = g
            .admit(live, "4294957296:4294967295", 0, || Ok(()))
            .unwrap();
        assert_eq!(
            batch.ranges(),
            &[UidRange {
                first: 4_294_957_296,
                last: u32::MAX
            }]
        );
        assert_eq!(
            batch.validate_effects(BINDING, checkpoint(8), &[deleted(u32::MAX)]),
            Ok(())
        );
    }

    #[test]
    fn a_real_purge_requires_strict_advance_and_a_no_op_keeps_the_checkpoint() {
        let mut g = guard();
        for n in [0, 6, MAX_MODSEQ, MAX_MODSEQ + 1, u64::MAX] {
            let live = Snapshot {
                checkpoint: checkpoint(n),
                ..LIVE
            };
            assert_eq!(g.admit(live, "1", 99, || Ok(())).err(), Some(InvalidModSeq));
        }
        for n in [0, 6, 7, MAX_MODSEQ + 1, u64::MAX] {
            let batch = g.admit(LIVE, "1", 0, || Ok(())).unwrap();
            assert_eq!(
                batch.validate_effects(BINDING, checkpoint(n), &[deleted(1)]),
                Err(InvalidModSeq)
            );
        }
        let batch = g.admit(LIVE, "1", 0, || Ok(())).unwrap();
        assert_eq!(
            batch.validate_effects(BINDING, checkpoint(8), &[]),
            Err(InvalidModSeq)
        );
        let batch = g.admit(LIVE, "1", 0, || Ok(())).unwrap();
        assert_eq!(batch.validate_effects(BINDING, checkpoint(7), &[]), Ok(()));
        let batch = g.admit(LIVE, "5,2:3,1:2", 1, || Ok(())).unwrap();
        assert_eq!(
            batch.ranges(),
            &[
                UidRange { first: 1, last: 3 },
                UidRange { first: 5, last: 5 }
            ]
        );
        assert_eq!(
            batch.validate_effects(BINDING, checkpoint(9), &[deleted(2), deleted(5)]),
            Ok(())
        );
        assert_eq!(g.admit(LIVE, "1", 2, || Ok(())).err(), Some(InvalidModSeq));
        let live = Snapshot {
            checkpoint: checkpoint(9),
            ..LIVE
        };
        assert!(g.admit(live, "1", 2, || Ok(())).is_ok());
    }

    #[test]
    fn effects_must_match_the_selection_even_at_the_last_available_modseq() {
        let mut g = guard();
        let live = Snapshot {
            checkpoint: checkpoint(MAX_MODSEQ - 1),
            ..LIVE
        };
        let foreign = Binding {
            generation: Generation(9),
            ..BINDING
        };
        let changed = Checkpoint {
            uid_validity: 9,
            ..checkpoint(MAX_MODSEQ)
        };
        for (binding, after) in [(foreign, checkpoint(MAX_MODSEQ)), (BINDING, changed)] {
            let batch = g.admit(live, "1", 0, || Ok(())).unwrap();
            assert_eq!(
                batch.validate_effects(binding, after, &[deleted(1)]),
                Err(AccessDenied)
            );
        }
        let batch = g.admit(live, "1", 0, || Ok(())).unwrap();
        assert_eq!(
            batch.validate_effects(BINDING, checkpoint(MAX_MODSEQ), &[deleted(1)]),
            Ok(())
        );
        assert_eq!(g.admit(live, "1", 0, || Ok(())).err(), Some(InvalidModSeq));
    }

    #[test]
    fn verify_every_removed_preimage_before_advancing() {
        let mut g = guard();
        let mut foreign = deleted(3);
        foreign.row.key.mailbox_id = 8;
        let mut future = deleted(3);
        future.row.value.modseq = 8;
        for (second, reason) in [
            (foreign, AccessDenied),
            (future, UnexpectedRemoval),
            (
                LiveMessage {
                    deleted: false,
                    ..deleted(3)
                },
                UnexpectedRemoval,
            ),
            (deleted(1), UnexpectedRemoval),
            (deleted(2), UnexpectedRemoval),
            (deleted(4), UnexpectedRemoval),
        ] {
            let batch = g.admit(LIVE, "1,3", 0, || Ok(())).unwrap();
            assert_eq!(
                batch.validate_effects(BINDING, checkpoint(8), &[deleted(1), second]),
                Err(reason)
            );
            assert_eq!(g.highest_modseq, 7);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_075A),
            ..ProptestConfig::default()
        })]

        #[test]
        fn charge_before_merging_and_preserve_membership(
            parts in proptest::collection::vec((1u32..=64, 0u32..=8), 1..32)
        ) {
            let set = parts.iter().map(|(a, d)| format!("{a}:{}", a + d))
                .collect::<Vec<_>>().join(",");
            let limit = parts.iter().map(|(_, d)| *d as usize + 1).sum::<usize>();
            prop_assert_eq!(parse_set(&set, limit - 1), Err(LimitExceeded));
            let (ranges, charged) = parse_set(&set, limit).unwrap();
            prop_assert_eq!(charged, limit);
            for uid in 1..=72 {
                let expected = parts.iter().any(|(a, d)| (*a..=a + d).contains(&uid));
                let hits = ranges.iter().filter(|r| (r.first..=r.last).contains(&uid)).count();
                prop_assert_eq!(hits, usize::from(expected));
            }
        }
    }
}
