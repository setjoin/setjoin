//! RFC 7162 preflight for one SELECT or EXAMINE binding. Serialize lifecycle
//! observations and admission with dispatch. Pass the original set tokens,
//! before normalization, and complete committed history for the same folder.
//! On denial discard the entire delta. Never echo parameters or principals.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
use crate::expunge_vanished_plan::UidRange;
pub use crate::expunge_vanished_plan::{MAX_RANGES, MAX_ROWS};
use crate::notify_event_guard::Folder;
use crate::qresync_modseq_fence::{validate_sequence_set, Error as SetError};
use crate::qresync_plan::Checkpoint;
use crate::select_mailbox_acl_guard::Selection;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

/// The original selection epoch, independent of both the client cache and
/// the current server checkpoint. Membership UIDs are local to a tag.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub folder: Folder,
    pub generation: Generation,
    pub uid_validity: u32,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Applies independently to each set, including both sides of a match.
    pub max_ranges: usize,
    pub max_known_uids: usize,
    pub max_match_pairs: usize,
    pub max_vanished_uids: usize,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub cached: Checkpoint,
    pub known_uids: Option<&'a str>,
    /// (sequence numbers, UIDs), with possibly different span boundaries.
    pub sequence_match: Option<(&'a str, &'a str)>,
}

/// Trusted evidence. Supply effective rights after negative ACLs and the
/// current checkpoint even if the selection's original epoch has ended.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub current: Checkpoint,
    pub revoked: bool,
    pub grant: Grant<'a>,
    pub qresync_enabled: bool,
    pub policy: Policy,
    /// All vanished candidates in (cached, current], before filtering or
    /// deduplication. None means history is unavailable or truncated.
    pub vanished: Option<&'a [UidRange]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    Revoked,
    UidValidityChanged,
    InvalidUidValidity,
    InvalidModSeq,
    ModSeqRegression,
    InvalidTime,
    InvalidPolicy,
    InvalidSet,
    InvalidSequenceMatch,
    MissingHistory,
    VanishedWithoutAdvance,
    LimitExceeded,
    AllocationFailed,
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        let key = self.folder.key;
        if self.folder.tenant_id <= 0
            || key.user_id <= 0
            || key.mailbox_id <= 0
            || key.tag_id <= 0
            || self.generation == Generation(0)
        {
            return Err(Denial::AccessDenied);
        }
        if self.uid_validity == 0 {
            return Err(Denial::InvalidUidValidity);
        }
        Ok(())
    }

    fn require_direct_user(
        self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
    ) -> Result<(), Denial> {
        let key = self.folder.key;
        if user.domain_id() != Some(self.folder.tenant_id)
            || user.user().get() != key.user_id
            || user.generation() != self.generation
            || mailbox.actor() != user.user()
            || mailbox.mailbox().get() != key.mailbox_id
            || mailbox.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || mailbox.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || mailbox.agent_grant_id().is_some()
            || !mailbox.authority().can_read()
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    highest_modseq: u64,
    last_cached_modseq: u64,
    last_now: i64,
    terminal: Option<Denial>,
}

impl Guard {
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        selected: &Selection,
    ) -> Result<Self, Denial> {
        let checkpoint = selected.checkpoint();
        let binding = Binding {
            folder: selected.folder(),
            generation: user.generation(),
            uid_validity: checkpoint.uid_validity,
        };
        binding.validate()?;
        binding.require_direct_user(user, mailbox)?;
        validate_modseq(checkpoint.highest_modseq)?;
        Ok(Self {
            binding,
            highest_modseq: checkpoint.highest_modseq,
            last_cached_modseq: 0,
            last_now: 0,
            terminal: None,
        })
    }

    /// Observe trusted evidence even after loss of authority. A foreign
    /// binding can neither discover nor install the first terminal reason.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked || matches!(live.grant, Grant::Revoked) {
            Denial::Revoked
        } else if live.current.uid_validity != self.binding.uid_validity {
            Denial::UidValidityChanged
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Admit one complete delta. The first cached checkpoint may predate
    /// selection. Neither end of the sync window may subsequently regress.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(live, request, now, || {
            live.binding.require_direct_user(user, mailbox)
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        authorize()?;
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let Grant::Active(rights) = live.grant else {
            return Err(Denial::Revoked);
        };
        if !live.qresync_enabled
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
        {
            return Err(Denial::AccessDenied);
        }
        live.policy.validate()?;
        // Stale client input must never invalidate the server's selection.
        if request.cached.uid_validity != self.binding.uid_validity {
            return Err(Denial::InvalidUidValidity);
        }
        let since = request.cached.highest_modseq;
        let current = live.current.highest_modseq;
        validate_modseq(since)?;
        validate_modseq(current)?;
        if current < self.highest_modseq || current < since || since < self.last_cached_modseq {
            return Err(Denial::ModSeqRegression);
        }
        live.policy.check_params(request)?;
        let vanished = live.vanished.ok_or(Denial::MissingHistory)?;
        if !vanished.is_empty() {
            if current == since {
                return Err(Denial::VanishedWithoutAdvance);
            }
            live.policy.count(vanished, live.policy.max_vanished_uids)?;
        }
        self.highest_modseq = current;
        self.last_cached_modseq = since;
        self.last_now = now;
        Ok(())
    }
}

fn validate_modseq(value: u64) -> Result<(), Denial> {
    // Same signed bigint domain as the committed selection.
    if !(1..=i64::MAX as u64).contains(&value) {
        return Err(Denial::InvalidModSeq);
    }
    Ok(())
}

impl Policy {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_RANGES).contains(&self.max_ranges)
            || !(1..=MAX_ROWS).contains(&self.max_known_uids)
            || !(1..=MAX_ROWS).contains(&self.max_match_pairs)
            || !(1..=MAX_ROWS).contains(&self.max_vanished_uids)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn count(self, ranges: &[UidRange], limit: usize) -> Result<usize, Denial> {
        if ranges.len() > self.max_ranges {
            return Err(Denial::LimitExceeded);
        }
        let count = validate_sequence_set(ranges).map_err(|error| match error {
            SetError::LimitExceeded => Denial::LimitExceeded,
            _ => Denial::InvalidSet,
        })?;
        if count > limit {
            return Err(Denial::LimitExceeded);
        }
        Ok(count)
    }

    fn check_params(self, request: Request<'_>) -> Result<(), Denial> {
        let (seqs, uids) = request.sequence_match.unzip();
        let sets = [request.known_uids, seqs, uids];
        let mut remaining = MAX_LINE;
        for set in sets.into_iter().flatten() {
            remaining = remaining
                .checked_sub(set.len())
                .ok_or(Denial::LimitExceeded)?;
        }

        // Reuse compressed storage. Never enumerate even a single UID span.
        let mut spans = Vec::new();
        let mut parse = |set: &str, limit| {
            spans.clear();
            for part in set.split(',') {
                // Every span must represent at least one distinct value.
                if spans.len() >= self.max_ranges || spans.len() >= limit {
                    return Err(Denial::LimitExceeded);
                }
                let range = match part.split_once(':') {
                    Some((first, last)) => UidRange {
                        first: number(first)?,
                        last: number(last)?,
                    },
                    None => {
                        let n = number(part)?;
                        UidRange { first: n, last: n }
                    }
                };
                spans.try_reserve(1).map_err(|_| Denial::AllocationFailed)?;
                spans.push(range);
            }
            self.count(&spans, limit)
        };
        if let Some(known) = request.known_uids {
            parse(known, self.max_known_uids)?;
        }
        if let Some((seqs, uids)) = request.sequence_match {
            if parse(seqs, self.max_match_pairs)? != parse(uids, self.max_match_pairs)? {
                return Err(Denial::InvalidSequenceMatch);
            }
        }
        Ok(())
    }
}

fn number(token: &str) -> Result<u32, Denial> {
    if token.len() > 10 || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Denial::InvalidSet);
    }
    token.parse().map_err(|_| Denial::InvalidSet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use Denial::*;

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
    const POLICY: Policy = Policy {
        max_ranges: 2,
        max_known_uids: 5,
        max_match_pairs: 3,
        max_vanished_uids: 4,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        current: checkpoint(9),
        revoked: false,
        grant: Grant::Active(&[Permission::Lookup, Permission::Read]),
        qresync_enabled: true,
        policy: POLICY,
        vanished: Some(&[]),
    };
    const REQUEST: Request<'static> = Request {
        cached: checkpoint(7),
        known_uids: None,
        sequence_match: None,
    };

    const fn checkpoint(highest_modseq: u64) -> Checkpoint {
        Checkpoint {
            uid_validity: BINDING.uid_validity,
            highest_modseq,
        }
    }

    fn guard() -> Guard {
        Guard {
            binding: BINDING,
            highest_modseq: 8,
            last_cached_modseq: 0,
            last_now: 0,
            terminal: None,
        }
    }

    fn check(live: Snapshot<'_>, request: Request<'_>) -> Result<(), Denial> {
        guard().admit(live, request, 0, || Ok(()))
    }

    #[test]
    fn binding_precedes_both_installing_and_reading_terminal_evidence() {
        let folder = |folder| Binding { folder, ..BINDING };
        let key = |key| folder(Folder { key, ..FOLDER });
        for bad in [
            folder(Folder {
                tenant_id: 0,
                ..FOLDER
            }),
            key(FolderKey { user_id: -1, ..KEY }),
            key(FolderKey {
                mailbox_id: 0,
                ..KEY
            }),
            key(FolderKey { tag_id: 0, ..KEY }),
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(bad.validate(), Err(AccessDenied));
        }
        assert_eq!(
            Binding {
                uid_validity: 0,
                ..BINDING
            }
            .validate(),
            Err(InvalidUidValidity)
        );
        for binding in [
            folder(Folder {
                tenant_id: 9,
                ..FOLDER
            }),
            key(FolderKey { user_id: 9, ..KEY }),
            key(FolderKey {
                mailbox_id: 9,
                ..KEY
            }),
            key(FolderKey { tag_id: 9, ..KEY }),
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
            Binding {
                uid_validity: 9,
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.observe(foreign), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Ok(()));
            assert_eq!(
                g.observe(Snapshot {
                    revoked: true,
                    ..LIVE
                }),
                Err(Revoked)
            );
            assert_eq!(g.admit(foreign, REQUEST, -1, || Ok(())), Err(AccessDenied));
            assert_eq!(g.observe(LIVE), Err(Revoked));
        }
    }

    #[test]
    fn first_terminal_reason_survives_lost_authority_bad_clock_and_bad_policy() {
        let invalid = Snapshot {
            policy: Policy {
                max_ranges: usize::MAX,
                ..POLICY
            },
            qresync_enabled: false,
            current: checkpoint(0),
            vanished: None,
            ..LIVE
        };
        let revoked = Snapshot {
            revoked: true,
            ..invalid
        };
        let changed = |uid_validity| Snapshot {
            current: Checkpoint {
                uid_validity,
                ..invalid.current
            },
            ..invalid
        };
        for (live, reason) in [
            (revoked, Revoked),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..invalid
                },
                Revoked,
            ),
            (changed(0), UidValidityChanged),
            (changed(5), UidValidityChanged),
            (changed(7), UidValidityChanged),
        ] {
            let mut g = guard();
            let mut authorized = false;
            let result = g.admit(live, REQUEST, -1, || {
                authorized = true;
                Err(AccessDenied)
            });
            assert_eq!(result, Err(reason));
            assert!(!authorized);
            assert_eq!(g.observe(revoked), Err(reason));
            assert_eq!(g.observe(changed(7)), Err(reason));
            assert_eq!(
                g.admit(LIVE, REQUEST, -1, || Err(AccessDenied)),
                Err(reason)
            );
            assert_eq!(g.admit(LIVE, REQUEST, 1, || Ok(())), Err(reason));
        }
    }

    #[test]
    fn direct_authority_negotiation_and_effective_grants_are_required() {
        let mut g = guard();
        assert_eq!(
            g.admit(LIVE, REQUEST, 99, || Err(AccessDenied)),
            Err(AccessDenied)
        );
        for live in [
            Snapshot {
                qresync_enabled: false,
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Lookup]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Read]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Permission::Read; 12]),
                ..LIVE
            },
        ] {
            assert_eq!(g.admit(live, REQUEST, 99, || Ok(())), Err(AccessDenied));
        }
        assert_eq!(g.admit(LIVE, REQUEST, 0, || Ok(())), Ok(()));
    }

    #[test]
    fn client_epoch_errors_do_not_latch_and_only_complete_deltas_advance_watermarks() {
        // A client may start from a checkpoint older than the selection.
        let mut g = guard();
        for uid_validity in [0, 5, 7] {
            let cached = Checkpoint {
                uid_validity,
                ..REQUEST.cached
            };
            assert_eq!(
                g.admit(LIVE, Request { cached, ..REQUEST }, 99, || Ok(())),
                Err(InvalidUidValidity)
            );
        }
        let snapshot = |n| Snapshot {
            current: checkpoint(n),
            ..LIVE
        };
        for bad in [0, u64::MAX] {
            let request = Request {
                cached: checkpoint(bad),
                ..REQUEST
            };
            assert_eq!(g.admit(LIVE, request, 99, || Ok(())), Err(InvalidModSeq));
            assert_eq!(
                g.admit(snapshot(bad), REQUEST, 99, || Ok(())),
                Err(InvalidModSeq)
            );
        }
        let future = Request {
            cached: checkpoint(10),
            ..REQUEST
        };
        assert_eq!(g.admit(LIVE, future, 99, || Ok(())), Err(ModSeqRegression));
        assert_eq!(
            g.admit(snapshot(7), REQUEST, 1, || Ok(())),
            Err(ModSeqRegression)
        );
        assert_eq!(g.admit(LIVE, REQUEST, -1, || Ok(())), Err(InvalidTime));
        assert_eq!(g.admit(LIVE, REQUEST, 5, || Ok(())), Ok(()));
        let older = Request {
            cached: checkpoint(6),
            ..REQUEST
        };
        assert_eq!(g.admit(LIVE, older, 6, || Ok(())), Err(ModSeqRegression));
        assert_eq!(
            g.admit(snapshot(8), REQUEST, 6, || Ok(())),
            Err(ModSeqRegression)
        );
        assert_eq!(
            g.admit(snapshot(10), REQUEST, 4, || Ok(())),
            Err(InvalidTime)
        );
        let missing = Snapshot {
            vanished: None,
            ..snapshot(10)
        };
        assert_eq!(
            g.admit(missing, REQUEST, 99, || Ok(())),
            Err(MissingHistory)
        );
        assert_eq!(g.admit(LIVE, REQUEST, 5, || Ok(())), Ok(()));
        let end = snapshot(i64::MAX as u64);
        assert_eq!(g.admit(end, REQUEST, i64::MAX, || Ok(())), Ok(()));
        assert_eq!(g.admit(end, REQUEST, i64::MAX, || Ok(())), Ok(()));
    }

    #[test]
    fn invalid_policy_never_clamps_or_poisons_time_or_modseq() {
        let mut g = guard();
        for value in [0, MAX_ROWS + 1, usize::MAX] {
            for policy in [
                Policy {
                    max_ranges: value,
                    ..POLICY
                },
                Policy {
                    max_known_uids: value,
                    ..POLICY
                },
                Policy {
                    max_match_pairs: value,
                    ..POLICY
                },
                Policy {
                    max_vanished_uids: value,
                    ..POLICY
                },
                Policy {
                    max_ranges: MAX_RANGES + 1,
                    ..POLICY
                },
            ] {
                let live = Snapshot {
                    policy,
                    current: checkpoint(100),
                    ..LIVE
                };
                assert_eq!(
                    g.admit(live, REQUEST, i64::MAX, || Ok(())),
                    Err(InvalidPolicy)
                );
            }
        }
        assert_eq!(g.admit(LIVE, REQUEST, 0, || Ok(())), Ok(()));
    }

    #[test]
    fn match_counts_values_not_spans_and_caps_both_sides_independently() {
        let request = Request {
            known_uids: Some("1:4,4294967295"),
            sequence_match: Some(("1:3", "1:2,4294967295")),
            ..REQUEST
        };
        assert_eq!(check(LIVE, request), Ok(()));
        for (seqs, uids, reason) in [
            ("1:2", "1:3", InvalidSequenceMatch),
            ("1:3", "1,2", InvalidSequenceMatch),
            ("1:4", "1:3", LimitExceeded),
            ("1:3", "1:4", LimitExceeded),
            ("1,2,3", "1:3", LimitExceeded),
            ("1:3", "1,2,3", LimitExceeded),
        ] {
            let req = Request {
                sequence_match: Some((seqs, uids)),
                ..REQUEST
            };
            assert_eq!(check(LIVE, req), Err(reason));
        }
        for known in ["1:5,7", "1,2,3", "1:4294967295"] {
            let req = Request {
                known_uids: Some(known),
                ..REQUEST
            };
            assert_eq!(check(LIVE, req), Err(LimitExceeded));
        }
        let large = "1".repeat(MAX_LINE);
        let req = Request {
            known_uids: Some(&large),
            ..request
        };
        assert_eq!(check(LIVE, req), Err(LimitExceeded));
    }

    #[test]
    fn hard_ceilings_are_inclusive_even_at_the_last_uid() {
        let policy = Policy {
            max_ranges: MAX_RANGES,
            max_known_uids: MAX_ROWS,
            max_match_pairs: MAX_ROWS,
            max_vanished_uids: MAX_ROWS,
        };
        let first = u32::MAX - (MAX_ROWS as u32 - 1);
        let vanished = [UidRange {
            first,
            last: u32::MAX,
        }];
        let live = Snapshot {
            policy,
            vanished: Some(&vanished),
            ..LIVE
        };
        let seqs = format!("1:{MAX_ROWS}");
        let uids = format!("{first}:{}", u32::MAX);
        let request = Request {
            known_uids: Some(&uids),
            sequence_match: Some((&seqs, &uids)),
            ..REQUEST
        };
        assert_eq!(check(live, request), Ok(()));
        let mut spans = (1..=MAX_RANGES)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let known = |set: &str| {
            check(
                live,
                Request {
                    known_uids: Some(set),
                    ..REQUEST
                },
            )
        };
        assert_eq!(known(&spans), Ok(()));
        spans.push_str(",4294967295");
        assert_eq!(known(&spans), Err(LimitExceeded));
    }

    #[test]
    fn all_client_sets_reject_ambiguity_and_return_only_fixed_diagnostics() {
        for bad in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            "1:*",
            "1:",
            "1:2:3",
            "1,",
            ",1",
            "4294967296",
            "3:1",
            "1,1",
            "1:2,2:3",
            "4,1:3",
            "1:4,2",
            "1 2",
            "1\r\n",
            "1\u{c}",
            "1\u{115f}",
            "1\u{fe0f}",
            "1\u{e0100}",
            "1\u{202e}",
            "private",
        ] {
            for req in [
                Request {
                    known_uids: Some(bad),
                    ..REQUEST
                },
                Request {
                    sequence_match: Some((bad, "1")),
                    ..REQUEST
                },
                Request {
                    sequence_match: Some(("1", bad)),
                    ..REQUEST
                },
            ] {
                assert_eq!(format!("{:?}", check(LIVE, req)), "Err(InvalidSet)");
            }
        }
    }

    #[test]
    fn vanished_is_bounded_before_filtering_and_bad_tails_are_atomic() {
        let span = |first, last| UidRange { first, last };
        let good = [span(1, 3), span(u32::MAX, u32::MAX)];
        let live = Snapshot {
            vanished: Some(&good),
            ..LIVE
        };
        assert_eq!(check(live, REQUEST), Ok(()));
        let unchanged = Request {
            cached: LIVE.current,
            ..REQUEST
        };
        assert_eq!(check(LIVE, unchanged), Ok(()));
        assert_eq!(check(live, unchanged), Err(VanishedWithoutAdvance));
        let mut g = guard();
        for (bad, reason) in [
            (&[span(0, 1)][..], InvalidSet),
            (&[span(3, 1)], InvalidSet),
            (&[span(1, 2), span(2, 3)], InvalidSet),
            (&[span(3, 4), span(1, 2)], InvalidSet),
            (&[span(1, 1), span(3, 3), span(5, 5)], LimitExceeded),
            (&[span(1, 4), span(7, 7)], LimitExceeded),
            (&[span(1, u32::MAX)], LimitExceeded),
        ] {
            let snapshot = Snapshot {
                current: checkpoint(10),
                vanished: Some(bad),
                ..LIVE
            };
            let request = Request {
                known_uids: Some("1"),
                ..REQUEST
            };
            assert_eq!(g.admit(snapshot, request, 99, || Ok(())), Err(reason));
        }
        assert_eq!(g.admit(live, REQUEST, 0, || Ok(())), Ok(()));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x7162_0000_0000_0068),
            ..ProptestConfig::default()
        })]

        #[test]
        fn splitting_a_span_preserves_width_but_costs_an_extra_range(
            split in 1u32..1024, tail in 1u32..1024,
        ) {
            let last = split + tail;
            let set = format!("1:{split},{}:{last}", split + 1);
            let whole = format!("1:{last}");
            let request = Request {
                known_uids: Some(&set),
                sequence_match: Some((&whole, &set)),
                ..REQUEST
            };
            let count = last as usize;
            let policy = Policy { max_known_uids: count, max_match_pairs: count, ..POLICY };
            prop_assert_eq!(check(Snapshot { policy, ..LIVE }, request), Ok(()));
            for lower in [
                Policy { max_ranges: 1, ..policy },
                Policy { max_known_uids: count - 1, ..policy },
                Policy { max_match_pairs: count - 1, ..policy },
            ] {
                prop_assert_eq!(check(Snapshot { policy: lower, ..LIVE }, request), Err(LimitExceeded));
            }
        }
    }
}
