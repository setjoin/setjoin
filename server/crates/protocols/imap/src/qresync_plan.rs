//! Pure RFC 7162 delta planning for one committed mailbox snapshot.
//! The caller supplies live messages in sequence order and, for QRESYNC,
//! complete expunge history since the checkpoint. Never pass a truncated
//! journal as an empty one. Request a full sync if history is unavailable.
#![forbid(unsafe_code)]

/// Match the listener's command byte limit. Known UID spans stay compressed,
/// even when they cover the entire UID space.
const MAX_SET_BYTES: usize = 65_536;
const MAX_RANGES: usize = 4_096;
const MAX_MATCH_PAIRS: u32 = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub uid_validity: u32,
    pub highest_modseq: u64,
}

/// A live message's last modification or an expunge's journal position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UidModSeq {
    pub uid: u32,
    pub modseq: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum SyncMode<'a> {
    Condstore,
    Qresync {
        expunged: &'a [UidModSeq],
        /// Optional RFC 3501 UID set without wildcards.
        known_uids: Option<&'a str>,
        /// Strictly ascending (sequence numbers, UIDs) of equal cardinality.
        sequence_match: Option<(&'a str, &'a str)>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fetch {
    /// One-based position in the full snapshot, before filtering.
    pub sequence: u32,
    pub uid: u32,
    pub modseq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plan {
    /// Discard the cached state. No UID or MODSEQ delta is safe to apply.
    FullResync,
    Delta {
        highest_modseq: u64,
        /// Untagged response without CRLF, to be sent before the FETCHes.
        vanished_earlier: Option<String>,
        changed: Vec<Fetch>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidUidValidity,
    InvalidModSeq,
    InvalidUid,
    InconsistentSnapshot,
    InvalidSet,
    InvalidSequenceMatch,
    LimitExceeded,
}

/// Select changes in (cached, current] without incrementing either MODSEQ.
/// Both checkpoints and every row require positive MODSEQs. A UIDVALIDITY
/// change in either direction invalidates all cached UIDs, including hints.
pub fn plan_delta(
    cached: Checkpoint,
    current: Checkpoint,
    live: &[UidModSeq],
    mode: SyncMode<'_>,
) -> Result<Plan, PlanError> {
    if cached.uid_validity == 0 || current.uid_validity == 0 {
        return Err(PlanError::InvalidUidValidity);
    }
    if cached.uid_validity != current.uid_validity {
        return Ok(Plan::FullResync);
    }
    if cached.highest_modseq == 0 || current.highest_modseq == 0 {
        return Err(PlanError::InvalidModSeq);
    }
    if cached.highest_modseq > current.highest_modseq {
        return Ok(Plan::FullResync);
    }

    let (known, floor, expunged) = match mode {
        SyncMode::Condstore => (None, 0, &[] as &[UidModSeq]),
        SyncMode::Qresync {
            expunged,
            known_uids,
            sequence_match,
        } => {
            let known = known_uids.map(parse_known).transpose()?;
            let floor = match sequence_match {
                Some((seqs, uids)) => aligned_floor(seqs, uids, live)?,
                None => 0,
            };
            (known, floor, expunged)
        }
    };
    let in_delta = |row: &UidModSeq| {
        row.modseq > cached.highest_modseq
            && known.as_ref().is_none_or(|ranges| {
                let i = ranges.partition_point(|r| r.hi < row.uid);
                ranges.get(i).is_some_and(|r| r.lo <= row.uid)
            })
    };

    let mut changed = Vec::new();
    let mut previous = 0;
    for (index, row) in live.iter().enumerate() {
        row.validate(current.highest_modseq)?;
        if row.uid <= previous {
            return Err(PlanError::InconsistentSnapshot);
        }
        previous = row.uid;
        if in_delta(row) {
            let sequence = u32::try_from(index)
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or(PlanError::InconsistentSnapshot)?;
            changed.push(Fetch {
                sequence,
                uid: row.uid,
                modseq: row.modseq,
            });
        }
    }

    let mut vanished = Vec::new();
    for row in expunged {
        row.validate(current.highest_modseq)?;
        if live.binary_search_by_key(&row.uid, |msg| msg.uid).is_ok() {
            return Err(PlanError::InconsistentSnapshot);
        }
        if row.uid > floor && in_delta(row) {
            vanished.push(row.uid);
        }
    }
    let vanished_earlier = if vanished.is_empty() {
        None
    } else {
        Some(format!(
            "* VANISHED (EARLIER) {}",
            format_uid_set(&vanished)?
        ))
    };
    Ok(Plan::Delta {
        highest_modseq: current.highest_modseq,
        vanished_earlier,
        changed,
    })
}

impl UidModSeq {
    fn validate(self, highest: u64) -> Result<(), PlanError> {
        if self.uid == 0 {
            return Err(PlanError::InvalidUid);
        }
        if self.modseq == 0 || self.modseq > highest {
            return Err(PlanError::InvalidModSeq);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Range {
    lo: u32,
    hi: u32,
}

fn merge_ranges(ranges: &mut Vec<Range>) {
    ranges.sort_unstable();
    // dedup_by passes the later item first and retains the earlier one.
    ranges.dedup_by(|next, prev| {
        if next.lo <= prev.hi || prev.hi.checked_add(1) == Some(next.lo) {
            prev.hi = prev.hi.max(next.hi);
            true
        } else {
            false
        }
    });
}

/// Canonical RFC 3501 sequence-set, or an empty string for no UIDs.
pub fn format_uid_set(uids: &[u32]) -> Result<String, PlanError> {
    let mut ranges = Vec::new();
    for &uid in uids {
        if uid == 0 {
            return Err(PlanError::InvalidUid);
        }
        ranges.push(Range { lo: uid, hi: uid });
    }
    merge_ranges(&mut ranges);
    let mut out = String::new();
    for Range { lo, hi } in ranges {
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(&lo.to_string());
        if hi != lo {
            out.push(':');
            out.push_str(&hi.to_string());
        }
    }
    Ok(out)
}

fn number(token: &str) -> Result<u32, PlanError> {
    if token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PlanError::InvalidSet);
    }
    token.parse().map_err(|_| PlanError::InvalidSet)
}

fn parse_ranges(raw: &str) -> Result<Vec<Range>, PlanError> {
    if raw.len() > MAX_SET_BYTES {
        return Err(PlanError::LimitExceeded);
    }
    let mut ranges = Vec::new();
    for item in raw.split(',') {
        if ranges.len() >= MAX_RANGES {
            return Err(PlanError::LimitExceeded);
        }
        let (first, last) = item.split_once(':').unwrap_or((item, item));
        ranges.push(Range {
            lo: number(first)?,
            hi: number(last)?,
        });
    }
    Ok(ranges)
}

fn parse_known(raw: &str) -> Result<Vec<Range>, PlanError> {
    let mut ranges = parse_ranges(raw)?;
    for range in &mut ranges {
        if range.lo > range.hi {
            std::mem::swap(&mut range.lo, &mut range.hi);
        }
    }
    merge_ranges(&mut ranges);
    Ok(ranges)
}

fn parse_match(raw: &str) -> Result<(Vec<Range>, u32), PlanError> {
    let ranges = parse_ranges(raw)?;
    let mut count = 0u32;
    let mut previous = 0;
    for range in &ranges {
        if range.lo <= previous || range.hi < range.lo {
            return Err(PlanError::InvalidSequenceMatch);
        }
        let span = range
            .hi
            .checked_sub(range.lo)
            .and_then(|n| n.checked_add(1));
        count = span
            .and_then(|n| count.checked_add(n))
            .filter(|&n| n <= MAX_MATCH_PAIRS)
            .ok_or(PlanError::LimitExceeded)?;
        previous = range.hi;
    }
    Ok((ranges, count))
}

/// Only a matching prefix can rule out earlier expunges. A stale pair or
/// sequence past EXISTS stops the optimization without suppressing FETCHes.
fn aligned_floor(seqs: &str, uids: &str, live: &[UidModSeq]) -> Result<u32, PlanError> {
    let (sequences, seq_count) = parse_match(seqs)?;
    let (expected, uid_count) = parse_match(uids)?;
    if seq_count != uid_count {
        return Err(PlanError::InvalidSequenceMatch);
    }
    let values = |ranges: Vec<Range>| ranges.into_iter().flat_map(|r| r.lo..=r.hi);
    let mut floor = 0;
    for (seq, uid) in values(sequences).zip(values(expected)) {
        let index = seq.checked_sub(1).and_then(|n| usize::try_from(n).ok());
        if index.and_then(|i| live.get(i)).map(|msg| msg.uid) != Some(uid) {
            break;
        }
        floor = uid;
    }
    Ok(floor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(highest_modseq: u64) -> Checkpoint {
        Checkpoint {
            uid_validity: 42,
            highest_modseq,
        }
    }

    fn row(uid: u32, modseq: u64) -> UidModSeq {
        UidModSeq { uid, modseq }
    }

    #[test]
    fn changed_validity_or_regressed_modseq_discards_the_delta() {
        for uid_validity in [41, 43] {
            let current = Checkpoint {
                uid_validity,
                ..state(9)
            };
            let mode = SyncMode::Qresync {
                expunged: &[row(1, 8)],
                known_uids: Some("1:3"),
                sequence_match: None,
            };
            assert_eq!(
                plan_delta(state(5), current, &[row(2, 9)], mode),
                Ok(Plan::FullResync)
            );
        }
        assert_eq!(
            plan_delta(state(6), state(5), &[], SyncMode::Condstore),
            Ok(Plan::FullResync)
        );
    }

    #[test]
    fn checkpoints_must_be_positive() {
        for (bad, error) in [
            (
                Checkpoint {
                    uid_validity: 0,
                    ..state(1)
                },
                PlanError::InvalidUidValidity,
            ),
            (state(0), PlanError::InvalidModSeq),
        ] {
            for (cached, current) in [(bad, state(1)), (state(1), bad)] {
                assert_eq!(
                    plan_delta(cached, current, &[], SyncMode::Condstore),
                    Err(error)
                );
            }
        }
    }

    #[test]
    fn condstore_is_strictly_newer_even_at_the_u64_limit() {
        let live = [row(1, 1), row(4, u64::MAX - 1), row(9, u64::MAX)];
        let end = state(u64::MAX);
        assert_eq!(
            plan_delta(state(u64::MAX - 1), end, &live, SyncMode::Condstore),
            Ok(Plan::Delta {
                highest_modseq: u64::MAX,
                vanished_earlier: None,
                changed: vec![Fetch {
                    sequence: 3,
                    uid: 9,
                    modseq: u64::MAX
                }],
            })
        );
        assert_eq!(
            plan_delta(end, end, &live, SyncMode::Condstore),
            Ok(Plan::Delta {
                highest_modseq: u64::MAX,
                vanished_earlier: None,
                changed: vec![],
            })
        );
    }

    #[test]
    fn qresync_filters_both_streams_and_preserves_sequence_positions() {
        let live = [row(1, 7), row(2, 5), row(6, 7), row(10, 9)];
        let mode = SyncMode::Qresync {
            expunged: &[
                row(8, 7),
                row(4, 6),
                row(3, 7),
                row(4, 6),
                row(5, 5),
                row(9, 8),
            ],
            known_uids: Some("8,6:4,2:3,3:5"),
            sequence_match: None,
        };
        assert_eq!(
            plan_delta(state(5), state(9), &live, mode),
            Ok(Plan::Delta {
                highest_modseq: 9,
                vanished_earlier: Some("* VANISHED (EARLIER) 3:4,8".into()),
                changed: vec![Fetch {
                    sequence: 3,
                    uid: 6,
                    modseq: 7
                }],
            })
        );
    }

    #[test]
    fn only_matching_prefix_bounds_expunge_history() {
        let live = [row(2, 1), row(4, 8), row(7, 1), row(9, 1)];
        let mode = SyncMode::Qresync {
            expunged: &[row(1, 7), row(3, 7), row(5, 7), row(8, 7)],
            known_uids: None,
            sequence_match: Some(("1:4", "2,4,6,9")),
        };
        assert_eq!(
            plan_delta(state(5), state(8), &live, mode),
            Ok(Plan::Delta {
                highest_modseq: 8,
                vanished_earlier: Some("* VANISHED (EARLIER) 5,8".into()),
                changed: vec![Fetch {
                    sequence: 2,
                    uid: 4,
                    modseq: 8
                }],
            })
        );
        assert_eq!(aligned_floor("1:2", "1,4", &live), Ok(0));
        assert_eq!(aligned_floor("1,5", "2,10", &live), Ok(2));
    }

    #[test]
    fn no_empty_vanished_response_for_an_aligned_mailbox() {
        let mode = SyncMode::Qresync {
            expunged: &[row(1, 3)],
            known_uids: Some("1:4294967295"),
            sequence_match: Some(("1", "4294967295")),
        };
        assert_eq!(
            plan_delta(state(2), state(3), &[row(u32::MAX, 1)], mode),
            Ok(Plan::Delta {
                highest_modseq: 3,
                vanished_earlier: None,
                changed: vec![]
            })
        );
    }

    #[test]
    fn invalid_rows_cannot_produce_a_partial_delta() {
        for (bad, error) in [
            (row(0, 2), PlanError::InvalidUid),
            (row(3, 0), PlanError::InvalidModSeq),
            (row(3, 4), PlanError::InvalidModSeq),
            (row(2, 3), PlanError::InconsistentSnapshot),
        ] {
            assert_eq!(
                plan_delta(state(1), state(3), &[row(2, 3), bad], SyncMode::Condstore),
                Err(error)
            );
            let mode = SyncMode::Qresync {
                expunged: &[row(1, 2), bad],
                known_uids: Some("1:2"),
                sequence_match: None,
            };
            assert_eq!(
                plan_delta(state(1), state(3), &[row(2, 3)], mode),
                Err(error)
            );
        }
    }

    #[test]
    fn compression_handles_repetitions_gaps_and_maximum_uid() {
        assert_eq!(format_uid_set(&[]), Ok(String::new()));
        assert_eq!(format_uid_set(&[1, 0]), Err(PlanError::InvalidUid));
        assert_eq!(
            format_uid_set(&[u32::MAX, 4, 1, 4, 2, u32::MAX - 1, u32::MAX]),
            Ok("1:2,4,4294967294:4294967295".into())
        );
        assert_eq!(
            parse_known("4294967295:1,3:4,4294967295"),
            Ok(vec![Range {
                lo: 1,
                hi: u32::MAX
            }])
        );
    }

    #[test]
    fn reject_malformed_sets_and_nonascending_or_unpaired_matches() {
        for raw in [
            "",
            "0",
            "01",
            "*",
            "1:*",
            "1,",
            "1::2",
            "1:0",
            "+1",
            " 2",
            "4294967296",
        ] {
            assert_eq!(parse_known(raw), Err(PlanError::InvalidSet), "{raw:?}");
            assert_eq!(parse_match(raw), Err(PlanError::InvalidSet), "{raw:?}");
        }
        for (seqs, uids) in [
            ("1:3", "2:3"),
            ("1,1", "2,3"),
            ("2:1", "3:4"),
            ("1:3", "2:3,3"),
        ] {
            assert_eq!(
                aligned_floor(seqs, uids, &[]),
                Err(PlanError::InvalidSequenceMatch)
            );
        }
    }

    #[test]
    fn bound_work_before_walking_any_match_pairs() {
        let too_long = "1".repeat(MAX_SET_BYTES + 1);
        let too_many = "1,".repeat(MAX_RANGES) + "1";
        for raw in [&too_long, &too_many] {
            assert_eq!(parse_known(raw), Err(PlanError::LimitExceeded));
            assert_eq!(parse_match(raw), Err(PlanError::LimitExceeded));
        }
        assert_eq!(parse_match("1:65536,65537"), Err(PlanError::LimitExceeded));
        assert_eq!(parse_match("1:4294967295"), Err(PlanError::LimitExceeded));
        assert_eq!(aligned_floor("1:65536", "1:65536", &[]), Ok(0));
    }
}
