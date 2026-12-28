//! Offline threat gate for one pending PST item (#1569) or PdfSet input (#1533).
//! The trusted reader must enforce these limits during decoding, bind results to
//! the same immutable input, and report incomplete or ambiguous scans as
//! unscannable. Only Allow clears this check. Authorization, PDF admission,
//! quarantine storage and delivery remain separate.
//!
//! For PST, load the original BadItemLimit and reconciled count from the trusted
//! checkpoint. Commit the corrupt key and proposed count together against that
//! head, including the first excess item. Never submit a settled key again.
#![forbid(unsafe_code)]

use crate::archive_bomb_guard::MAX_COMPRESSION_RATIO;
use crate::pdf_js_action_guard::MAX_STREAMS;

// Match the PST batch adapter and PdfSet P01 without a reverse dependency.
pub const MAX_PST_ITEM_BYTES: u64 = 50 << 20;
pub const MAX_PDF_BYTES: u64 = 64 << 20;
pub const MAX_EXPANDED_BYTES: u64 = 64 << 20;
pub const MAX_TIMEOUT_MS: i64 = 30_000;

/// Defaults allow 8,192 parts, 64 MiB total decoded output and 100 expanded
/// bytes per encoded byte of each part. The 30-second deadline is exclusive.
/// Server policy may tighten these ceilings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_parts: usize,
    pub max_expanded_bytes: u64,
    pub max_expansion_ratio: u64,
    pub timeout_ms: i64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_parts: MAX_STREAMS,
            max_expanded_bytes: MAX_EXPANDED_BYTES,
            max_expansion_ratio: MAX_COMPRESSION_RATIO,
            timeout_ms: MAX_TIMEOUT_MS,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CorruptBudget {
    pub bad_item_limit: u32,
    pub quarantined_corrupt: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    PstImport(CorruptBudget),
    PdfSet,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// Actual bytes covered by a successful, complete scanner pass.
    Clean {
        scanned_bytes: u64,
    },
    Malicious,
    TimedOut,
    /// Includes encrypted, unsupported, missing and partial results.
    Unscannable,
    /// Confirmed structural corruption, never an inference from scanner failure.
    Corrupt,
}

/// One attachment or stream in the independently enumerated source inventory.
/// Encoded spans must be disjoint. Charge all nested output to its parent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Part {
    pub ordinal: usize,
    pub encoded_bytes: u64,
    pub expanded_bytes: u64,
    pub verdict: Verdict,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item<'a> {
    /// Independently measured size of the PST item or PDF, including framing.
    pub source_bytes: u64,
    /// Positive Unix milliseconds in UTC, sampled before decoding the first part.
    pub started_at_utc_ms: i64,
    /// Count before filtering. Require exactly one report per zero-based ordinal.
    pub expected_parts: usize,
    pub parts: &'a [Part],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    InvalidLimits,
    InvalidTime,
    InvalidSize,
    IncompleteInventory,
    PartLimit,
    ExpandedLimit,
    RatioLimit,
    Malicious,
    TimedOut,
    Unscannable,
    Corrupt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Disposition {
    Allow,
    /// Withhold the entire item. Never skip a PST key or spend its allowance here.
    Quarantine(Reason),
    /// Quarantine this PST key. Only the next pending key may proceed.
    QuarantineAndContinue(CorruptBudget),
    /// Record this first excess corrupt key and halt the job.
    QuarantineAndStop(CorruptBudget),
    /// The checkpoint already exceeded BadItemLimit. Do not advance it.
    Stopped,
}

/// Evaluate once per item using trusted Unix milliseconds in UTC. The entire
/// inventory shares one deadline. Replaying the same checkpoint is side-effect free.
pub fn inspect(source: Source, limits: Limits, item: Item<'_>, now_utc_ms: i64) -> Disposition {
    let max_source_bytes = match source {
        Source::PstImport(budget) => {
            if budget.quarantined_corrupt > u64::from(budget.bad_item_limit) {
                return Disposition::Stopped;
            }
            MAX_PST_ITEM_BYTES
        }
        Source::PdfSet => MAX_PDF_BYTES,
    };
    match check(limits, item, max_source_bytes, now_utc_ms) {
        Ok(()) => return Disposition::Allow,
        Err(Reason::Corrupt) => {}
        Err(reason) => return Disposition::Quarantine(reason),
    }
    let Source::PstImport(mut budget) = source else {
        return Disposition::Quarantine(Reason::Corrupt);
    };
    // The checkpoint check above bounds this count by u32::MAX.
    budget.quarantined_corrupt += 1;
    if budget.quarantined_corrupt > u64::from(budget.bad_item_limit) {
        Disposition::QuarantineAndStop(budget)
    } else {
        Disposition::QuarantineAndContinue(budget)
    }
}

fn check(
    limits: Limits,
    item: Item<'_>,
    max_source_bytes: u64,
    now_utc_ms: i64,
) -> Result<(), Reason> {
    if !(1..=MAX_STREAMS).contains(&limits.max_parts)
        || !(1..=MAX_EXPANDED_BYTES).contains(&limits.max_expanded_bytes)
        || !(1..=MAX_COMPRESSION_RATIO).contains(&limits.max_expansion_ratio)
        || !(1..=MAX_TIMEOUT_MS).contains(&limits.timeout_ms)
    {
        return Err(Reason::InvalidLimits);
    }
    if item.started_at_utc_ms <= 0 || now_utc_ms < item.started_at_utc_ms {
        return Err(Reason::InvalidTime);
    }
    let deadline = item
        .started_at_utc_ms
        .checked_add(limits.timeout_ms)
        .ok_or(Reason::InvalidTime)?;
    if now_utc_ms >= deadline {
        return Err(Reason::TimedOut);
    }
    if !(1..=max_source_bytes).contains(&item.source_bytes) {
        return Err(Reason::InvalidSize);
    }
    if item.parts.is_empty() || item.parts.len() != item.expected_parts {
        return Err(Reason::IncompleteInventory);
    }
    if item.expected_parts > limits.max_parts {
        return Err(Reason::PartLimit);
    }

    let mut encoded_left = item.source_bytes;
    let mut expanded_left = limits.max_expanded_bytes;
    let mut corrupt = false;
    for (ordinal, part) in item.parts.iter().enumerate() {
        if part.ordinal != ordinal {
            return Err(Reason::IncompleteInventory);
        }
        match part.verdict {
            Verdict::Malicious => return Err(Reason::Malicious),
            Verdict::TimedOut => return Err(Reason::TimedOut),
            Verdict::Unscannable => return Err(Reason::Unscannable),
            Verdict::Clean { scanned_bytes } if scanned_bytes != part.expanded_bytes => {
                return Err(Reason::Unscannable);
            }
            Verdict::Clean { .. } => {}
            Verdict::Corrupt => corrupt = true,
        }
        if part.encoded_bytes == 0 || part.expanded_bytes == 0 {
            return Err(Reason::InvalidSize);
        }
        encoded_left = encoded_left
            .checked_sub(part.encoded_bytes)
            .ok_or(Reason::InvalidSize)?;
        expanded_left = expanded_left
            .checked_sub(part.expanded_bytes)
            .ok_or(Reason::ExpandedLimit)?;
        let ceiling = part
            .encoded_bytes
            .checked_mul(limits.max_expansion_ratio)
            .ok_or(Reason::RatioLimit)?;
        if part.expanded_bytes > ceiling {
            return Err(Reason::RatioLimit);
        }
    }
    // Charge once per item, only after ruling out other failures on every part.
    if corrupt {
        return Err(Reason::Corrupt);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Disposition::{Allow, Quarantine, QuarantineAndContinue, QuarantineAndStop, Stopped};
    use Source::{PdfSet, PstImport};

    const START: i64 = 1_800_000_000_000;
    const LIMITS: Limits = Limits {
        max_parts: 2,
        max_expanded_bytes: 40,
        max_expansion_ratio: 4,
        timeout_ms: 10,
    };
    const FIRST: Part = clean(0, 5, 20);
    const SECOND: Part = clean(1, 5, 20);
    const CORRUPT: Part = Part {
        verdict: Verdict::Corrupt,
        ..FIRST
    };

    const fn clean(ordinal: usize, encoded_bytes: u64, expanded_bytes: u64) -> Part {
        Part {
            ordinal,
            encoded_bytes,
            expanded_bytes,
            verdict: Verdict::Clean {
                scanned_bytes: expanded_bytes,
            },
        }
    }

    fn item(parts: &[Part]) -> Item<'_> {
        Item {
            source_bytes: 10,
            started_at_utc_ms: START,
            expected_parts: parts.len(),
            parts,
        }
    }

    #[test]
    fn clean_at_inclusive_caps_for_both_sources() {
        let input = item(&[FIRST, SECOND]);
        for source in [PstImport(CorruptBudget::default()), PdfSet] {
            for now in [START, START + 9] {
                assert_eq!(inspect(source, LIMITS, input, now), Allow);
            }
        }
    }

    #[test]
    fn enforce_source_limits_even_on_corrupt_items() {
        for (source, cap) in [
            (PstImport(CorruptBudget::default()), MAX_PST_ITEM_BYTES),
            (PdfSet, MAX_PDF_BYTES),
        ] {
            let at_cap = Item {
                source_bytes: cap,
                ..item(&[FIRST])
            };
            assert_eq!(inspect(source, LIMITS, at_cap, START), Allow);
            for source_bytes in [0, cap + 1, u64::MAX] {
                let invalid = Item {
                    source_bytes,
                    ..item(&[CORRUPT])
                };
                assert_eq!(
                    inspect(source, LIMITS, invalid, START),
                    Quarantine(Reason::InvalidSize)
                );
            }
        }
    }

    #[test]
    fn ratio_is_exact_per_part_and_expanded_bytes_are_shared() {
        // The aggregate ratio is below four, but the first part is over by one byte.
        let skewed = [clean(0, 3, 13), clean(1, 7, 7)];
        assert_eq!(
            inspect(PdfSet, LIMITS, item(&skewed), START),
            Quarantine(Reason::RatioLimit)
        );
        let limits = Limits {
            max_expanded_bytes: 39,
            ..LIMITS
        };
        assert_eq!(
            inspect(PdfSet, limits, item(&[FIRST, SECOND]), START),
            Quarantine(Reason::ExpandedLimit)
        );
        let over = [FIRST, clean(1, 6, 20)];
        assert_eq!(
            inspect(PdfSet, LIMITS, item(&over), START),
            Quarantine(Reason::InvalidSize)
        );
    }

    #[test]
    fn corrupt_pst_reports_cannot_bypass_expansion_limits() {
        let source = PstImport(CorruptBudget::default());
        let oversized = Part {
            expanded_bytes: 21,
            ..CORRUPT
        };
        assert_eq!(
            inspect(source, LIMITS, item(&[oversized]), START),
            Quarantine(Reason::RatioLimit)
        );
        let limits = Limits {
            max_expanded_bytes: 39,
            ..LIMITS
        };
        assert_eq!(
            inspect(source, limits, item(&[CORRUPT, SECOND]), START),
            Quarantine(Reason::ExpandedLimit)
        );
    }

    #[test]
    fn zero_and_extreme_part_sizes_never_pass() {
        for part in [clean(0, 0, 1), clean(0, 1, 0), clean(0, u64::MAX, 1)] {
            assert_eq!(
                inspect(PdfSet, LIMITS, item(&[part]), START),
                Quarantine(Reason::InvalidSize)
            );
        }
        let huge = clean(1, 1, u64::MAX);
        assert_eq!(
            inspect(PdfSet, LIMITS, item(&[FIRST, huge]), START),
            Quarantine(Reason::ExpandedLimit)
        );
    }

    #[test]
    fn require_complete_ordered_inventory_and_exact_scan_length() {
        for input in [
            item(&[]),
            Item {
                expected_parts: 2,
                ..item(&[FIRST])
            },
            Item {
                expected_parts: 1,
                ..item(&[FIRST, SECOND])
            },
            item(&[FIRST, FIRST]),
            item(&[SECOND, FIRST]),
        ] {
            assert_eq!(
                inspect(PdfSet, LIMITS, input, START),
                Quarantine(Reason::IncompleteInventory)
            );
        }
        let limits = Limits {
            max_parts: 1,
            ..LIMITS
        };
        assert_eq!(
            inspect(PdfSet, limits, item(&[FIRST, SECOND]), START),
            Quarantine(Reason::PartLimit)
        );
        for scanned_bytes in [0, 19, 21, u64::MAX] {
            let partial = Part {
                verdict: Verdict::Clean { scanned_bytes },
                ..FIRST
            };
            assert_eq!(
                inspect(PdfSet, LIMITS, item(&[partial]), START),
                Quarantine(Reason::Unscannable)
            );
        }
    }

    #[test]
    fn reject_disabled_or_overwide_limits() {
        for limits in [
            Limits {
                max_parts: 0,
                ..LIMITS
            },
            Limits {
                max_parts: MAX_STREAMS + 1,
                ..LIMITS
            },
            Limits {
                max_expanded_bytes: 0,
                ..LIMITS
            },
            Limits {
                max_expanded_bytes: MAX_EXPANDED_BYTES + 1,
                ..LIMITS
            },
            Limits {
                max_expansion_ratio: 0,
                ..LIMITS
            },
            Limits {
                max_expansion_ratio: MAX_COMPRESSION_RATIO + 1,
                ..LIMITS
            },
            Limits {
                timeout_ms: -1,
                ..LIMITS
            },
            Limits {
                timeout_ms: 0,
                ..LIMITS
            },
            Limits {
                timeout_ms: MAX_TIMEOUT_MS + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(
                inspect(PdfSet, limits, item(&[FIRST]), START),
                Quarantine(Reason::InvalidLimits)
            );
        }
    }

    #[test]
    fn exclusive_deadline_and_invalid_clock_fail_closed() {
        let source = PstImport(CorruptBudget::default());
        for now in [START + 10, START + 11] {
            for part in [FIRST, CORRUPT] {
                assert_eq!(
                    inspect(source, LIMITS, item(&[part]), now),
                    Quarantine(Reason::TimedOut)
                );
            }
        }
        for (started_at_utc_ms, now) in [(-1, 1), (0, 1), (START, START - 1), (i64::MAX, i64::MAX)]
        {
            let input = Item {
                started_at_utc_ms,
                ..item(&[FIRST])
            };
            assert_eq!(
                inspect(source, LIMITS, input, now),
                Quarantine(Reason::InvalidTime)
            );
        }
    }

    #[test]
    fn threats_and_scan_failures_never_spend_corrupt_allowance() {
        let budget = CorruptBudget {
            bad_item_limit: 10,
            quarantined_corrupt: 1,
        };
        for (verdict, reason) in [
            (Verdict::Malicious, Reason::Malicious),
            (Verdict::TimedOut, Reason::TimedOut),
            (Verdict::Unscannable, Reason::Unscannable),
            (Verdict::Clean { scanned_bytes: 19 }, Reason::Unscannable),
        ] {
            let failed = Part { verdict, ..SECOND };
            for source in [PstImport(budget), PdfSet] {
                for first in [FIRST, CORRUPT] {
                    assert_eq!(
                        inspect(source, LIMITS, item(&[first, failed]), START),
                        Quarantine(reason)
                    );
                }
            }
        }
        assert_eq!(
            inspect(PdfSet, LIMITS, item(&[CORRUPT]), START),
            Quarantine(Reason::Corrupt)
        );
    }

    #[test]
    fn count_once_per_pst_key_then_stop_on_first_excess_and_replay() {
        let initial = CorruptBudget {
            bad_item_limit: 1,
            quarantined_corrupt: 0,
        };
        let at_limit = CorruptBudget {
            quarantined_corrupt: 1,
            ..initial
        };
        let exceeded = CorruptBudget {
            quarantined_corrupt: 2,
            ..initial
        };
        let parts = [
            CORRUPT,
            Part {
                verdict: Verdict::Corrupt,
                ..SECOND
            },
        ];
        for _ in 0..2 {
            assert_eq!(
                inspect(PstImport(initial), LIMITS, item(&parts), START),
                QuarantineAndContinue(at_limit)
            );
            assert_eq!(
                inspect(PstImport(at_limit), LIMITS, item(&[FIRST]), START),
                Allow
            );
            assert_eq!(
                inspect(PstImport(at_limit), LIMITS, item(&parts), START),
                QuarantineAndStop(exceeded)
            );
            assert_eq!(
                inspect(PstImport(exceeded), LIMITS, item(&[FIRST]), START),
                Stopped
            );
            assert_eq!(
                inspect(PstImport(exceeded), LIMITS, item(&parts), START),
                Stopped
            );
        }
    }

    #[test]
    fn default_and_maximum_bad_item_limits_preserve_the_excess_count() {
        for bad_item_limit in [0, u32::MAX] {
            let at_limit = CorruptBudget {
                bad_item_limit,
                quarantined_corrupt: u64::from(bad_item_limit),
            };
            let exceeded = CorruptBudget {
                quarantined_corrupt: u64::from(bad_item_limit) + 1,
                ..at_limit
            };
            assert_eq!(
                inspect(
                    PstImport(at_limit),
                    Limits::default(),
                    item(&[CORRUPT]),
                    START
                ),
                QuarantineAndStop(exceeded)
            );
        }
        let invalid = CorruptBudget {
            bad_item_limit: u32::MAX,
            quarantined_corrupt: u64::MAX,
        };
        assert_eq!(
            inspect(PstImport(invalid), LIMITS, item(&[CORRUPT]), START),
            Stopped
        );
    }
}
