//! Single-mode WordSet comparison against Microsoft Word LTSC 2024 (#1535).
//!
//! The trusted collector binds all observations to the same complete fixture
//! corpus, builds and UTC capture window. It counts missing, extra and changed
//! results as mismatches. Incomplete runs must never be submitted as complete.
//! This allocation-free check consumes counts only. It cannot open a document,
//! execute macros, authenticate a capture or authorize engine graduation.

use crate::ltsc_2024_roundtrip::WORD_BUILD;
use crate::numbering_depth_cap::MAX_NODES;
use crate::style_inheritance_cap::MAX_EXPANDED_PROPERTY_BYTES;
use crate::styles_part_guard::{MAX_DEPTH, MAX_STYLES, MAX_XML_BYTES, MAX_XML_DEPTH};

/// Same sample bound and default freshness window as the offline #1535 runner.
pub const MAX_CHECKS: u32 = 4096;
pub const MAX_AGE_SECONDS: i64 = 24 * 60 * 60;
const MAX_LAYOUT_DIFF_PERCENT: u32 = 2;

/// Both engines are scored against the same ordered Word observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Comparison {
    pub checks: u32,
    pub baseline_mismatches: u32,
    pub candidate_mismatches: u32,
}

/// Peak usage across the corpus. XML limits apply per unpacked part and
/// style limits per stylesheet, including unused styles and shared ancestors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub xml_bytes: usize,
    pub xml_nodes: u32,
    pub xml_depth: usize,
    pub styles: usize,
    /// Longest reference path, counting both endpoints.
    pub style_depth: usize,
    pub expanded_property_bytes: usize,
}

/// Each field requires independent evidence, even on a perfect run.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    /// The crate's Word LTSC 2024 build family plus a numeric update revision.
    pub word_build: &'a str,
    /// Common capture time of the run, in UTC Unix seconds.
    pub captured_at_utc: i64,
    pub usage: Usage,
    /// Macros must be disabled throughout collection, with an observed zero
    /// execution count across all engines. Missing telemetry is unsafe.
    pub macros_disabled: bool,
    pub macro_executions: Option<u64>,
    pub page_counts: Comparison,
    /// Line and page break positions.
    pub pagination: Comparison,
    /// Row, column, cell and merge topology.
    pub table_structure: Comparison,
    /// Rendered cell boundaries.
    pub table_layout: Comparison,
    /// Style identities, inheritance and resolved properties.
    pub style_bindings: Comparison,
    /// Rendered font and spacing metrics.
    pub style_layout: Comparison,
    /// Ordered headings, levels, targets and displayed page numbers.
    pub toc: Comparison,
    /// Recipient bindings and all substituted values.
    pub mail_merge: Comparison,
    pub round_trip_xml: Comparison,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    PageCounts,
    Pagination,
    TableStructure,
    TableLayout,
    StyleBindings,
    StyleLayout,
    Toc,
    MailMerge,
    RoundTripXml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnsafeMacros,
    InvalidBuild,
    InvalidTime,
    StaleCapture,
    InvalidXmlUsage,
    InvalidStyleUsage,
    InvalidCounts(Metric),
    OutOfTolerance(Metric),
    Regression(Metric),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WordSet compatibility check failed ({self:?})")
    }
}

impl std::error::Error for Error {}

fn validate_usage(usage: Usage) -> Result<(), Error> {
    if !(1..=MAX_XML_BYTES).contains(&usage.xml_bytes)
        || !(1..=MAX_NODES).contains(&usage.xml_nodes)
        || !(1..=MAX_XML_DEPTH).contains(&usage.xml_depth)
        || usage.xml_depth > usage.xml_nodes as usize
        || usage.xml_nodes as usize > usage.xml_bytes
    {
        return Err(Error::InvalidXmlUsage);
    }
    if !(1..=MAX_STYLES).contains(&usage.styles)
        || !(1..=MAX_DEPTH).contains(&usage.style_depth)
        || usage.style_depth > usage.styles
        || usage.styles >= usage.xml_nodes as usize
        || usage.expanded_property_bytes > MAX_EXPANDED_PROPERTY_BYTES
    {
        return Err(Error::InvalidStyleUsage);
    }
    Ok(())
}

fn validate_comparison(metric: Metric, sample: Comparison) -> Result<(), Error> {
    if !(1..=MAX_CHECKS).contains(&sample.checks)
        || sample.baseline_mismatches > sample.checks
        || sample.candidate_mismatches > sample.checks
    {
        return Err(Error::InvalidCounts(metric));
    }
    let tolerance = match metric {
        Metric::Pagination | Metric::TableLayout | Metric::StyleLayout => MAX_LAYOUT_DIFF_PERCENT,
        Metric::PageCounts
        | Metric::TableStructure
        | Metric::StyleBindings
        | Metric::Toc
        | Metric::MailMerge
        | Metric::RoundTripXml => 0,
    };
    // MAX_CHECKS bounds both products. Never round a near miss up to 98%.
    if sample.candidate_mismatches * 100 > sample.checks * tolerance {
        return Err(Error::OutOfTolerance(metric));
    }
    if sample.candidate_mismatches > sample.baseline_mismatches {
        return Err(Error::Regression(metric));
    }
    Ok(())
}

/// Validate one complete run at the caller's explicit UTC Unix second.
/// Each layout dimension must independently reach 98% exact matches, so
/// larger samples cannot dilute a failure. All semantic checks are exact.
/// No dimension may regress relative to the baseline.
pub fn validate(evidence: &Evidence<'_>, now_utc: i64) -> Result<(), Error> {
    if !evidence.macros_disabled || evidence.macro_executions != Some(0) {
        return Err(Error::UnsafeMacros);
    }
    if evidence.word_build.len() > 128
        || !evidence
            .word_build
            .strip_prefix(WORD_BUILD)
            .and_then(|suffix| suffix.strip_prefix('.'))
            .is_some_and(|revision| {
                revision.bytes().all(|b| b.is_ascii_digit()) && revision.bytes().any(|b| b != b'0')
            })
    {
        return Err(Error::InvalidBuild);
    }
    let age = now_utc
        .checked_sub(evidence.captured_at_utc)
        .ok_or(Error::InvalidTime)?;
    if evidence.captured_at_utc <= 0 || age < 0 {
        return Err(Error::InvalidTime);
    }
    if age > MAX_AGE_SECONDS {
        return Err(Error::StaleCapture);
    }
    validate_usage(evidence.usage)?;
    for (metric, sample) in [
        (Metric::PageCounts, evidence.page_counts),
        (Metric::Pagination, evidence.pagination),
        (Metric::TableStructure, evidence.table_structure),
        (Metric::TableLayout, evidence.table_layout),
        (Metric::StyleBindings, evidence.style_bindings),
        (Metric::StyleLayout, evidence.style_layout),
        (Metric::Toc, evidence.toc),
        (Metric::MailMerge, evidence.mail_merge),
        (Metric::RoundTripXml, evidence.round_trip_xml),
    ] {
        validate_comparison(metric, sample)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const EXACT: Comparison = Comparison {
        checks: 100,
        baseline_mismatches: 0,
        candidate_mismatches: 0,
    };

    fn capture() -> Evidence<'static> {
        Evidence {
            word_build: concat!("16.0.17932", ".20114"),
            captured_at_utc: NOW,
            usage: Usage {
                xml_bytes: 8192,
                xml_nodes: 300,
                xml_depth: 10,
                styles: 20,
                style_depth: 3,
                expanded_property_bytes: 1024,
            },
            macros_disabled: true,
            macro_executions: Some(0),
            page_counts: EXACT,
            pagination: EXACT,
            table_structure: EXACT,
            table_layout: EXACT,
            style_bindings: EXACT,
            style_layout: EXACT,
            toc: EXACT,
            mail_merge: EXACT,
            round_trip_xml: EXACT,
        }
    }

    #[test]
    fn accepts_exact_and_improved_results_repeatedly() {
        let mut run = capture();
        assert_eq!(validate(&run, NOW), Ok(()));
        run.mail_merge.baseline_mismatches = 100;
        run.pagination = Comparison {
            checks: MAX_CHECKS,
            baseline_mismatches: 100,
            candidate_mismatches: 81,
        };
        assert_eq!(validate(&run, NOW), Ok(()));
        assert_eq!(validate(&run, NOW), Ok(()));
        run.pagination.candidate_mismatches = 82;
        assert_eq!(
            validate(&run, NOW),
            Err(Error::OutOfTolerance(Metric::Pagination))
        );
    }

    #[test]
    fn layout_threshold_is_inclusive_and_never_rounded_or_pooled() {
        let mut run = capture();
        let boundary = Comparison {
            checks: 50,
            baseline_mismatches: 1,
            candidate_mismatches: 1,
        };
        run.pagination = boundary;
        run.table_layout = boundary;
        run.style_layout = boundary;
        assert_eq!(validate(&run, NOW), Ok(()));

        run.pagination.checks = 49;
        assert_eq!(
            validate(&run, NOW),
            Err(Error::OutOfTolerance(Metric::Pagination))
        );
        run.pagination = EXACT;
        run.table_layout.checks = 49;
        assert_eq!(
            validate(&run, NOW),
            Err(Error::OutOfTolerance(Metric::TableLayout))
        );
        run.table_layout = EXACT;
        run.style_layout.checks = 49;
        assert_eq!(
            validate(&run, NOW),
            Err(Error::OutOfTolerance(Metric::StyleLayout))
        );
    }

    #[test]
    fn improvement_elsewhere_cannot_offset_a_regression() {
        let mut run = capture();
        run.pagination.baseline_mismatches = 10;
        run.table_layout.candidate_mismatches = 1;
        assert_eq!(
            validate(&run, NOW),
            Err(Error::Regression(Metric::TableLayout))
        );
    }

    #[test]
    fn one_semantic_difference_fails_even_when_baseline_also_missed_it() {
        let miss = Comparison {
            checks: MAX_CHECKS,
            baseline_mismatches: 1,
            candidate_mismatches: 1,
        };
        let good = capture();
        for (metric, run) in [
            (
                Metric::PageCounts,
                Evidence {
                    page_counts: miss,
                    ..good
                },
            ),
            (
                Metric::TableStructure,
                Evidence {
                    table_structure: miss,
                    ..good
                },
            ),
            (
                Metric::StyleBindings,
                Evidence {
                    style_bindings: miss,
                    ..good
                },
            ),
            (Metric::Toc, Evidence { toc: miss, ..good }),
            (
                Metric::MailMerge,
                Evidence {
                    mail_merge: miss,
                    ..good
                },
            ),
            (
                Metric::RoundTripXml,
                Evidence {
                    round_trip_xml: miss,
                    ..good
                },
            ),
        ] {
            assert_eq!(validate(&run, NOW), Err(Error::OutOfTolerance(metric)));
        }
    }

    #[test]
    fn rejects_empty_oversized_and_impossible_samples_before_arithmetic() {
        let mut run = capture();
        for (checks, baseline_mismatches, candidate_mismatches) in [
            (0, 0, 0),
            (MAX_CHECKS + 1, 0, 0),
            (u32::MAX, u32::MAX, u32::MAX),
            (1, 2, 0),
            (1, 1, u32::MAX),
        ] {
            run.toc = Comparison {
                checks,
                baseline_mismatches,
                candidate_mismatches,
            };
            assert_eq!(validate(&run, NOW), Err(Error::InvalidCounts(Metric::Toc)));
        }
    }

    #[test]
    fn only_pinned_word_family_with_numeric_update_is_accepted() {
        let mut run = capture();
        for build in ["", "Word", "16.0", WORD_BUILD, "16.0.17933"] {
            run.word_build = build;
            assert_eq!(validate(&run, NOW), Err(Error::InvalidBuild));
        }
        for suffix in [".", ".0", ".+1", ".2a", ".3.1", ".4 ", ".５", "0.1"] {
            let build = format!("{WORD_BUILD}{suffix}");
            let run = Evidence {
                word_build: &build,
                ..capture()
            };
            assert_eq!(validate(&run, NOW), Err(Error::InvalidBuild));
        }
        let build = format!("{WORD_BUILD}.{}", "1".repeat(128));
        let run = Evidence {
            word_build: &build,
            ..capture()
        };
        assert_eq!(validate(&run, NOW), Err(Error::InvalidBuild));
    }

    #[test]
    fn explicit_clock_rejects_future_stale_and_invalid_captures() {
        let mut run = capture();
        assert_eq!(validate(&run, NOW + MAX_AGE_SECONDS), Ok(()));
        assert_eq!(
            validate(&run, NOW + MAX_AGE_SECONDS + 1),
            Err(Error::StaleCapture)
        );
        assert_eq!(validate(&run, NOW - 1), Err(Error::InvalidTime));
        assert_eq!(validate(&run, i64::MIN), Err(Error::InvalidTime));
        for time in [i64::MIN, -1, 0, i64::MAX] {
            run.captured_at_utc = time;
            assert_eq!(validate(&run, NOW), Err(Error::InvalidTime));
        }
    }

    #[test]
    fn macro_telemetry_is_mandatory_and_checked_before_fidelity() {
        let mut run = capture();
        run.macros_disabled = false;
        assert_eq!(validate(&run, NOW), Err(Error::UnsafeMacros));
        run.macros_disabled = true;
        run.page_counts.checks = 0;
        for executions in [None, Some(1), Some(u64::MAX)] {
            run.macro_executions = executions;
            assert_eq!(validate(&run, NOW), Err(Error::UnsafeMacros));
        }
    }

    #[test]
    fn independent_xml_and_style_budgets_are_inclusive() {
        let mut run = capture();
        let limit = Usage {
            xml_bytes: MAX_XML_BYTES,
            xml_nodes: MAX_NODES,
            xml_depth: MAX_XML_DEPTH,
            styles: MAX_STYLES,
            style_depth: MAX_DEPTH,
            expanded_property_bytes: MAX_EXPANDED_PROPERTY_BYTES,
        };
        run.usage = limit;
        assert_eq!(validate(&run, NOW), Ok(()));
        for usage in [
            Usage {
                xml_bytes: MAX_XML_BYTES + 1,
                ..limit
            },
            Usage {
                xml_nodes: MAX_NODES + 1,
                ..limit
            },
            Usage {
                xml_depth: MAX_XML_DEPTH + 1,
                ..limit
            },
        ] {
            run.usage = usage;
            assert_eq!(validate(&run, NOW), Err(Error::InvalidXmlUsage));
        }
        for usage in [
            Usage {
                styles: MAX_STYLES + 1,
                ..limit
            },
            Usage {
                style_depth: MAX_DEPTH + 1,
                ..limit
            },
            Usage {
                expanded_property_bytes: MAX_EXPANDED_PROPERTY_BYTES + 1,
                ..limit
            },
        ] {
            run.usage = usage;
            assert_eq!(validate(&run, NOW), Err(Error::InvalidStyleUsage));
        }
    }

    #[test]
    fn missing_or_contradictory_resource_counts_fail_closed() {
        let mut run = capture();
        let good = run.usage;
        for usage in [
            Usage {
                xml_bytes: 0,
                ..good
            },
            Usage {
                xml_nodes: 0,
                ..good
            },
            Usage {
                xml_depth: 0,
                ..good
            },
            Usage {
                xml_nodes: 5,
                ..good
            },
            Usage {
                xml_bytes: 100,
                ..good
            },
        ] {
            run.usage = usage;
            assert_eq!(validate(&run, NOW), Err(Error::InvalidXmlUsage));
        }
        for usage in [
            Usage { styles: 0, ..good },
            Usage {
                style_depth: 0,
                ..good
            },
            Usage { styles: 2, ..good },
            Usage {
                styles: 300,
                ..good
            },
        ] {
            run.usage = usage;
            assert_eq!(validate(&run, NOW), Err(Error::InvalidStyleUsage));
        }
    }
}
