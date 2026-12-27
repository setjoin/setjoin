//! Single-mode MS Compatibility qualification (#1535). These recommendations
//! never activate an engine or establish ARCH-048's longitudinal graduation gate.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfficeApp {
    WordSet,
    SlideSet,
    GridSet,
}

pub const GRADIENT: [OfficeApp; 3] = [OfficeApp::WordSet, OfficeApp::SlideSet, OfficeApp::GridSet];

impl OfficeApp {
    pub const fn engine_id(self) -> &'static str {
        match self {
            Self::WordSet => "wordcraft",
            Self::SlideSet => "deckcraft",
            Self::GridSet => "gridcraft",
        }
    }

    pub const fn required_dimensions(self) -> &'static [FixtureDimension] {
        use FixtureDimension::*;
        match self {
            Self::WordSet => &[
                LayoutPagination,
                FontMetrics,
                TrackChanges,
                RoundTripXmlLossless,
            ],
            Self::SlideSet => &[
                LayoutPagination,
                FontMetrics,
                SlideTransitions,
                RoundTripXmlLossless,
            ],
            Self::GridSet => &[
                LayoutPagination,
                FontMetrics,
                FormulaValues,
                PivotCharts,
                RoundTripXmlLossless,
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FixtureDimension {
    LayoutPagination,
    FontMetrics,
    TrackChanges,
    FormulaValues,
    PivotCharts,
    SlideTransitions,
    RoundTripXmlLossless,
}

/// The collector hashes the input document independently for each run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FixtureKey<'a> {
    pub dimension: FixtureDimension,
    pub fixture_sha256: &'a str,
}

/// Ordered, canonical observations. Encode blank cells and empty XML values
/// explicitly so an absent measurement cannot compare equal to a blank.
#[derive(Debug, Clone, Copy)]
pub struct GoldenCapture<'a> {
    pub checks: &'a [&'a str],
    /// Formula values and lossless XML are always critical.
    pub critical: bool,
}

/// Independently supplied, complete reference corpus for this app.
#[derive(Debug, Clone)]
pub struct Office2024Ltsc<'a> {
    pub ltsc_build_id: &'a str,
    pub fixtures: BTreeMap<FixtureKey<'a>, GoldenCapture<'a>>,
}

#[derive(Debug, Clone)]
pub struct EngineRun<'a> {
    pub engine_commit_sha: &'a str,
    pub fixtures: BTreeMap<FixtureKey<'a>, &'a [&'a str]>,
}

#[derive(Debug, Clone)]
pub struct ModuleRun<'a> {
    pub app: OfficeApp,
    pub golden: Option<Office2024Ltsc<'a>>,
    pub baseline: EngineRun<'a>,
    pub candidate: EngineRun<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackDecision {
    KeepCurrent,
    PromoteCandidate,
    RollbackToBaseline,
    BlockedIncomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metrics {
    pub critical_failures: usize,
    pub untested_fixtures: usize,
    pub regressed_fixtures: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModuleReport {
    pub app: OfficeApp,
    pub decision: FallbackDecision,
    /// Unknown for invalid provenance, an incomplete corpus or a blocked predecessor.
    pub metrics: Option<Metrics>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidGradient;

/// Accept only nonempty prefixes of the gradient. A failed stage preserves
/// earlier recommendations and prevents qualification of its successors.
pub fn evaluate_gradient(runs: &[ModuleRun<'_>]) -> Result<Vec<ModuleReport>, InvalidGradient> {
    use FallbackDecision::*;

    if runs.is_empty() || runs.len() > GRADIENT.len() {
        return Err(InvalidGradient);
    }
    let mut reports = Vec::with_capacity(runs.len());
    let mut eligible = true;
    for (run, expected) in runs.iter().zip(GRADIENT) {
        if run.app != expected {
            return Err(InvalidGradient);
        }
        let metrics = if eligible { run.measure() } else { None };
        let decision = match metrics {
            None => BlockedIncomplete,
            Some(m) if m.untested_fixtures != 0 => BlockedIncomplete,
            Some(m) if m.critical_failures != 0 || m.regressed_fixtures != 0 => RollbackToBaseline,
            Some(_) if run.candidate.engine_commit_sha == run.baseline.engine_commit_sha => {
                KeepCurrent
            }
            Some(_) => PromoteCandidate,
        };
        eligible = matches!(decision, KeepCurrent | PromoteCandidate);
        reports.push(ModuleReport {
            app: run.app,
            decision,
            metrics,
        });
    }
    Ok(reports)
}

fn valid_digest(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && value.bytes().any(|b| b != b'0')
}

impl<'a> EngineRun<'a> {
    // Both runs use the same denominator. Compare exact counts without rounding.
    fn fidelity(&self, key: &FixtureKey<'a>, expected: &[&str]) -> Option<usize> {
        let actual = self.fixtures.get(key)?;
        if actual.len() != expected.len() || actual.iter().any(|value| value.trim().is_empty()) {
            return None;
        }
        Some(actual.iter().zip(expected).filter(|(a, b)| a == b).count())
    }
}

impl ModuleRun<'_> {
    fn measure(&self) -> Option<Metrics> {
        use FixtureDimension::*;

        let golden = self.golden.as_ref()?;
        if golden.ltsc_build_id.trim().is_empty()
            || golden.ltsc_build_id.trim() != golden.ltsc_build_id
            || self.app.required_dimensions().iter().any(|dimension| {
                !golden
                    .fixtures
                    .keys()
                    .any(|key| key.dimension == *dimension)
            })
        {
            return None;
        }
        for engine in [&self.baseline, &self.candidate] {
            if !valid_digest(engine.engine_commit_sha, 40)
                || engine
                    .fixtures
                    .keys()
                    .any(|key| !golden.fixtures.contains_key(key))
            {
                return None;
            }
        }

        let mut metrics = Metrics {
            critical_failures: 0,
            untested_fixtures: 0,
            regressed_fixtures: 0,
        };
        for (key, capture) in &golden.fixtures {
            if !valid_digest(key.fixture_sha256, 64) {
                return None;
            }
            let checks = capture.checks;
            if checks.is_empty() || checks.iter().any(|value| value.trim().is_empty()) {
                metrics.untested_fixtures += 1;
                continue;
            }
            let baseline = self.baseline.fidelity(key, checks);
            let candidate = self.candidate.fidelity(key, checks);
            let critical =
                capture.critical || matches!(key.dimension, FormulaValues | RoundTripXmlLossless);
            if critical && candidate.is_some_and(|score| score < checks.len()) {
                metrics.critical_failures += 1;
            }
            match (baseline, candidate) {
                (Some(before), Some(after)) => {
                    metrics.regressed_fixtures += usize::from(after < before)
                }
                _ => metrics.untested_fixtures += 1,
            }
        }
        Some(metrics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::craft_sidecar_catalog::{lookup, CraftAppTier};
    use FallbackDecision::*;
    use FixtureDimension::*;
    use OfficeApp::*;

    const BASE: &str = "0123456789abcdef0123456789abcdef01234567";
    const NEXT: &str = "abcdef0123456789abcdef0123456789abcdef01";
    const SHA: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const OTHER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const MATCH: &[&str] = &["42", "7"];
    const PARTIAL: &[&str] = &["42", "8"];
    const CLEAN: Metrics = Metrics {
        critical_failures: 0,
        untested_fixtures: 0,
        regressed_fixtures: 0,
    };

    fn key(dimension: FixtureDimension) -> FixtureKey<'static> {
        FixtureKey {
            dimension,
            fixture_sha256: SHA,
        }
    }

    fn run(app: OfficeApp) -> ModuleRun<'static> {
        let mut golden = Office2024Ltsc {
            ltsc_build_id: "16.0.17932.20114",
            fixtures: BTreeMap::new(),
        };
        let mut baseline = EngineRun {
            engine_commit_sha: BASE,
            fixtures: BTreeMap::new(),
        };
        for &dimension in app.required_dimensions() {
            golden.fixtures.insert(
                key(dimension),
                GoldenCapture {
                    checks: MATCH,
                    critical: false,
                },
            );
            baseline.fixtures.insert(key(dimension), MATCH);
        }
        let candidate = EngineRun {
            engine_commit_sha: NEXT,
            fixtures: baseline.fixtures.clone(),
        };
        ModuleRun {
            app,
            golden: Some(golden),
            baseline,
            candidate,
        }
    }

    #[test]
    fn promotes_improvements_and_ties_in_gradient_order() -> Result<(), InvalidGradient> {
        assert_eq!(GRADIENT, [WordSet, SlideSet, GridSet]);
        assert_eq!(
            GRADIENT.map(OfficeApp::engine_id),
            ["wordcraft", "deckcraft", "gridcraft"]
        );
        let mut runs = GRADIENT.map(run);
        runs[0].baseline.fixtures.insert(key(FontMetrics), PARTIAL);
        let reports = evaluate_gradient(&runs)?;
        assert_eq!(reports.len(), GRADIENT.len());
        for (report, app) in reports.iter().zip(GRADIENT) {
            assert_eq!(
                lookup(app.engine_id()).map(|entry| entry.tier),
                Some(CraftAppTier::CoreOfficeEngine)
            );
            assert_eq!(report.app, app);
            assert_eq!(report.decision, PromoteCandidate);
            assert_eq!(report.metrics, Some(CLEAN));
        }
        Ok(())
    }

    #[test]
    fn only_a_qualified_unchanged_commit_keeps_current() -> Result<(), InvalidGradient> {
        let mut word = run(WordSet);
        word.candidate.engine_commit_sha = BASE;
        assert_eq!(
            evaluate_gradient(std::slice::from_ref(&word))?[0].decision,
            KeepCurrent
        );
        word.candidate.fixtures.remove(&key(TrackChanges));
        assert_eq!(evaluate_gradient(&[word])?[0].decision, BlockedIncomplete);
        Ok(())
    }

    #[test]
    fn an_improvement_cannot_mask_a_regression_in_another_fixture() -> Result<(), InvalidGradient> {
        let mut runs = GRADIENT.map(run);
        runs[1].baseline.fixtures.insert(key(FontMetrics), PARTIAL);
        runs[1]
            .candidate
            .fixtures
            .insert(key(SlideTransitions), PARTIAL);
        let reports = evaluate_gradient(&runs)?;
        assert_eq!(reports[0].decision, PromoteCandidate);
        assert_eq!(reports[1].decision, RollbackToBaseline);
        assert_eq!(
            reports[1].metrics,
            Some(Metrics {
                regressed_fixtures: 1,
                ..CLEAN
            })
        );
        assert_eq!(reports[2].decision, BlockedIncomplete);
        assert_eq!(reports[2].metrics, None);
        Ok(())
    }

    #[test]
    fn missing_ltsc_blocks_the_remaining_gradient() -> Result<(), InvalidGradient> {
        let mut runs = GRADIENT.map(run);
        runs[0].golden = None;
        let reports = evaluate_gradient(&runs)?;
        assert_eq!(reports.len(), 3);
        assert!(reports
            .iter()
            .all(|r| r.decision == BlockedIncomplete && r.metrics.is_none()));
        Ok(())
    }

    #[test]
    fn dropping_a_required_dimension_from_every_run_still_blocks() -> Result<(), InvalidGradient> {
        for (index, dimension) in [(0, TrackChanges), (1, SlideTransitions), (2, PivotCharts)] {
            let mut runs = GRADIENT.map(run);
            let module = &mut runs[index];
            assert!(module
                .golden
                .as_mut()
                .and_then(|g| g.fixtures.remove(&key(dimension)))
                .is_some());
            module.baseline.fixtures.remove(&key(dimension));
            module.candidate.fixtures.remove(&key(dimension));
            assert_eq!(evaluate_gradient(&runs)?[index].decision, BlockedIncomplete);
        }
        Ok(())
    }

    #[test]
    fn missing_truncated_and_blank_checks_are_untested() -> Result<(), InvalidGradient> {
        let mut word = run(WordSet);
        word.baseline.fixtures.remove(&key(FontMetrics));
        word.candidate.fixtures.insert(key(TrackChanges), &["42"]);
        word.candidate
            .fixtures
            .insert(key(LayoutPagination), &["42", " "]);
        let report = evaluate_gradient(&[word])?[0];
        assert_eq!(report.decision, BlockedIncomplete);
        assert_eq!(
            report.metrics,
            Some(Metrics {
                untested_fixtures: 3,
                ..CLEAN
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_substituted_and_malformed_fixture_sha256() -> Result<(), InvalidGradient> {
        let mut word = run(WordSet);
        let original = key(FontMetrics);
        let substituted = FixtureKey {
            fixture_sha256: OTHER,
            ..original
        };
        word.candidate.fixtures.remove(&original);
        word.candidate.fixtures.insert(substituted, MATCH);
        assert_eq!(evaluate_gradient(&[word])?[0].decision, BlockedIncomplete);

        let mut word = run(WordSet);
        let malformed = FixtureKey {
            fixture_sha256: BASE,
            ..original
        };
        if let Some(golden) = &mut word.golden {
            golden.fixtures.insert(
                malformed,
                GoldenCapture {
                    checks: MATCH,
                    critical: false,
                },
            );
        }
        word.baseline.fixtures.insert(malformed, MATCH);
        word.candidate.fixtures.insert(malformed, MATCH);
        assert_eq!(evaluate_gradient(&[word])?[0].decision, BlockedIncomplete);
        Ok(())
    }

    #[test]
    fn every_fixture_in_a_dimension_needs_its_own_capture() -> Result<(), InvalidGradient> {
        let mut word = run(WordSet);
        let second = FixtureKey {
            fixture_sha256: OTHER,
            ..key(FontMetrics)
        };
        if let Some(golden) = &mut word.golden {
            golden.fixtures.insert(
                second,
                GoldenCapture {
                    checks: MATCH,
                    critical: true,
                },
            );
        }
        word.baseline.fixtures.insert(second, PARTIAL);
        let report = evaluate_gradient(std::slice::from_ref(&word))?[0];
        assert_eq!(report.decision, BlockedIncomplete);
        assert_eq!(report.metrics.map(|m| m.untested_fixtures), Some(1));
        word.candidate.fixtures.insert(second, PARTIAL);
        let report = evaluate_gradient(&[word])?[0];
        assert_eq!(report.decision, RollbackToBaseline);
        assert_eq!(report.metrics.map(|m| m.critical_failures), Some(1));
        Ok(())
    }

    #[test]
    fn requires_explicit_build_and_commit_provenance() -> Result<(), InvalidGradient> {
        for invalid in ["", " ", SHA, "0000000000000000000000000000000000000000"] {
            let mut word = run(WordSet);
            word.candidate.engine_commit_sha = invalid;
            assert_eq!(evaluate_gradient(&[word])?[0].decision, BlockedIncomplete);
        }
        let mut word = run(WordSet);
        word.baseline.engine_commit_sha = "";
        assert_eq!(evaluate_gradient(&[word])?[0].decision, BlockedIncomplete);
        let mut word = run(WordSet);
        if let Some(golden) = &mut word.golden {
            golden.ltsc_build_id = " ";
        }
        assert_eq!(evaluate_gradient(&[word])?[0].decision, BlockedIncomplete);
        Ok(())
    }

    #[test]
    fn formula_and_xml_mismatches_are_critical_even_on_a_tie() -> Result<(), InvalidGradient> {
        for dimension in [FormulaValues, RoundTripXmlLossless] {
            let mut runs = GRADIENT.map(run);
            runs[2].baseline.fixtures.insert(key(dimension), PARTIAL);
            runs[2].candidate.fixtures.insert(key(dimension), PARTIAL);
            let report = evaluate_gradient(&runs)?[2];
            assert_eq!(report.decision, RollbackToBaseline);
            assert_eq!(
                report.metrics,
                Some(Metrics {
                    critical_failures: 1,
                    ..CLEAN
                })
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_empty_skipped_reordered_repeated_and_extra_stages() {
        for apps in [
            vec![],
            vec![SlideSet],
            vec![WordSet, GridSet],
            vec![WordSet, GridSet, SlideSet],
            vec![WordSet, WordSet],
            vec![WordSet, SlideSet, GridSet, GridSet],
        ] {
            let runs: Vec<_> = apps.into_iter().map(run).collect();
            assert_eq!(evaluate_gradient(&runs), Err(InvalidGradient));
        }
    }
}
