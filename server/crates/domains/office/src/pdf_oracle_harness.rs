//! Offline PdfSet qualification (#1534). The caller captures each engine's
//! observations independently. This module never launches an engine or saves a PDF.
#![forbid(unsafe_code)]

use serde_json::{json, Value};

use crate::token_hash_bytes;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleEngine {
    Pdfcraft,
    Pdf24,
    StirlingPdf,
    AcrobatPro,
}

const ENGINES: [OracleEngine; 4] = [
    OracleEngine::Pdfcraft,
    OracleEngine::Pdf24,
    OracleEngine::StirlingPdf,
    OracleEngine::AcrobatPro,
];

#[derive(Clone, Copy)]
pub enum FixtureCategory<'a> {
    PageGeometry { tolerance_millipoints: u32 },
    TextExtraction,
    TrueRedaction { tokens: &'a [&'a [u8]] },
    SignedBytePreservation,
    FormFields,
    AnnotationRoundTrip,
    EncryptionEnvelope,
}

/// Dimensions use thousandths of a PDF point. Rotation must match exactly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageGeometry {
    pub width_millipoints: u32,
    pub height_millipoints: u32,
    pub rotation_degrees: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OracleOutput<'a> {
    PageGeometry(&'a [PageGeometry]),
    TextExtraction(&'a str),
    /// Supply both observations, including explicit empty results. A missing
    /// channel is inconclusive unless the other already proves a leak.
    TrueRedaction {
        extracted_text: Option<&'a str>,
        object_stream_bytes: Option<&'a [u8]>,
    },
    /// Canonically ordered field names and values.
    FormFields(&'a [(&'a str, &'a str)]),
    /// Canonical annotation records in page order after reopening.
    AnnotationRoundTrip(&'a [&'a str]),
    /// For both envelope probes, capture the actual plaintext after opening
    /// the outer envelope. The original fixture is the complete signed PDF.
    Envelope {
        encrypted: bool,
        inner_payload: &'a [u8],
    },
}

#[derive(Clone, Copy)]
pub struct OracleEntry<'a> {
    pub engine: OracleEngine,
    pub oracle_version: &'a str,
    /// Lowercase hex SHA-256 of the engine's input.
    pub fixture_sha256: &'a str,
    pub executed_at_unix: u64,
    /// Use None for an unrun engine or an unavailable observation.
    pub output: Option<OracleOutput<'a>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
    FailCriticalFauxRedaction,
    Incomplete,
}

fn leaks(output: OracleOutput<'_>, tokens: &[&[u8]]) -> bool {
    let channels = match output {
        OracleOutput::TrueRedaction {
            extracted_text,
            object_stream_bytes,
        } => [extracted_text.map(str::as_bytes), object_stream_bytes],
        // A text-only probe can prove a leak even though it cannot prove removal.
        OracleOutput::TextExtraction(text) => [Some(text.as_bytes()), None],
        _ => return false,
    };
    tokens.iter().any(|&token| {
        !token.is_empty()
            && channels
                .into_iter()
                .flatten()
                .any(|bytes| bytes.windows(token.len()).any(|window| window == token))
    })
}

fn geometry_matches(pages: &[PageGeometry], reference: OracleOutput<'_>, tolerance: u32) -> bool {
    let OracleOutput::PageGeometry(other) = reference else {
        return false;
    };
    pages.len() == other.len()
        && pages.iter().zip(other).all(|(a, b)| {
            a.width_millipoints.abs_diff(b.width_millipoints) <= tolerance
                && a.height_millipoints.abs_diff(b.height_millipoints) <= tolerance
                && a.rotation_degrees == b.rotation_degrees
        })
}

fn complete(category: FixtureCategory<'_>, output: OracleOutput<'_>) -> bool {
    match (category, output) {
        (FixtureCategory::PageGeometry { .. }, OracleOutput::PageGeometry(pages)) => {
            !pages.is_empty()
                && pages.iter().all(|page| {
                    page.width_millipoints > 0
                        && page.height_millipoints > 0
                        && matches!(page.rotation_degrees, 0 | 90 | 180 | 270)
                })
        }
        (FixtureCategory::TextExtraction, OracleOutput::TextExtraction(_))
        | (FixtureCategory::FormFields, OracleOutput::FormFields(_))
        | (FixtureCategory::AnnotationRoundTrip, OracleOutput::AnnotationRoundTrip(_))
        | (
            FixtureCategory::TrueRedaction { .. },
            OracleOutput::TrueRedaction {
                extracted_text: Some(_),
                object_stream_bytes: Some(_),
            },
        )
        | (
            FixtureCategory::SignedBytePreservation | FixtureCategory::EncryptionEnvelope,
            OracleOutput::Envelope { .. },
        ) => true,
        _ => false,
    }
}

/// Grade one fixture against all three references, independent of entry order.
/// A known leak overrides incomplete evidence. A pdfcraft leak takes precedence
/// over a reference failure, independent of which observation arrived first.
#[must_use]
pub fn evaluate(
    fixture: &[u8],
    category: FixtureCategory<'_>,
    entries: &[OracleEntry<'_>],
) -> Verdict {
    if let FixtureCategory::TrueRedaction { tokens } = category {
        let mut reference_leak = false;
        for entry in entries {
            if entry.output.is_some_and(|output| leaks(output, tokens)) {
                if entry.engine == OracleEngine::Pdfcraft {
                    return Verdict::FailCriticalFauxRedaction;
                }
                reference_leak = true;
            }
        }
        if reference_leak {
            return Verdict::Fail;
        }
        if tokens.is_empty() || tokens.iter().any(|token| token.is_empty()) {
            return Verdict::Incomplete;
        }
    }

    if fixture.is_empty()
        || entries.len() != ENGINES.len()
        || entries.iter().any(|entry| {
            entry.oracle_version.trim().is_empty()
                || entry.fixture_sha256.trim().is_empty()
                || entry.executed_at_unix == 0
        })
    {
        return Verdict::Incomplete;
    }
    let [Some(pdfcraft), Some(pdf24), Some(stirling), Some(acrobat)] = ENGINES.map(|engine| {
        entries
            .iter()
            .find(|entry| entry.engine == engine)
            .and_then(|entry| entry.output)
            .filter(|&output| complete(category, output))
    }) else {
        return Verdict::Incomplete;
    };
    let digest = token_hash_bytes(fixture);
    if entries.iter().any(|entry| entry.fixture_sha256 != digest) {
        return Verdict::Fail;
    }

    let references = [pdf24, stirling, acrobat];
    let passed = match category {
        FixtureCategory::PageGeometry {
            tolerance_millipoints,
        } => {
            let OracleOutput::PageGeometry(pages) = pdfcraft else {
                return Verdict::Incomplete;
            };
            references
                .into_iter()
                .all(|other| geometry_matches(pages, other, tolerance_millipoints))
        }
        // Every supplied channel was checked before requiring complete captures.
        FixtureCategory::TrueRedaction { .. } => true,
        FixtureCategory::SignedBytePreservation | FixtureCategory::EncryptionEnvelope => {
            [pdfcraft, pdf24, stirling, acrobat]
                .into_iter()
                .all(|output| {
                    let OracleOutput::Envelope {
                        encrypted,
                        inner_payload,
                    } = output
                    else {
                        return false;
                    };
                    encrypted
                        && token_hash_bytes(inner_payload) == digest
                        && inner_payload == fixture
                })
        }
        FixtureCategory::TextExtraction
        | FixtureCategory::FormFields
        | FixtureCategory::AnnotationRoundTrip => {
            references.into_iter().all(|output| output == pdfcraft)
        }
    };
    if passed {
        Verdict::Pass
    } else {
        Verdict::Fail
    }
}

/// One disjoint counter per fixture verdict. No captured content is exported.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scorecard {
    pub pass: u64,
    pub fail: u64,
    pub critical_fail: u64,
    pub incomplete: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScorecardOverflow;

impl Scorecard {
    pub fn record(&mut self, verdict: Verdict) -> Result<(), ScorecardOverflow> {
        let counter = match verdict {
            Verdict::Pass => &mut self.pass,
            Verdict::Fail => &mut self.fail,
            Verdict::FailCriticalFauxRedaction => &mut self.critical_fail,
            Verdict::Incomplete => &mut self.incomplete,
        };
        *counter = counter.checked_add(1).ok_or(ScorecardOverflow)?;
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "pass": self.pass,
            "fail": self.fail,
            "critical_fail": self.critical_fail,
            "incomplete": self.incomplete,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INPUT: &[u8] = b"%PDF-signed";
    const INPUT_SHA256: &str = "878c16e93410be0acef881624a20807d767af39bd4a6665a94c0a4ee6905a8d1";
    const REDACTION: FixtureCategory<'_> = FixtureCategory::TrueRedaction {
        tokens: &[b"first", b"private"],
    };
    const CLEAN: OracleOutput<'_> = OracleOutput::TrueRedaction {
        extracted_text: Some("public"),
        object_stream_bytes: Some(b"\xffpublic"),
    };
    const TEXT: OracleOutput<'_> = OracleOutput::TextExtraction("page one");

    fn runs(output: OracleOutput<'_>) -> [OracleEntry<'_>; 4] {
        ENGINES.map(|engine| OracleEntry {
            engine,
            oracle_version: "1.2.3",
            fixture_sha256: INPUT_SHA256,
            executed_at_unix: 1_800_000_000,
            output: Some(output),
        })
    }

    #[test]
    fn all_three_references_must_agree_with_pdfcraft_in_any_order() {
        for (category, output, changed) in [
            (
                FixtureCategory::TextExtraction,
                TEXT,
                OracleOutput::TextExtraction("page two"),
            ),
            (
                FixtureCategory::FormFields,
                OracleOutput::FormFields(&[("city", "Paris")]),
                OracleOutput::FormFields(&[("city", "Rome")]),
            ),
            (
                FixtureCategory::AnnotationRoundTrip,
                OracleOutput::AnnotationRoundTrip(&["1:note"]),
                OracleOutput::AnnotationRoundTrip(&[]),
            ),
        ] {
            let mut entries = runs(output);
            entries.reverse();
            assert_eq!(evaluate(INPUT, category, &entries), Verdict::Pass);
            for index in 0..entries.len() {
                let mut divergent = entries;
                divergent[index].output = Some(changed);
                assert_eq!(evaluate(INPUT, category, &divergent), Verdict::Fail);
            }
        }
    }

    #[test]
    fn pdfcraft_leak_in_either_channel_is_critical_even_with_clean_references() {
        let mut entries = runs(CLEAN);
        assert_eq!(evaluate(INPUT, REDACTION, &entries), Verdict::Pass);
        for output in [
            OracleOutput::TextExtraction("private"),
            OracleOutput::TrueRedaction {
                extracted_text: Some("public private text"),
                object_stream_bytes: Some(b""),
            },
            OracleOutput::TrueRedaction {
                extracted_text: Some(""),
                object_stream_bytes: Some(b"\xff\0private"),
            },
            OracleOutput::TrueRedaction {
                extracted_text: None,
                object_stream_bytes: Some(b"first"),
            },
        ] {
            entries[0].output = Some(output);
            for evidence in [&entries[..], &entries[..1]] {
                assert_eq!(
                    evaluate(INPUT, REDACTION, evidence),
                    Verdict::FailCriticalFauxRedaction
                );
            }
        }
    }

    #[test]
    fn a_leaking_reference_overrides_missing_evidence_but_never_a_pdfcraft_leak() {
        for index in 1..ENGINES.len() {
            for output in [
                OracleOutput::TrueRedaction {
                    extracted_text: Some("private text"),
                    object_stream_bytes: None,
                },
                OracleOutput::TrueRedaction {
                    extracted_text: None,
                    object_stream_bytes: Some(b"\xfffirst\0"),
                },
                OracleOutput::TextExtraction("private"),
            ] {
                let mut entries = runs(CLEAN);
                entries[index].output = Some(output);
                assert_eq!(evaluate(INPUT, REDACTION, &entries), Verdict::Fail);
                assert_eq!(evaluate(INPUT, REDACTION, &entries[index..]), Verdict::Fail);
                entries[0].output = Some(output);
                entries.reverse();
                assert_eq!(
                    evaluate(INPUT, REDACTION, &entries),
                    Verdict::FailCriticalFauxRedaction
                );
            }
        }

        let mut entries = runs(CLEAN);
        entries[1].output = Some(OracleOutput::TrueRedaction {
            extracted_text: None,
            object_stream_bytes: Some(b"public"),
        });
        assert_eq!(evaluate(INPUT, REDACTION, &entries), Verdict::Incomplete);
    }

    #[test]
    fn inconclusive_audit_cannot_pass_and_reference_leak_is_a_regular_failure() {
        let mut entries = runs(CLEAN);
        for tokens in [&[][..], &[b"".as_slice()][..]] {
            let category = FixtureCategory::TrueRedaction { tokens };
            assert_eq!(evaluate(INPUT, category, &entries), Verdict::Incomplete);
        }
        entries[0].output = Some(OracleOutput::TrueRedaction {
            extracted_text: Some("public"),
            object_stream_bytes: None,
        });
        assert_eq!(evaluate(INPUT, REDACTION, &entries), Verdict::Incomplete);
        entries[0].output = Some(CLEAN);
        entries[2].output = Some(OracleOutput::TrueRedaction {
            extracted_text: Some("first"),
            object_stream_bytes: Some(b""),
        });
        assert_eq!(evaluate(INPUT, REDACTION, &entries), Verdict::Fail);
    }

    #[test]
    fn signed_bytes_must_survive_wrapping_even_when_every_engine_agrees() {
        let intact = OracleOutput::Envelope {
            encrypted: true,
            inner_payload: INPUT,
        };
        for category in [
            FixtureCategory::SignedBytePreservation,
            FixtureCategory::EncryptionEnvelope,
        ] {
            let entries = runs(intact);
            assert_eq!(evaluate(INPUT, category, &entries), Verdict::Pass);
            for invalid in [
                OracleOutput::Envelope {
                    encrypted: true,
                    inner_payload: b"%PDF-signeD",
                },
                OracleOutput::Envelope {
                    encrypted: false,
                    inner_payload: INPUT,
                },
            ] {
                let mut mutated = entries;
                mutated[0].output = Some(invalid);
                assert_eq!(evaluate(INPUT, category, &mutated), Verdict::Fail);
                assert_eq!(evaluate(INPUT, category, &runs(invalid)), Verdict::Fail);
            }
        }
    }

    #[test]
    fn absent_duplicate_untested_or_unattributed_runs_are_incomplete() {
        let category = FixtureCategory::TextExtraction;
        let mut entries = runs(TEXT);
        assert_eq!(
            evaluate(INPUT, category, &entries[..3]),
            Verdict::Incomplete
        );
        assert_eq!(
            evaluate(INPUT, category, &entries[1..]),
            Verdict::Incomplete
        );
        let entry = entries[1];
        for missing in [
            OracleEntry {
                engine: OracleEngine::AcrobatPro,
                ..entry
            },
            OracleEntry {
                output: None,
                ..entry
            },
            OracleEntry {
                output: Some(CLEAN),
                ..entry
            },
            OracleEntry {
                oracle_version: "  ",
                ..entry
            },
            OracleEntry {
                fixture_sha256: "",
                ..entry
            },
            OracleEntry {
                executed_at_unix: 0,
                ..entry
            },
        ] {
            entries[1] = missing;
            assert_eq!(evaluate(INPUT, category, &entries), Verdict::Incomplete);
        }
    }

    #[test]
    fn provenance_is_bound_to_the_actual_fixture() {
        let mut entries = runs(TEXT);
        let category = FixtureCategory::TextExtraction;
        assert_eq!(evaluate(b"other PDF", category, &entries), Verdict::Fail);
        let wrong_digest = token_hash_bytes(b"other PDF");
        entries[3].fixture_sha256 = &wrong_digest;
        assert_eq!(evaluate(INPUT, category, &entries), Verdict::Fail);
    }

    #[test]
    fn geometry_tolerance_is_inclusive_per_dimension_and_page() {
        let category = FixtureCategory::PageGeometry {
            tolerance_millipoints: 10,
        };
        let page = PageGeometry {
            width_millipoints: 612_000,
            height_millipoints: 792_000,
            rotation_degrees: 0,
        };
        let pages = [page, page];
        for (second, expected) in [
            (
                PageGeometry {
                    width_millipoints: 611_990,
                    height_millipoints: 792_010,
                    ..page
                },
                Verdict::Pass,
            ),
            (
                PageGeometry {
                    width_millipoints: 612_011,
                    ..page
                },
                Verdict::Fail,
            ),
            (
                PageGeometry {
                    height_millipoints: 791_989,
                    ..page
                },
                Verdict::Fail,
            ),
            (
                PageGeometry {
                    rotation_degrees: 90,
                    ..page
                },
                Verdict::Fail,
            ),
        ] {
            let reference = [page, second];
            let mut entries = runs(OracleOutput::PageGeometry(&pages));
            entries[3].output = Some(OracleOutput::PageGeometry(&reference));
            assert_eq!(evaluate(INPUT, category, &entries), expected);
        }
        let mut entries = runs(OracleOutput::PageGeometry(&pages));
        entries[1].output = Some(OracleOutput::PageGeometry(&pages[..1]));
        assert_eq!(evaluate(INPUT, category, &entries), Verdict::Fail);
    }

    #[test]
    fn scorecard_counts_once_and_preserves_state_on_overflow() {
        let mut card = Scorecard::default();
        for verdict in [
            Verdict::Incomplete,
            Verdict::Fail,
            Verdict::Pass,
            Verdict::FailCriticalFauxRedaction,
            Verdict::Pass,
        ] {
            assert_eq!(card.record(verdict), Ok(()));
        }
        assert_eq!(
            card.to_json(),
            json!({"pass": 2, "fail": 1, "critical_fail": 1, "incomplete": 1})
        );
        card.critical_fail = u64::MAX;
        let before = card;
        assert_eq!(
            card.record(Verdict::FailCriticalFauxRedaction),
            Err(ScorecardOverflow)
        );
        assert_eq!(card, before);
    }
}
