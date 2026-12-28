//! Preflight for recaps citing migrated recordings (#1194, #1197).
//!
//! The host supplies both domain guards under one stable snapshot. Keep it
//! through delivery and repeat the entire check on retry. This sidecar owns
//! neither domain's authority and never receives transcript or recording bytes.

use std::collections::BTreeMap;

/// Same bound as the agent's recap fence, counting source kinds separately.
pub const MAX_RECAP_SOURCES: usize = 256;

/// Authenticated viewer and current meeting membership generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RecapScope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub viewer_id: i64,
    pub generation: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Source {
    Recording,
    Transcript,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Citation {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub recording_id: i64,
    pub source: Source,
    /// Logical version preserved by the split migration.
    pub revision: i64,
}

/// Independently authenticated commitment from before the copy.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ManifestPin {
    pub tenant_id: i64,
    pub recording_id: i64,
    pub expected_sha256: [u8; 32],
}

/// Project these facts from the verified inventory. Migration can preserve
/// active holds, but delivery requires every applicable hold to be clear.
pub struct VerifiedSplit {
    /// Bind this to the verified grant's scope and authenticated digest.
    pub pin: ManifestPin,
    pub recording_version: i64,
    pub transcript_version: i64,
    pub holds_clear: bool,
}

/// Do not disclose which source, grant or inventory was unavailable.
#[derive(Debug, Eq, PartialEq)]
pub struct Denied;

struct RequiredVersions {
    pin: ManifestPin,
    recording: Option<i64>,
    transcript: Option<i64>,
}

/// Check a complete recap and exactly one split manifest per cited recording.
///
/// Bind `authorize_recap` to `recap_ocr_fence::authorize_recap` with live
/// membership and source grants. Pass the original citations and UTC Unix
/// seconds unchanged. Bind `verify_split_migration_manifest` to the recording
/// domain's `split_migration_manifest_guard::verify_split_migration_manifest`
/// with the live migration grant, independently measured inventories and the
/// supplied digest. The migration actor and generation are independent of the
/// viewer. Map missing, ambiguous or failed lookups to [Denied]. Only use
/// this check when citation revisions identify the manifest's logical versions.
pub fn authorize_migrated_recap(
    scope: RecapScope,
    citations: &[Citation],
    pins: &[ManifestPin],
    now_utc_secs: i64,
    authorize_recap: impl FnOnce(RecapScope, &[Citation], i64) -> Result<(), Denied>,
    mut verify_split_migration_manifest: impl FnMut(ManifestPin) -> Result<VerifiedSplit, Denied>,
) -> Result<(), Denied> {
    if scope.tenant_id <= 0
        || scope.meeting_id <= 0
        || scope.viewer_id <= 0
        || scope.generation <= 0
        || now_utc_secs <= 0
        || !(1..=MAX_RECAP_SOURCES).contains(&citations.len())
        || !(1..=citations.len()).contains(&pins.len())
    {
        return Err(Denied);
    }

    let mut required = BTreeMap::new();
    for &pin in pins {
        let versions = RequiredVersions {
            pin,
            recording: None,
            transcript: None,
        };
        if pin.tenant_id != scope.tenant_id
            || pin.recording_id <= 0
            || pin.expected_sha256 == [0; 32]
            || required.insert(pin.recording_id, versions).is_some()
        {
            return Err(Denied);
        }
    }
    for citation in citations {
        if citation.tenant_id != scope.tenant_id
            || citation.meeting_id != scope.meeting_id
            || citation.revision <= 0
        {
            return Err(Denied);
        }
        let versions = required.get_mut(&citation.recording_id).ok_or(Denied)?;
        let slot = match citation.source {
            Source::Recording => &mut versions.recording,
            Source::Transcript => &mut versions.transcript,
        };
        if slot.replace(citation.revision).is_some() {
            return Err(Denied);
        }
    }
    if required
        .values()
        .any(|v| v.recording.is_none() && v.transcript.is_none())
    {
        return Err(Denied);
    }

    authorize_recap(scope, citations, now_utc_secs)?;
    for versions in required.into_values() {
        let split = verify_split_migration_manifest(versions.pin)?;
        if split.pin != versions.pin
            || !split.holds_clear
            || split.recording_version <= 0
            || split.transcript_version <= 0
            || versions
                .recording
                .is_some_and(|v| v != split.recording_version)
            || versions
                .transcript
                .is_some_and(|v| v != split.transcript_version)
        {
            return Err(Denied);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: RecapScope = RecapScope {
        tenant_id: 1,
        meeting_id: 2,
        viewer_id: 3,
        generation: 4,
    };
    const PIN: ManifestPin = ManifestPin {
        tenant_id: SCOPE.tenant_id,
        recording_id: 5,
        expected_sha256: [6; 32],
    };
    const OTHER: ManifestPin = ManifestPin {
        recording_id: 7,
        expected_sha256: [8; 32],
        ..PIN
    };
    const RECORDING: Citation = Citation {
        tenant_id: SCOPE.tenant_id,
        meeting_id: SCOPE.meeting_id,
        recording_id: PIN.recording_id,
        source: Source::Recording,
        revision: 11,
    };
    const TRANSCRIPT: Citation = Citation {
        source: Source::Transcript,
        revision: 12,
        ..RECORDING
    };
    const SECOND: Citation = Citation {
        recording_id: OTHER.recording_id,
        ..TRANSCRIPT
    };

    fn split(pin: ManifestPin) -> VerifiedSplit {
        VerifiedSplit {
            pin,
            recording_version: RECORDING.revision,
            transcript_version: TRANSCRIPT.revision,
            holds_clear: true,
        }
    }

    #[test]
    fn authorizes_original_list_then_checks_each_recording_once() {
        let citations = [SECOND, TRANSCRIPT, RECORDING];
        let mut authorized = false;
        let mut verified = Vec::new();
        let result = authorize_migrated_recap(
            SCOPE,
            &citations,
            &[OTHER, PIN],
            101,
            |scope, sources, now| {
                assert!(scope == SCOPE && sources == citations);
                assert_eq!(now, 101);
                authorized = true;
                Ok(())
            },
            |pin| {
                verified.push(pin);
                Ok(split(pin))
            },
        );
        assert_eq!(result, Ok(()));
        assert!(authorized);
        assert!(verified == [PIN, OTHER]);
    }

    #[test]
    fn retry_rechecks_the_live_grant_before_any_inventory_lookup() {
        for (now, revoked, allowed) in [
            (99, false, false),
            (100, false, true),
            (199, false, true),
            (199, true, false),
            (200, false, false),
            (i64::MAX, false, false),
        ] {
            let mut looked_up = false;
            let result = authorize_migrated_recap(
                SCOPE,
                &[TRANSCRIPT],
                &[PIN],
                now,
                |_, _, time| {
                    if !revoked && (100..200).contains(&time) {
                        Ok(())
                    } else {
                        Err(Denied)
                    }
                },
                |pin| {
                    looked_up = true;
                    Ok(split(pin))
                },
            );
            assert_eq!(result.is_ok(), allowed);
            assert_eq!(looked_up, allowed);
        }
    }

    #[test]
    fn a_late_manifest_failure_denies_the_entire_recap() {
        let mut attempts = Vec::new();
        let result = authorize_migrated_recap(
            SCOPE,
            &[RECORDING, SECOND],
            &[PIN, OTHER],
            100,
            |_, _, _| Ok(()),
            |pin| {
                attempts.push(pin);
                if pin == PIN {
                    Ok(split(pin))
                } else {
                    Err(Denied)
                }
            },
        );
        assert_eq!(result, Err(Denied));
        assert!(attempts == [PIN, OTHER]);
    }

    #[test]
    fn wrong_inventory_hold_or_version_cannot_satisfy_a_citation() {
        let check = |citation, inventory| {
            let mut inventory = Some(inventory);
            authorize_migrated_recap(
                SCOPE,
                &[citation],
                &[PIN],
                100,
                |_, _, _| Ok(()),
                |_| inventory.take().ok_or(Denied),
            )
        };
        for citation in [RECORDING, TRANSCRIPT] {
            assert_eq!(check(citation, split(PIN)), Ok(()));
            for wrong in [
                OTHER,
                ManifestPin {
                    tenant_id: 9,
                    ..PIN
                },
                ManifestPin {
                    expected_sha256: [9; 32],
                    ..PIN
                },
            ] {
                assert_eq!(check(citation, split(wrong)), Err(Denied));
            }
            for invalid in [
                VerifiedSplit {
                    holds_clear: false,
                    ..split(PIN)
                },
                VerifiedSplit {
                    recording_version: 0,
                    ..split(PIN)
                },
                VerifiedSplit {
                    transcript_version: -1,
                    ..split(PIN)
                },
                VerifiedSplit {
                    recording_version: TRANSCRIPT.revision,
                    transcript_version: RECORDING.revision,
                    ..split(PIN)
                },
            ] {
                assert_eq!(check(citation, invalid), Err(Denied));
            }
        }
    }

    fn malformed(scope: RecapScope, citations: &[Citation], pins: &[ManifestPin], now: i64) {
        let mut called = false;
        let result = authorize_migrated_recap(
            scope,
            citations,
            pins,
            now,
            |_, _, _| {
                called = true;
                Ok(())
            },
            |pin| Ok(split(pin)),
        );
        assert_eq!(result, Err(Denied));
        assert!(!called);
    }

    #[test]
    fn rejects_nonpositive_values_and_cross_scope_evidence() {
        for bad in [i64::MIN, -1, 0] {
            for scope in [
                RecapScope {
                    tenant_id: bad,
                    ..SCOPE
                },
                RecapScope {
                    meeting_id: bad,
                    ..SCOPE
                },
                RecapScope {
                    viewer_id: bad,
                    ..SCOPE
                },
                RecapScope {
                    generation: bad,
                    ..SCOPE
                },
            ] {
                malformed(scope, &[RECORDING], &[PIN], 100);
            }
            malformed(SCOPE, &[RECORDING], &[PIN], bad);
            let pin = ManifestPin {
                recording_id: bad,
                ..PIN
            };
            let citation = Citation {
                recording_id: bad,
                ..RECORDING
            };
            malformed(SCOPE, &[citation], &[pin], 100);
            malformed(
                SCOPE,
                &[Citation {
                    revision: bad,
                    ..RECORDING
                }],
                &[PIN],
                100,
            );
        }
        for citation in [
            Citation {
                tenant_id: 9,
                ..RECORDING
            },
            Citation {
                meeting_id: 9,
                ..RECORDING
            },
            SECOND,
        ] {
            malformed(SCOPE, &[citation], &[PIN], 100);
        }
        for pin in [
            ManifestPin {
                tenant_id: 9,
                ..PIN
            },
            ManifestPin {
                expected_sha256: [0; 32],
                ..PIN
            },
        ] {
            malformed(SCOPE, &[RECORDING], &[pin], 100);
        }
    }

    #[test]
    fn requires_exact_coverage_without_duplicates_or_conflicting_revisions() {
        malformed(SCOPE, &[], &[], 100);
        malformed(SCOPE, &[RECORDING], &[], 100);
        malformed(SCOPE, &[RECORDING, SECOND], &[PIN], 100);
        let both = [RECORDING, TRANSCRIPT];
        malformed(SCOPE, &both, &[PIN, OTHER], 100);
        malformed(SCOPE, &both, &[PIN, PIN], 100);
        let conflicting = ManifestPin {
            expected_sha256: [9; 32],
            ..PIN
        };
        malformed(SCOPE, &both, &[PIN, conflicting], 100);
        for source in both {
            for revision in [source.revision, i64::MAX] {
                malformed(
                    SCOPE,
                    &[source, Citation { revision, ..source }],
                    &[PIN],
                    100,
                );
            }
        }
    }

    #[test]
    fn source_limit_counts_both_kinds_and_never_truncates() {
        let mut citations = Vec::new();
        let mut pins = Vec::new();
        for byte in 1_u8..=128 {
            let recording_id = i64::from(byte);
            pins.push(ManifestPin {
                recording_id,
                expected_sha256: [byte; 32],
                ..PIN
            });
            citations.push(Citation {
                recording_id,
                ..RECORDING
            });
            citations.push(Citation {
                recording_id,
                ..TRANSCRIPT
            });
        }
        let mut count = 0;
        let result = authorize_migrated_recap(
            SCOPE,
            &citations,
            &pins,
            100,
            |_, sources, _| {
                assert_eq!(sources.len(), 256);
                Ok(())
            },
            |pin| {
                count += 1;
                Ok(split(pin))
            },
        );
        assert_eq!(result, Ok(()));
        assert_eq!(count, 128);
        pins.push(ManifestPin {
            recording_id: 129,
            expected_sha256: [129; 32],
            ..PIN
        });
        citations.push(Citation {
            recording_id: 129,
            ..TRANSCRIPT
        });
        malformed(SCOPE, &citations, &pins, 100);
    }
}
