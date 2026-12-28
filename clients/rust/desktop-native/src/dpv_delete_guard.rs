//! Desktop confirmation and PdfSet redacted-copy policy (#1528, #1533).
//!
//! The host supplies fresh, authorized Drive facts independently of the UI.
//! Times are positive UTC Unix milliseconds. The UI may request an operation
//! after confirmation. Drive must recheck permissions and retention under lock,
//! and PdfSet must verify the exact output bytes before writing.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

// The Electron host must be able to represent each ID and instant exactly.
const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

fn positive_safe_integer(value: i64) -> bool {
    (1..=MAX_SAFE_INTEGER).contains(&value)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileScope {
    pub tenant_id: i64,
    pub user_id: i64,
    pub session_generation: i64,
    pub space_id: i64,
    pub file_id: i64,
}

impl FileScope {
    fn valid(self) -> bool {
        [
            self.tenant_id,
            self.user_id,
            self.session_generation,
            self.space_id,
            self.file_id,
        ]
        .into_iter()
        .all(positive_safe_integer)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Protection {
    pub delete_protected: bool,
    pub legal_hold_active: bool,
    pub worm_active: bool,
    /// When supplied, the exclusive deadline must agree with the live flag.
    /// Without a deadline the explicit server flag still applies.
    pub worm_until_utc_ms: Option<i64>,
    pub effective_delete_protected: bool,
}

impl Protection {
    fn retained(self) -> bool {
        self.delete_protected || self.legal_hold_active || self.worm_active
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    pub file: FileScope,
    pub id: i64,
    /// Withhold the entire record for missing, stale or pending evidence.
    pub protection: Option<Protection>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    InvalidScope,
    InvalidTime,
    IncompleteSelection,
    DuplicateVersion,
    UnconfirmedProtection,
    SelectionChanged,
    Protected,
    ExportDenied,
    UnverifiedCopy,
}

impl Version {
    fn checked(self, file: FileScope, now_utc_ms: i64) -> Result<Protection, Refusal> {
        if self.file != file || !file.valid() || !positive_safe_integer(self.id) {
            return Err(Refusal::InvalidScope);
        }
        if !positive_safe_integer(now_utc_ms) {
            return Err(Refusal::InvalidTime);
        }
        let flags = self.protection.ok_or(Refusal::UnconfirmedProtection)?;
        if let Some(end) = flags.worm_until_utc_ms {
            if !positive_safe_integer(end) {
                return Err(Refusal::InvalidTime);
            }
            if flags.worm_active != (now_utc_ms < end) {
                return Err(Refusal::UnconfirmedProtection);
            }
        }
        if flags.effective_delete_protected != flags.retained() {
            return Err(Refusal::UnconfirmedProtection);
        }
        Ok(flags)
    }
}

/// Show the user the deletion count and each retained version with its reasons.
/// Drop on cancellation. Only an affirmative UI action may consume this prompt.
#[derive(Debug)]
#[must_use]
pub struct DeletePrompt {
    file: FileScope,
    checked_at_utc_ms: i64,
    versions: BTreeMap<i64, Protection>,
}

/// For file deletion use the independent total from the complete version list.
/// For a single version use the selected row and a count of one.
pub fn prepare_delete(
    file: FileScope,
    versions: &[Version],
    expected_count: usize,
    now_utc_ms: i64,
) -> Result<DeletePrompt, Refusal> {
    if versions.is_empty() || versions.len() != expected_count {
        return Err(Refusal::IncompleteSelection);
    }
    let mut selection = BTreeMap::new();
    for version in versions {
        let flags = version.checked(file, now_utc_ms)?;
        if selection.insert(version.id, flags).is_some() {
            return Err(Refusal::DuplicateVersion);
        }
    }
    Ok(DeletePrompt {
        file,
        checked_at_utc_ms: now_utc_ms,
        versions: selection,
    })
}

impl DeletePrompt {
    pub fn retained(&self) -> impl Iterator<Item = (i64, Protection)> + '_ {
        self.versions
            .iter()
            .filter(|(_, flags)| flags.retained())
            .map(|(&id, &flags)| (id, flags))
    }

    pub fn deletable_count(&self) -> usize {
        self.versions.len() - self.retained().count()
    }

    /// Revalidate against a newly fetched selection. A change in either
    /// direction requires another prompt, even if the counts stayed equal.
    /// Request deletion only for the returned IDs in the original file.
    pub fn confirm(
        self,
        current: &[Version],
        expected_count: usize,
        now_utc_ms: i64,
    ) -> Result<Vec<i64>, Refusal> {
        if now_utc_ms < self.checked_at_utc_ms {
            return Err(Refusal::InvalidTime);
        }
        let fresh = prepare_delete(self.file, current, expected_count, now_utc_ms)?;
        if self.versions != fresh.versions {
            return Err(Refusal::SelectionChanged);
        }
        let ids: Vec<_> = fresh
            .versions
            .into_iter()
            .filter(|(_, flags)| !flags.retained())
            .map(|(id, _)| id)
            .collect();
        if ids.is_empty() {
            return Err(Refusal::Protected);
        }
        Ok(ids)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    SafeEditable,
    ReadOnly,
    Rejected,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportTarget {
    NewCopy,
    OverwriteOriginal,
}

#[derive(Clone, Copy)]
pub struct RedactionAudit {
    pub copy_sha256: [u8; 32],
    /// Only true for a verified burn, never a visual overlay.
    pub true_burn: bool,
    pub passed: bool,
    pub faux_redaction_count: u64,
    pub recoverable_text_count: u64,
}

#[derive(Clone, Copy)]
pub struct PdfSetExport {
    pub file: FileScope,
    pub version_id: i64,
    pub target: ExportTarget,
    /// Effective host grant for this source and destination.
    pub authorized: bool,
    pub admission: Admission,
    pub signed: bool,
    pub copy_sha256: [u8; 32],
    pub audit: Option<RedactionAudit>,
}

/// A new copy must use a distinct destination with create-only semantics.
/// Protection forbids replacing the original even after a successful audit.
pub fn check_pdfset_export(
    source: &Version,
    export: &PdfSetExport,
    now_utc_ms: i64,
) -> Result<(), Refusal> {
    let flags = source.checked(export.file, now_utc_ms)?;
    if source.id != export.version_id {
        return Err(Refusal::InvalidScope);
    }
    if !export.authorized || export.admission != Admission::SafeEditable || export.signed {
        return Err(Refusal::ExportDenied);
    }
    if export.target == ExportTarget::OverwriteOriginal && flags.retained() {
        return Err(Refusal::Protected);
    }
    let audit = export.audit.ok_or(Refusal::UnverifiedCopy)?;
    if !audit.true_burn
        || !audit.passed
        || audit.faux_redaction_count != 0
        || audit.recoverable_text_count != 0
        || export.copy_sha256 == [0; 32]
        || audit.copy_sha256 != export.copy_sha256
    {
        return Err(Refusal::UnverifiedCopy);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;
    const FILE: FileScope = FileScope {
        tenant_id: 1,
        user_id: 2,
        session_generation: 3,
        space_id: 4,
        file_id: 5,
    };
    const CLEAR: Protection = Protection {
        delete_protected: false,
        legal_hold_active: false,
        worm_active: false,
        worm_until_utc_ms: None,
        effective_delete_protected: false,
    };
    const TAGGED: Protection = Protection {
        delete_protected: true,
        effective_delete_protected: true,
        ..CLEAR
    };
    const AUDIT: RedactionAudit = RedactionAudit {
        copy_sha256: [7; 32],
        true_burn: true,
        passed: true,
        faux_redaction_count: 0,
        recoverable_text_count: 0,
    };
    const COPY: PdfSetExport = PdfSetExport {
        file: FILE,
        version_id: 10,
        target: ExportTarget::NewCopy,
        authorized: true,
        admission: Admission::SafeEditable,
        signed: false,
        copy_sha256: AUDIT.copy_sha256,
        audit: Some(AUDIT),
    };
    const OVERWRITE: PdfSetExport = PdfSetExport {
        target: ExportTarget::OverwriteOriginal,
        ..COPY
    };

    fn version(id: i64, protection: Protection) -> Version {
        Version {
            file: FILE,
            id,
            protection: Some(protection),
        }
    }

    #[test]
    fn all_eight_protection_combinations_gate_destructive_actions() -> Result<(), Refusal> {
        for mask in 0..8 {
            let flags = Protection {
                delete_protected: mask & 1 != 0,
                legal_hold_active: mask & 2 != 0,
                worm_active: mask & 4 != 0,
                worm_until_utc_ms: None,
                effective_delete_protected: mask != 0,
            };
            let row = version(10, flags);
            let prompt = prepare_delete(FILE, &[row], 1, NOW)?;
            assert_eq!(check_pdfset_export(&row, &COPY, NOW), Ok(()));
            let overwrite = check_pdfset_export(&row, &OVERWRITE, NOW);
            if mask == 0 {
                assert_eq!(prompt.deletable_count(), 1);
                assert_eq!(prompt.retained().next(), None);
                assert_eq!(prompt.confirm(&[row], 1, NOW), Ok(vec![10]));
                assert_eq!(overwrite, Ok(()));
            } else {
                assert_eq!(prompt.deletable_count(), 0);
                assert_eq!(prompt.retained().collect::<Vec<_>>(), [(10, flags)]);
                assert_eq!(prompt.confirm(&[row], 1, NOW), Err(Refusal::Protected));
                assert_eq!(overwrite, Err(Refusal::Protected));
            }
        }
        Ok(())
    }

    #[test]
    fn mixed_file_confirms_only_clear_ids_in_stable_order() -> Result<(), Refusal> {
        let mut rows = [version(30, CLEAR), version(20, TAGGED), version(10, CLEAR)];
        let prompt = prepare_delete(FILE, &rows, 3, NOW)?;
        assert_eq!(prompt.deletable_count(), 2);
        assert_eq!(prompt.retained().collect::<Vec<_>>(), [(20, TAGGED)]);
        rows.reverse();
        assert_eq!(prompt.confirm(&rows, 3, NOW + 1), Ok(vec![10, 30]));
        Ok(())
    }

    #[test]
    fn clearing_the_tag_does_not_release_a_held_version() -> Result<(), Refusal> {
        let held = Protection {
            legal_hold_active: true,
            effective_delete_protected: true,
            ..CLEAR
        };
        let tagged = Protection {
            delete_protected: true,
            ..held
        };
        let old = [version(10, tagged), version(20, CLEAR)];
        let current = [version(10, held), version(20, CLEAR)];
        let prompt = prepare_delete(FILE, &old, 2, NOW)?;
        assert_eq!(
            prompt.confirm(&current, 2, NOW),
            Err(Refusal::SelectionChanged)
        );
        let refreshed = prepare_delete(FILE, &current, 2, NOW)?;
        assert_eq!(refreshed.retained().next(), Some((10, held)));
        assert_eq!(refreshed.confirm(&current, 2, NOW), Ok(vec![20]));
        Ok(())
    }

    #[test]
    fn confirmation_cannot_transfer_to_another_selection_or_session() -> Result<(), Refusal> {
        let rows = [version(10, CLEAR), version(20, TAGGED)];
        for current in [
            [version(10, TAGGED), version(20, CLEAR)],
            [version(11, CLEAR), rows[1]],
            [rows[0], version(20, CLEAR)],
            [version(10, TAGGED), rows[1]],
        ] {
            let prompt = prepare_delete(FILE, &rows, 2, NOW)?;
            assert_eq!(
                prompt.confirm(&current, 2, NOW),
                Err(Refusal::SelectionChanged)
            );
        }
        let changed = Version {
            file: FileScope {
                session_generation: 4,
                ..FILE
            },
            ..rows[0]
        };
        let prompt = prepare_delete(FILE, &rows, 2, NOW)?;
        assert_eq!(
            prompt.confirm(&[changed, rows[1]], 2, NOW),
            Err(Refusal::InvalidScope)
        );
        let prompt = prepare_delete(FILE, &rows, 2, NOW)?;
        assert_eq!(prompt.confirm(&rows, 2, NOW - 1), Err(Refusal::InvalidTime));
        Ok(())
    }

    #[test]
    fn worm_expiry_requires_fresh_flags_and_new_confirmation() -> Result<(), Refusal> {
        let locked = Protection {
            worm_active: true,
            worm_until_utc_ms: Some(NOW),
            effective_delete_protected: true,
            ..CLEAR
        };
        let before = version(10, locked);
        let expired = version(
            10,
            Protection {
                worm_until_utc_ms: Some(NOW),
                ..CLEAR
            },
        );
        let prompt = prepare_delete(FILE, &[before], 1, NOW - 1)?;
        assert_eq!(prompt.deletable_count(), 0);
        assert_eq!(
            prompt.confirm(&[expired], 1, NOW),
            Err(Refusal::SelectionChanged)
        );
        assert_eq!(
            prepare_delete(FILE, &[before], 1, NOW).unwrap_err(),
            Refusal::UnconfirmedProtection
        );
        assert_eq!(
            check_pdfset_export(&expired, &OVERWRITE, NOW - 1),
            Err(Refusal::UnconfirmedProtection)
        );
        for now in [NOW, NOW + 1] {
            let prompt = prepare_delete(FILE, &[expired], 1, now)?;
            assert_eq!(prompt.confirm(&[expired], 1, now), Ok(vec![10]));
            let tagged = version(
                10,
                Protection {
                    worm_until_utc_ms: Some(NOW),
                    ..TAGGED
                },
            );
            assert_eq!(
                check_pdfset_export(&tagged, &OVERWRITE, now),
                Err(Refusal::Protected)
            );
        }
        Ok(())
    }

    #[test]
    fn incomplete_or_ambiguous_evidence_stops_the_entire_request() {
        let clear = version(10, CLEAR);
        assert_eq!(
            prepare_delete(FILE, &[], 0, NOW).unwrap_err(),
            Refusal::IncompleteSelection
        );
        for count in [0, 2, usize::MAX] {
            assert_eq!(
                prepare_delete(FILE, &[clear], count, NOW).unwrap_err(),
                Refusal::IncompleteSelection
            );
        }
        for duplicate in [clear, version(10, TAGGED)] {
            assert_eq!(
                prepare_delete(FILE, &[clear, duplicate], 2, NOW).unwrap_err(),
                Refusal::DuplicateVersion
            );
        }
        for protection in [
            None,
            Some(Protection {
                effective_delete_protected: true,
                ..CLEAR
            }),
            Some(Protection {
                effective_delete_protected: false,
                ..TAGGED
            }),
        ] {
            let row = Version {
                protection,
                ..clear
            };
            assert_eq!(
                prepare_delete(FILE, &[row, version(20, CLEAR)], 2, NOW).unwrap_err(),
                Refusal::UnconfirmedProtection
            );
            assert_eq!(
                check_pdfset_export(&row, &COPY, NOW),
                Err(Refusal::UnconfirmedProtection)
            );
        }
    }

    #[test]
    fn invalid_or_lossy_numbers_never_reach_the_ui_as_clear() {
        let row = version(10, CLEAR);
        for bad in [i64::MIN, -1, 0, MAX_SAFE_INTEGER + 1, i64::MAX] {
            let file = FileScope {
                tenant_id: bad,
                ..FILE
            };
            let deadline = version(
                10,
                Protection {
                    worm_until_utc_ms: Some(bad),
                    ..CLEAR
                },
            );
            assert_eq!(
                prepare_delete(file, &[Version { file, ..row }], 1, NOW).unwrap_err(),
                Refusal::InvalidScope
            );
            assert_eq!(
                prepare_delete(FILE, &[version(bad, CLEAR)], 1, NOW).unwrap_err(),
                Refusal::InvalidScope
            );
            assert_eq!(
                prepare_delete(FILE, &[deadline], 1, NOW).unwrap_err(),
                Refusal::InvalidTime
            );
            assert_eq!(
                check_pdfset_export(&row, &COPY, bad),
                Err(Refusal::InvalidTime)
            );
        }
    }

    #[test]
    fn export_needs_an_authorized_unsigned_editable_source_in_scope() {
        let row = version(10, CLEAR);
        for export in [
            PdfSetExport {
                authorized: false,
                ..COPY
            },
            PdfSetExport {
                signed: true,
                ..COPY
            },
            PdfSetExport {
                admission: Admission::ReadOnly,
                ..COPY
            },
            PdfSetExport {
                admission: Admission::Rejected,
                ..COPY
            },
        ] {
            assert_eq!(
                check_pdfset_export(&row, &export, NOW),
                Err(Refusal::ExportDenied)
            );
        }
        let other_file = FileScope { file_id: 6, ..FILE };
        for source in [
            version(11, CLEAR),
            Version {
                file: other_file,
                ..row
            },
        ] {
            assert_eq!(
                check_pdfset_export(&source, &COPY, NOW),
                Err(Refusal::InvalidScope)
            );
        }
    }

    #[test]
    fn both_export_targets_require_a_passing_true_burn_audit_of_the_exact_copy() {
        let row = version(10, CLEAR);
        for request in [COPY, OVERWRITE] {
            for audit in [
                None,
                Some(RedactionAudit {
                    true_burn: false,
                    ..AUDIT
                }),
                Some(RedactionAudit {
                    passed: false,
                    ..AUDIT
                }),
                Some(RedactionAudit {
                    faux_redaction_count: 1,
                    ..AUDIT
                }),
                Some(RedactionAudit {
                    recoverable_text_count: u64::MAX,
                    ..AUDIT
                }),
                Some(RedactionAudit {
                    copy_sha256: [8; 32],
                    ..AUDIT
                }),
            ] {
                let export = PdfSetExport { audit, ..request };
                assert_eq!(
                    check_pdfset_export(&row, &export, NOW),
                    Err(Refusal::UnverifiedCopy)
                );
            }
            let empty = PdfSetExport {
                copy_sha256: [0; 32],
                audit: Some(RedactionAudit {
                    copy_sha256: [0; 32],
                    ..AUDIT
                }),
                ..request
            };
            assert_eq!(
                check_pdfset_export(&row, &empty, NOW),
                Err(Refusal::UnverifiedCopy)
            );
        }
    }
}
