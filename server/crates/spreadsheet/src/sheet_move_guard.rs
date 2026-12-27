//! Read-only preflight for one sheet edit against a complete workbook revision.
//! Supply trusted ACLs, decoded protection flags and resolved dependencies from
//! that revision. Reject unknown flags before calling. No cell values, formula
//! text or defined-name text are needed here.
//!
//! Apply the order, local name scopes and qualifier rewrites together on a
//! staged workbook. Discard it if any rewrite, limit or package check fails.
//! This does not extend the XLSX reader's supported profile.

#![forbid(unsafe_code)]

use crate::sheet_protection_policy::{Denial, ServerAcl, WorkbookAction, WorkbookProtection};
use crate::validate_sheet_name;

pub const MAX_SHEETS: usize = 256;
pub const MAX_NAME_UNITS: usize = 31;
// One distinct edge per (worksheet or workbook scope, target worksheet).
const MAX_DEPENDENCIES: usize = (MAX_SHEETS + 1) * MAX_SHEETS;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SheetInfo<'a> {
    pub name: &'a str,
    /// Includes veryHidden worksheets.
    pub hidden: bool,
    pub protected: bool,
}

/// A reference from a formula or defined name, resolved before editing.
/// None denotes a workbook-scoped name. All indices are zero-based.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SheetDependency {
    pub owner: Option<usize>,
    pub target: usize,
}

#[derive(Clone, Copy)]
pub enum SheetMutation<'a> {
    /// The destination is the final index, as in Workbook::move_sheet.
    Move {
        from: usize,
        to: usize,
    },
    Rename {
        index: usize,
        name: &'a str,
    },
    /// Insert immediately after the source, retaining its protection and visibility.
    Copy {
        source: usize,
        name: &'a str,
    },
    Delete {
        index: usize,
    },
}

/// Payload-free refusals apart from the existing ACL/protection reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Denied(Denial),
    InvalidSheetCount,
    InvalidIndex,
    InvalidName,
    DuplicateName,
    IncompleteDependencies,
    TooManyDependencies,
    ReferencedSheet,
    HiddenSheet,
    ProtectedSheet,
    NoVisibleSheet,
    AllocationFailed,
}

/// Carry formulas and local names from source to this entry's new index.
/// A copy gets a fresh identity and its own local names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PlannedSheet<'a> {
    pub source: usize,
    pub is_copy: bool,
    pub sheet: SheetInfo<'a>,
}

/// Apply [crate::rewrite_sheet_references] to explicit qualifiers only.
/// Leave unqualified references, other targets and string literals intact.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QualifierRewrite<'a> {
    /// Every formula and defined name, including workbook-scoped names.
    Everywhere { from: &'a str, to: &'a str },
    /// Only the new sheet's formulas and cloned local names.
    CopyOnly { from: &'a str, to: &'a str },
}

#[must_use]
pub struct SheetPlan<'a> {
    /// Final order. Each position is its localSheetId after the edit.
    pub sheets: Vec<PlannedSheet<'a>>,
    pub rewrite: Option<QualifierRewrite<'a>>,
}

fn name_key(name: &str) -> Result<String, Refusal> {
    // Bound work before the shared validator, which may format the input.
    if name.encode_utf16().nth(MAX_NAME_UNITS).is_some()
        || name.chars().any(|c| {
            matches!(
                c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'
                    | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
            )
        })
        || validate_sheet_name(name).is_err()
    {
        return Err(Refusal::InvalidName);
    }
    // Start with the workbook's lowercase key. Also collapse final sigma
    // and expanding uppercase mappings so ambiguous spellings fail closed.
    let key = name.to_lowercase().to_uppercase();
    if key == "HISTORY" {
        return Err(Refusal::InvalidName);
    }
    Ok(key)
}

fn check_inventory(
    sheets: &[SheetInfo<'_>],
    dependencies: Option<&[SheetDependency]>,
    mutation: SheetMutation<'_>,
) -> Result<Vec<String>, Refusal> {
    if sheets.is_empty() || sheets.len() > MAX_SHEETS {
        return Err(Refusal::InvalidSheetCount);
    }
    let dependencies = dependencies.ok_or(Refusal::IncompleteDependencies)?;
    if dependencies.len() > MAX_DEPENDENCIES {
        return Err(Refusal::TooManyDependencies);
    }
    let mut keys = Vec::new();
    keys.try_reserve_exact(sheets.len())
        .map_err(|_| Refusal::AllocationFailed)?;
    for sheet in sheets {
        let key = name_key(sheet.name)?;
        if keys.contains(&key) {
            return Err(Refusal::DuplicateName);
        }
        keys.push(key);
    }
    if sheets.iter().all(|sheet| sheet.hidden) {
        return Err(Refusal::NoVisibleSheet);
    }
    for edge in dependencies {
        if edge.target >= sheets.len() || edge.owner.is_some_and(|i| i >= sheets.len()) {
            return Err(Refusal::InvalidIndex);
        }
        if let SheetMutation::Delete { index } = mutation {
            if edge.target == index && edge.owner != Some(index) {
                return Err(Refusal::ReferencedSheet);
            }
        }
    }

    Ok(keys)
}

/// Supply the complete set of distinct sheet dependencies, including those
/// in local and workbook names. Use None for unresolved, dynamic or incomplete
/// inventories and Some(&[]) only for a known empty set.
pub fn plan_sheet_mutation<'a>(
    acl: ServerAcl,
    protection: WorkbookProtection,
    sheets: &[SheetInfo<'a>],
    dependencies: Option<&[SheetDependency]>,
    mutation: SheetMutation<'a>,
) -> Result<SheetPlan<'a>, Refusal> {
    protection
        .check_action(acl, WorkbookAction::ChangeStructure)
        .map_err(Refusal::Denied)?;
    let keys = check_inventory(sheets, dependencies, mutation)?;
    let source = match mutation {
        SheetMutation::Move { from, .. } => from,
        SheetMutation::Copy { source, .. } => source,
        SheetMutation::Rename { index, .. } | SheetMutation::Delete { index } => index,
    };
    let original = *sheets.get(source).ok_or(Refusal::InvalidIndex)?;
    let mut replacement = original;
    let mut rewrite = None;
    let destination = match mutation {
        SheetMutation::Move { to, .. } => {
            if to >= sheets.len() {
                return Err(Refusal::InvalidIndex);
            }
            Some(to)
        }
        SheetMutation::Rename { name, .. } => {
            let key = name_key(name)?;
            if keys
                .iter()
                .enumerate()
                .any(|(i, k)| i != source && k == &key)
            {
                return Err(Refusal::DuplicateName);
            }
            replacement.name = name;
            if original.name != name {
                rewrite = Some(QualifierRewrite::Everywhere {
                    from: original.name,
                    to: name,
                });
            }
            Some(source)
        }
        SheetMutation::Copy { name, .. } => {
            if sheets.len() == MAX_SHEETS {
                return Err(Refusal::InvalidSheetCount);
            }
            if keys.contains(&name_key(name)?) {
                return Err(Refusal::DuplicateName);
            }
            replacement.name = name;
            rewrite = Some(QualifierRewrite::CopyOnly {
                from: original.name,
                to: name,
            });
            Some(source.checked_add(1).ok_or(Refusal::InvalidIndex)?)
        }
        SheetMutation::Delete { .. } => {
            if original.hidden {
                return Err(Refusal::HiddenSheet);
            }
            if original.protected {
                return Err(Refusal::ProtectedSheet);
            }
            if !sheets
                .iter()
                .enumerate()
                .any(|(i, s)| i != source && !s.hidden)
            {
                return Err(Refusal::NoVisibleSheet);
            }
            None
        }
    };

    // Keep every other identity in order. Only a copy also keeps its source.
    let copying = matches!(mutation, SheetMutation::Copy { .. });
    let mut retained = sheets
        .iter()
        .enumerate()
        .filter(|(index, _)| copying || *index != source)
        .map(|(source, &sheet)| PlannedSheet {
            source,
            is_copy: false,
            sheet,
        });
    let mut order = Vec::new();
    let capacity = sheets
        .len()
        .checked_add(usize::from(copying))
        .ok_or(Refusal::InvalidSheetCount)?;
    order
        .try_reserve_exact(capacity)
        .map_err(|_| Refusal::AllocationFailed)?;
    if let Some(index) = destination {
        order.extend(retained.by_ref().take(index));
        order.push(PlannedSheet {
            source,
            is_copy: copying,
            sheet: replacement,
        });
    }
    order.extend(retained);
    Ok(SheetPlan {
        sheets: order,
        rewrite,
    })
}

#[cfg(test)]
mod tests {
    use super::SheetMutation::*;
    use super::*;

    const EDITOR: ServerAcl = ServerAcl {
        read: true,
        edit: true,
    };
    const NO_OP: SheetMutation<'static> = Move { from: 0, to: 0 };
    const DELETE: SheetMutation<'static> = Delete { index: 0 };

    fn sheet(name: &str) -> SheetInfo<'_> {
        SheetInfo {
            name,
            hidden: false,
            protected: false,
        }
    }

    fn plan<'a>(
        sheets: &[SheetInfo<'a>],
        mutation: SheetMutation<'a>,
    ) -> Result<SheetPlan<'a>, Refusal> {
        plan_sheet_mutation(
            EDITOR,
            WorkbookProtection::default(),
            sheets,
            Some(&[]),
            mutation,
        )
    }

    #[test]
    fn structure_and_access_checks_precede_every_edit_including_no_ops() {
        let sheets = [sheet("A"), sheet("B")];
        let locked = WorkbookProtection {
            lock_structure: true,
            lock_windows: false,
        };
        for edit in [
            NO_OP,
            Move { from: 1, to: 0 },
            Rename {
                index: 0,
                name: "A",
            },
            Copy {
                source: 0,
                name: "C",
            },
            DELETE,
        ] {
            for (acl, reason) in [
                (
                    ServerAcl {
                        read: false,
                        edit: true,
                    },
                    Denial::ReadAccess,
                ),
                (
                    ServerAcl {
                        read: true,
                        edit: false,
                    },
                    Denial::EditAccess,
                ),
                (EDITOR, Denial::WorkbookStructure),
            ] {
                assert_eq!(
                    plan_sheet_mutation(acl, locked, &sheets, Some(&[]), edit).err(),
                    Some(Refusal::Denied(reason))
                );
            }
        }
        let windows = WorkbookProtection {
            lock_structure: false,
            lock_windows: true,
        };
        assert!(plan_sheet_mutation(EDITOR, windows, &sheets, Some(&[]), DELETE).is_ok());
    }

    #[test]
    fn validates_existing_and_proposed_names_without_disclosing_input() {
        let too_long = "🚀".repeat(16);
        let boundary = format!("{}X", "🚀".repeat(15));
        assert!(plan(&[sheet(&boundary)], NO_OP).is_ok());
        assert!(plan(
            &[sheet("A")],
            Copy {
                source: 0,
                name: &boundary
            }
        )
        .is_ok());
        for name in [
            "",
            "  ",
            "'prefix",
            "suffix'",
            "hIsToRy",
            &too_long,
            &"a".repeat(32),
            "[",
            "]",
            ":",
            "*",
            "?",
            "/",
            "\\",
            "private-A1:\u{0}",
            "x\n",
            "x\u{85}",
            "x\u{00ad}",
            "x\u{034f}",
            "x\u{061c}",
            "x\u{180e}",
            "x\u{200b}",
            "x\u{200e}",
            "x\u{200f}",
            "x\u{2028}",
            "x\u{2029}",
            "x\u{202a}",
            "x\u{202e}",
            "x\u{2060}",
            "x\u{2061}",
            "x\u{2062}",
            "x\u{2063}",
            "x\u{2064}",
            "x\u{2065}",
            "x\u{2066}",
            "x\u{2069}",
            "x\u{feff}",
            "x\u{ffff}",
            "x\u{e0000}",
            "x\u{e007f}",
        ] {
            assert_eq!(
                plan(&[sheet("A"), sheet(name)], NO_OP).err(),
                Some(Refusal::InvalidName)
            );
            for edit in [Rename { index: 0, name }, Copy { source: 0, name }] {
                let error = plan(&[sheet("A")], edit).err();
                assert_eq!(format!("{error:?}"), "Some(InvalidName)");
            }
        }
    }

    #[test]
    fn only_rename_can_reuse_its_own_case_insensitive_key() {
        for (a, b) in [
            ("Data", "dAtA"),
            ("Résumé", "RÉSUMÉ"),
            ("ΟΣ", "οσ"),
            ("Straße", "STRASSE"),
        ] {
            let sheets = [sheet(a), sheet("Other")];
            assert!(plan(&sheets, Rename { index: 0, name: b }).is_ok());
            assert_eq!(
                plan(&sheets, Rename { index: 1, name: b }).err(),
                Some(Refusal::DuplicateName)
            );
            assert_eq!(
                plan(&sheets, Copy { source: 0, name: b }).err(),
                Some(Refusal::DuplicateName)
            );
            assert_eq!(
                plan(&[sheet(a), sheet(b)], NO_OP).err(),
                Some(Refusal::DuplicateName)
            );
        }
    }

    #[test]
    fn copy_can_reach_but_never_exceed_the_cap() -> Result<(), Refusal> {
        let names: Vec<_> = (0..=256).map(|i| format!("Tab{i}")).collect();
        let sheets: Vec<_> = names.iter().map(|name| sheet(name)).collect();
        let copy = Copy {
            source: 254,
            name: "Copy",
        };
        assert_eq!(plan(&sheets[..255], copy)?.sheets.len(), 256);
        assert!(plan(&sheets[..256], NO_OP).is_ok());
        assert_eq!(
            plan(&sheets[..256], copy).err(),
            Some(Refusal::InvalidSheetCount)
        );
        assert_eq!(
            plan(&sheets, DELETE).err(),
            Some(Refusal::InvalidSheetCount)
        );
        assert_eq!(plan(&[], NO_OP).err(), Some(Refusal::InvalidSheetCount));
        Ok(())
    }

    #[test]
    fn rejects_invalid_indices_and_unresolved_scopes_even_for_no_op() {
        let sheets = [sheet("A")];
        for edit in [
            Move { from: 1, to: 0 },
            Move { from: 0, to: 1 },
            Rename {
                index: 1,
                name: "B",
            },
            Copy {
                source: usize::MAX,
                name: "C",
            },
            Delete { index: usize::MAX },
        ] {
            assert_eq!(plan(&sheets, edit).err(), Some(Refusal::InvalidIndex));
        }
        let check = |deps: Option<&[SheetDependency]>| {
            plan_sheet_mutation(EDITOR, WorkbookProtection::default(), &sheets, deps, NO_OP).err()
        };
        assert_eq!(check(None), Some(Refusal::IncompleteDependencies));
        let edge = SheetDependency {
            owner: None,
            target: 0,
        };
        assert_eq!(
            check(Some(&[SheetDependency {
                owner: Some(1),
                ..edge
            }])),
            Some(Refusal::InvalidIndex)
        );
        assert_eq!(
            check(Some(&[SheetDependency { target: 1, ..edge }])),
            Some(Refusal::InvalidIndex)
        );
        assert_eq!(
            check(Some(&vec![edge; MAX_DEPENDENCIES + 1])),
            Some(Refusal::TooManyDependencies)
        );
    }

    #[test]
    fn moves_preserve_identities_and_local_scopes_in_both_directions() -> Result<(), Refusal> {
        let sheets = [sheet("A"), sheet("B"), sheet("C"), sheet("D")];
        for from in 0..sheets.len() {
            for to in 0..sheets.len() {
                let result = plan(&sheets, Move { from, to })?;
                let mut expected = vec![0, 1, 2, 3];
                expected.remove(from);
                expected.insert(to, from);
                assert!(result.rewrite.is_none());
                assert!(result.sheets.iter().map(|s| s.source).eq(expected));
                assert!(result
                    .sheets
                    .iter()
                    .all(|s| !s.is_copy && s.sheet == sheets[s.source]));
            }
        }
        Ok(())
    }

    #[test]
    fn rename_and_copy_have_different_formula_and_name_rewrite_scopes() -> Result<(), Refusal> {
        let sheets = [
            SheetInfo {
                protected: true,
                ..sheet("Data")
            },
            sheet("Rates"),
        ];
        let name = "O'Brien";
        let renamed = plan(&sheets, Rename { index: 0, name })?;
        assert_eq!(renamed.sheets[0].sheet.name, name);
        assert!(
            renamed.rewrite
                == Some(QualifierRewrite::Everywhere {
                    from: "Data",
                    to: name
                })
        );
        let copied = plan(&sheets, Copy { source: 0, name })?;
        assert!(copied.sheets.iter().map(|s| (s.source, s.is_copy)).eq([
            (0, false),
            (0, true),
            (1, false)
        ]));
        assert!(copied.sheets[0].sheet == sheets[0]);
        assert!(copied.sheets[1].sheet.protected);
        assert_eq!(copied.sheets[1].sheet.name, name);
        assert!(
            copied.rewrite
                == Some(QualifierRewrite::CopyOnly {
                    from: "Data",
                    to: name
                })
        );
        Ok(())
    }

    #[test]
    fn deletion_requires_an_unprotected_visible_target_and_visible_survivor() {
        let a = sheet("A");
        let hidden = SheetInfo {
            hidden: true,
            ..sheet("B")
        };
        let locked = SheetInfo {
            protected: true,
            ..sheet("C")
        };
        assert_eq!(plan(&[hidden], NO_OP).err(), Some(Refusal::NoVisibleSheet));
        assert_eq!(plan(&[a], DELETE).err(), Some(Refusal::NoVisibleSheet));
        assert_eq!(
            plan(&[a, hidden], DELETE).err(),
            Some(Refusal::NoVisibleSheet)
        );
        assert_eq!(plan(&[hidden, a], DELETE).err(), Some(Refusal::HiddenSheet));
        assert_eq!(
            plan(&[locked, a], DELETE).err(),
            Some(Refusal::ProtectedSheet)
        );
        assert!(plan(&[a, locked], DELETE).is_ok());
    }

    #[test]
    fn deletion_cannot_orphan_a_formula_or_defined_name() -> Result<(), Refusal> {
        let sheets = [sheet("A"), sheet("B")];
        let delete_with = |owner| {
            let edge = SheetDependency { owner, target: 0 };
            plan_sheet_mutation(
                EDITOR,
                WorkbookProtection::default(),
                &sheets,
                Some(&[edge]),
                DELETE,
            )
        };
        for owner in [None, Some(1)] {
            assert_eq!(delete_with(owner).err(), Some(Refusal::ReferencedSheet));
        }
        let result = delete_with(Some(0))?;
        assert_eq!(result.sheets.len(), 1);
        assert_eq!(result.sheets[0].source, 1);
        assert!(result.rewrite.is_none());
        Ok(())
    }
}
