//! Admission for a complete inventory of untrusted, decoded Excel defined names.
//! Check the original strings before trimming or normalizing them. No formulas
//! are evaluated and cell contents are outside the name dependency graph.
//!
//! Uses the static formula profile and iterative DFS in [crate::named_range_guard].
//! Volatile calls, dynamic targets, unknown names and unsupported expressions
//! fail closed, even in an inactive branch. A root counts as one depth level.

#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::named_range_guard;
pub use crate::named_range_scope::{MAX_NAMES, MAX_NAME_DEPTH};
use crate::{Error, Limits, Result, ScopedDefinedName};

/// UTF-8 bytes per authored formula, including whitespace and an optional '='.
pub const MAX_FORMULA_BYTES: usize = 8_192;
/// Combined UTF-8 bytes of all identifiers and formulas, across all scopes.
pub const MAX_DEFINITION_BYTES: usize = 2 * 1024 * 1024;

/// Local names on different sheets can always share a spelling.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shadowing {
    /// Resolve an unqualified name on the caller's sheet before workbook scope.
    AllowLocal,
    /// Refuse any local that hides a workbook name, even if unused.
    Reject,
}

fn check_text(text: &str) -> Result<()> {
    if text.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}'
            )
    }) {
        return Err(Error::Invalid("unsafe defined name text".into()));
    }
    Ok(())
}

fn check_shadowing(definitions: &[ScopedDefinedName]) -> Result<()> {
    // Collect globals first so a local authored before its global cannot evade
    // the check. Use the same Unicode lowercase keys as the graph resolver.
    let mut globals = HashSet::new();
    globals
        .try_reserve(definitions.len())
        .map_err(|_| Error::LimitExceeded("defined name index".into()))?;
    for entry in definitions.iter().filter(|d| d.local_sheet_id.is_none()) {
        globals.insert(entry.name.to_lowercase());
    }
    for entry in definitions.iter().filter(|d| d.local_sheet_id.is_some()) {
        if globals.contains(&entry.name.to_lowercase()) {
            return Err(Error::Conflict("local name shadows workbook name".into()));
        }
    }
    Ok(())
}

/// Validate all definitions against sheets in zero-based localSheetId order.
/// Spelling is case-insensitive within a scope. Explicit Sheet!Name references
/// require a local binding on the named sheet, with no workbook fallback.
pub fn validate_named_range_graph(
    sheets: &[impl AsRef<str>],
    definitions: &[ScopedDefinedName],
    shadowing: Shadowing,
) -> Result<()> {
    if sheets.is_empty() {
        return Err(Error::Invalid("missing worksheets".into()));
    }
    if sheets.len() > Limits::default().max_sheets || definitions.len() > MAX_NAMES {
        return Err(Error::LimitExceeded(
            "worksheet or defined name count".into(),
        ));
    }

    // Pass exactly the checked sheet strings to the resolver.
    let mut labels = Vec::new();
    labels
        .try_reserve_exact(sheets.len())
        .map_err(|_| Error::LimitExceeded("worksheet index".into()))?;
    for sheet in sheets {
        let label = sheet.as_ref();
        if label.chars().nth(31).is_some() {
            return Err(Error::LimitExceeded("worksheet name length".into()));
        }
        check_text(label)?;
        labels.push(label);
    }

    let mut remaining = MAX_DEFINITION_BYTES;
    for entry in definitions {
        if entry.local_sheet_id.is_some_and(|id| id >= labels.len()) {
            return Err(Error::Invalid("unknown localSheetId".into()));
        }
        if entry.formula.len() > MAX_FORMULA_BYTES {
            return Err(Error::LimitExceeded("defined name formula bytes".into()));
        }
        remaining = remaining
            .checked_sub(entry.name.len())
            .and_then(|n| n.checked_sub(entry.formula.len()))
            .ok_or_else(|| Error::LimitExceeded("defined name bytes".into()))?;
        named_range_guard::validate_name(&entry.name)?;
        check_text(&entry.name)?;
        check_text(&entry.formula)?;
    }
    if shadowing == Shadowing::Reject {
        check_shadowing(definitions)?;
    }

    // The shared walk keys nodes by (caller sheet, definition). Only an edge
    // to an active ancestor is a cycle. Completed nodes contribute their full
    // suffix depth, so changing the order of roots cannot evade MAX_NAME_DEPTH.
    named_range_guard::validate_named_ranges(&labels, definitions)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(name: &str, formula: &str, local_sheet_id: Option<usize>) -> ScopedDefinedName {
        ScopedDefinedName {
            name: name.into(),
            formula: formula.into(),
            local_sheet_id,
        }
    }

    fn check(entries: &[ScopedDefinedName]) -> Result<()> {
        validate_named_range_graph(&["East", "O'Brien"], entries, Shadowing::AllowLocal)
    }

    #[test]
    fn active_ancestors_include_inactive_branches_and_cross_sheet_edges() {
        for entries in [
            vec![binding("Total", "=IF(FALSE,-tOtal%,A1)", None)],
            vec![
                binding("First", "=Second", None),
                binding("Second", "=SUM(Third,A1)", None),
                binding("Third", "First", None),
            ],
            vec![
                binding("Tax", "'O''Brien'!Rate", Some(0)),
                binding("Rate", "EAST!tax", Some(1)),
            ],
            // The global Total is acyclic on East. Its completed state on
            // East must not mask the cycle through the second sheet's Rate.
            vec![
                binding("Total", "Rate", None),
                binding("Rate", "1", None),
                binding("Rate", "Total", Some(1)),
            ],
        ] {
            assert_eq!(
                check(&entries),
                Err(Error::Conflict("defined name cycle".into()))
            );
        }
    }

    #[test]
    fn completed_siblings_and_repeated_edges_are_not_cycles() -> Result<()> {
        check(&[
            binding("Amount", "=SUM(LeftArm,RightArm,LeftArm)", None),
            binding("LeftArm", "BaseRate*2", None),
            binding("RightArm", "baserate+1", None),
            binding("BaseRate", "East!$B$2:$B$3", None),
        ])
    }

    #[test]
    fn depth_counts_cached_suffixes_and_live_frames() -> Result<()> {
        for reverse in [false, true] {
            let mut entries = Vec::new();
            let mut target = "1".to_owned();
            for i in 0..=MAX_NAME_DEPTH {
                if i == MAX_NAME_DEPTH {
                    check(&entries)?;
                }
                let n = if reverse { MAX_NAME_DEPTH - i } else { i };
                let name = format!("Node_{n:03}");
                entries.push(binding(&name, &target, None));
                target = name;
            }
            assert_eq!(
                check(&entries),
                Err(Error::LimitExceeded("defined name depth".into()))
            );
        }
        Ok(())
    }

    #[test]
    fn shadow_policy_is_order_independent_and_duplicates_are_always_refused() -> Result<()> {
        let strict = |names: &[ScopedDefinedName]| {
            validate_named_range_graph(&["East", "West"], names, Shadowing::Reject)
        };
        let mut names = vec![binding("État", "1", Some(0)), binding("état", "2", Some(1))];
        strict(&names)?;
        names.push(binding("ÉTAT", "3", None));
        for _ in 0..2 {
            check(&names)?;
            assert!(matches!(strict(&names), Err(Error::Conflict(_))));
            names.reverse();
        }
        for scope in [None, Some(0), Some(1)] {
            let duplicate = [binding("Cost", "1", scope), binding("COST", "2", scope)];
            assert!(matches!(check(&duplicate), Err(Error::Conflict(_))));
            assert!(matches!(strict(&duplicate), Err(Error::Conflict(_))));
        }
        Ok(())
    }

    #[test]
    fn invalid_scopes_and_unresolved_references_fail_closed() {
        for sheets in [&[][..], &["Data", "data"], &["Bad/sheet"]] {
            assert!(validate_named_range_graph(sheets, &[], Shadowing::AllowLocal).is_err());
        }
        assert!(check(&[binding("Cost", "1", Some(usize::MAX))]).is_err());
        for formula in ["Unknown", "Missing!A1", "East!Rate", "=1+", ""] {
            assert!(check(&[
                binding("Rate", "1", None),
                binding("Cost", formula, Some(1))
            ])
            .is_err());
        }
    }

    #[test]
    fn reserved_identifiers_and_unsafe_text_are_rejected_before_normalization() {
        for name in [
            "C",
            "r",
            "A1",
            "xFd1",
            "XFD1048576",
            "r1C1",
            "RC",
            "r2C",
            "rc3",
            "K1",
        ] {
            assert!(check(&[binding(name, "1", None)]).is_err());
        }
        for ch in [
            '\0', '\t', '\r', '\n', '\u{85}', '\u{061c}', '\u{200f}', '\u{2028}', '\u{2029}',
            '\u{202e}', '\u{2066}', '\u{2069}', '\u{feff}',
        ] {
            let text = format!("Rate{ch}");
            assert!(check(&[binding(&text, "1", None)]).is_err());
            assert!(check(&[binding("Rate", &format!("=\"{text}\""), None)]).is_err());
            assert!(validate_named_range_graph(&[text], &[], Shadowing::Reject).is_err());
        }
    }

    #[test]
    fn volatile_calls_are_rejected_but_quoted_text_is_inert() -> Result<()> {
        for call in [
            "NOW()",
            "today()",
            "Rand()",
            "RAND ()",
            "RandBetween(1,2)",
            "_xlfn.RANDARRAY(2)",
            "OFFSET(A1,1,0)",
            "INDIRECT(\"A1\")",
            "INFO(\"directory\")",
            "CELL(\"address\",A1)",
        ] {
            let formula = format!("=IF(FALSE,{call},0)");
            assert!(matches!(
                check(&[binding("Total", &formula, None)]),
                Err(Error::Unsupported(_))
            ));
        }
        check(&[binding(
            "Total",
            r#"="Total ""NOW()"" Missing!Secret""#,
            None,
        )])
    }

    #[test]
    fn raw_bytes_and_count_have_inclusive_limits() -> Result<()> {
        let mut formula = format!("\"{}\"", "é".repeat((MAX_FORMULA_BYTES - 2) / 2));
        check(&[binding("Cost", &formula, None)])?;
        formula.push(' ');
        assert!(matches!(
            check(&[binding("Cost", &formula, None)]),
            Err(Error::LimitExceeded(_))
        ));

        let mut entries: Vec<_> = (0..MAX_NAMES)
            .map(|i| binding(&format!("Cost_{i}"), "1", None))
            .collect();
        check(&entries)?;
        entries.push(binding("Extra", "1", None));
        assert!(matches!(check(&entries), Err(Error::LimitExceeded(_))));
        Ok(())
    }

    #[test]
    fn aggregate_bytes_include_identifiers_and_both_scopes() -> Result<()> {
        let mut entries: Vec<_> = (0..MAX_DEFINITION_BYTES / MAX_FORMULA_BYTES)
            .map(|i| {
                let name = format!("Cost_{i}");
                let formula = format!("\"{}\"", "x".repeat(MAX_FORMULA_BYTES - name.len() - 2));
                binding(&name, &formula, (i % 2 == 0).then_some(0))
            })
            .collect();
        check(&entries)?;
        entries.push(binding("Extra", "1", None));
        assert_eq!(
            check(&entries),
            Err(Error::LimitExceeded("defined name bytes".into()))
        );
        Ok(())
    }

    #[test]
    fn diagnostics_never_return_input_text() {
        for formula in [
            "PrivateMarker+",
            "PrivateMarker!X",
            "'PrivateMarker",
            "PrivateMarker(A1)",
            "SUM(PrivateMarker)",
            "INDIRECT(\"PrivateMarker\")",
            "1+\"PrivateMarker\u{202e}\"",
        ] {
            let error = check(&[binding("PrivateMarker", formula, None)]).unwrap_err();
            assert!(!format!("{error:?} {error}").contains("PrivateMarker"));
        }
    }
}
