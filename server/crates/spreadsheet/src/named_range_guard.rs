//! Static admission of user-defined workbook and worksheet names. Supply the
//! complete batch, including forward references. No formula is evaluated.
//!
//! Accept finite literals, ordered A1 rectangles, aliases, arithmetic and a
//! small set of static calls. Check every branch. An explicit Sheet!Name
//! selects only that sheet's local binding. Unqualified names use the caller's
//! local binding first, then workbook scope. Cell contents are outside this graph.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::eval::{parse_with_bindings, Expr, RefShape, MAX_EVAL_VALUE_ELEMENTS};
use crate::formula::{
    identifier_run_end, is_unquoted_sheet_char, normalize_formula, parse_cell_ref_at,
    parse_quoted_qualifier, skip_double_quoted,
};
use crate::formula_audit::volatile_function;
use crate::model::MAX_FORMULA_CHARS;
use crate::named_range_scope::{MAX_NAMES, MAX_NAME_DEPTH};
use crate::value::is_xml_safe_text;
use crate::{
    scan_sheet_references, validate_defined_name, validate_sheet_name, Error, LimitProfile, Limits,
    Result, ScopedDefinedName,
};

/// Inclusive cell budget per expanded definition, counting repeated references.
pub const MAX_RANGE_CELLS: usize = MAX_EVAL_VALUE_ELEMENTS;
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_VISITS: usize = 262_144;

type Scope = Option<usize>;
type Index = BTreeMap<String, usize>;
type Bindings = BTreeMap<Scope, Index>;

/// Validate one user-defined identifier, including Excel's reserved names.
/// This does not establish uniqueness or validate a definition.
pub fn validate_name(name: &str) -> Result<()> {
    name_key(name).map(|_| ())
}

fn name_key(name: &str) -> Result<String> {
    if name.chars().nth(255).is_some() {
        return Err(Error::LimitExceeded("defined name length".into()));
    }
    validate_defined_name(name).map_err(|_| Error::Invalid("invalid defined name".into()))?;
    let key = name.to_lowercase();
    // Either coordinate can be omitted in R1C1 notation (RC, R2C, RC3).
    let rc = key
        .strip_prefix('r')
        .and_then(|rest| rest.split_once('c'))
        .is_some_and(|(row, col)| row.bytes().chain(col.bytes()).all(|b| b.is_ascii_digit()));
    if rc
        || key.contains(r"\\")
        || (!name.is_ascii() && crate::CellAddr::from_a1(&key).is_ok())
        || matches!(
            key.as_str(),
            "r" | "c" | "print_area" | "print_titles" | "_filterdatabase"
        )
        || ["_xlnm.", "_xlfn.", "_xlpm.", "_xlws.", "_xll.", "_xludf."]
            .iter()
            .any(|prefix| key.starts_with(prefix))
    {
        return Err(Error::Invalid("reserved Excel name".into()));
    }
    Ok(key)
}

/// Validate the full inventory against the worksheet order used by localSheetId.
/// Names are case-insensitive within a scope. Check each workbook definition
/// on every caller sheet, including sheets that shadow the definition itself.
pub fn validate_named_ranges(
    sheets: &[impl AsRef<str>],
    definitions: &[ScopedDefinedName],
) -> Result<()> {
    if sheets.is_empty() {
        return Err(Error::Invalid("missing worksheets".into()));
    }
    if sheets.len() > Limits::default().max_sheets || definitions.len() > MAX_NAMES {
        return Err(Error::LimitExceeded(
            "worksheet or defined name count".into(),
        ));
    }
    let mut sheet_ids = Index::new();
    for (id, sheet) in sheets.iter().enumerate() {
        let sheet = sheet.as_ref();
        if sheet.chars().nth(31).is_some() {
            return Err(Error::LimitExceeded("worksheet name length".into()));
        }
        validate_sheet_name(sheet).map_err(|_| Error::Invalid("invalid worksheet name".into()))?;
        if sheet_ids.insert(sheet.to_lowercase(), id).is_some() {
            return Err(Error::Conflict("duplicate worksheet".into()));
        }
    }

    let mut bytes = MAX_BYTES;
    let mut visits = MAX_VISITS;
    let mut bindings = Bindings::new();
    let mut parsed = Vec::with_capacity(definitions.len());
    for (id, definition) in definitions.iter().enumerate() {
        let scope = definition.local_sheet_id;
        if scope.is_some_and(|index| index >= sheets.len()) {
            return Err(Error::Invalid("unknown localSheetId".into()));
        }
        bytes = bytes
            .checked_sub(definition.name.len())
            .and_then(|n| n.checked_sub(definition.formula.len()))
            .ok_or_else(|| Error::LimitExceeded("defined name bytes".into()))?;
        let key = name_key(&definition.name)?;
        if bindings.entry(scope).or_default().insert(key, id).is_some() {
            return Err(Error::Conflict("duplicate defined name in scope".into()));
        }
        let entry = parse_definition(&definition.formula, &sheet_ids)?;
        // Charge every possible (caller, definition) and its outgoing edges
        // before retaining the graph. No cell enumeration or alias expansion.
        let callers = if scope.is_some() { 1 } else { sheets.len() };
        visits = entry
            .edges
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_mul(callers))
            .and_then(|n| visits.checked_sub(n))
            .ok_or_else(|| Error::LimitExceeded("defined name dependency visits".into()))?;
        parsed.push(entry);
    }

    let mut states = BTreeMap::new();
    for caller in 0..sheets.len() {
        for scope in [None, Some(caller)] {
            if let Some(names) = bindings.get(&scope) {
                for &id in names.values() {
                    let root = (caller, id);
                    if !states.contains_key(&root) {
                        visit(root, &bindings, &parsed, &mut states)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct Definition {
    cells: usize,
    edges: Vec<(Scope, String)>,
}

fn invalid_formula() -> Error {
    Error::Invalid("invalid defined name formula".into())
}

// Check the authored tokens before the parser strips lexical parameter
// prefixes. A double quote in a quoted sheet name does not start a string.
fn check_tokens(mut text: &str) -> Result<()> {
    while let Some(ch) = text.chars().next() {
        let end = match ch {
            '"' => skip_double_quoted(text, 0)?,
            '\'' => parse_quoted_qualifier(text, 0)?.1,
            '[' | ']' | '|' => {
                return Err(Error::Unsupported(
                    "external or structured name syntax".into(),
                ))
            }
            _ if is_unquoted_sheet_char(ch) => {
                let end = identifier_run_end(text, 0);
                let token = text.get(..end).ok_or_else(invalid_formula)?;
                if token
                    .get(..6)
                    .is_some_and(|s| s.eq_ignore_ascii_case("_xlpm."))
                {
                    return Err(Error::Unsupported(
                        "lexical parameter in defined name".into(),
                    ));
                }
                end
            }
            _ => ch.len_utf8(),
        };
        text = text.get(end..).ok_or_else(invalid_formula)?;
    }
    Ok(())
}

// The expression parser understands qualified cells but not Sheet!Local.
// Record the latter as edges and leave a scalar operand in the parser input.
// Spaces prevent adjacent malformed tokens from merging into a valid operand.
fn parser_input(text: &str, sheets: &Index, entry: &mut Definition) -> Result<String> {
    let mut input = String::with_capacity(text.len());
    let mut cursor = 0;
    for qualifier in scan_sheet_references(text)? {
        let sheet = sheets
            .get(&qualifier.sheet.to_lowercase())
            .ok_or_else(|| Error::Invalid("unknown worksheet".into()))?;
        let tail = text
            .get(qualifier.end..)
            .and_then(|s| s.strip_prefix('!'))
            .ok_or_else(invalid_formula)?;
        if parse_cell_ref_at(tail, 0).is_some() {
            continue;
        }
        let end = identifier_run_end(tail, 0);
        let name = tail.get(..end).ok_or_else(invalid_formula)?;
        entry.edges.push((Some(*sheet), name_key(name)?));
        input.push_str(
            text.get(cursor..qualifier.start)
                .ok_or_else(invalid_formula)?,
        );
        input.push_str(" 0 ");
        cursor = text
            .len()
            .checked_sub(tail.len())
            .and_then(|n| n.checked_add(end))
            .ok_or_else(invalid_formula)?;
    }
    input.push_str(text.get(cursor..).ok_or_else(invalid_formula)?);
    Ok(input)
}

fn parse_definition(text: &str, sheets: &Index) -> Result<Definition> {
    if text.len() > MAX_FORMULA_CHARS * 4 + 1
        || normalize_formula(text)
            .chars()
            .nth(MAX_FORMULA_CHARS)
            .is_some()
    {
        return Err(Error::LimitExceeded("defined name formula length".into()));
    }
    if !is_xml_safe_text(text) {
        return Err(invalid_formula());
    }
    check_tokens(text)?;
    let mut entry = Definition::default();
    let input = parser_input(text, sheets, &mut entry)?;
    // Binding would fold INDIRECT("A1") into an apparently static reference.
    let root = parse_with_bindings(&input, false).map_err(|_| invalid_formula())?;
    let mut pending = vec![&root];
    while let Some(expr) = pending.pop() {
        match expr {
            Expr::Name(name) => entry.edges.push((None, name_key(name)?)),
            Expr::Reference(reference) => {
                let RefShape::Cells {
                    start_row,
                    end_row,
                    start_column,
                    end_column,
                } = reference.shape
                else {
                    return Err(Error::Unsupported("whole-axis named range".into()));
                };
                let rows = extent(start_row, end_row)?;
                let cols = extent(start_column, end_column)?;
                entry.cells =
                    add_cells(entry.cells, rows.checked_mul(cols).ok_or_else(cell_limit)?)?;
            }
            Expr::Call { name, args } => {
                if volatile_function(name).is_some() {
                    return Err(Error::Unsupported("volatile defined name".into()));
                }
                let count = args.len();
                let valid = match name.to_ascii_uppercase().as_str() {
                    "SUM" | "MIN" | "MAX" | "COUNT" | "COUNTA" | "AVERAGE" | "PRODUCT" | "AND"
                    | "OR" => (1..=LimitProfile::EXCEL_LTSC_2024.max_arguments).contains(&count),
                    "IF" => (2..=3).contains(&count),
                    "ABS" | "NOT" => count == 1,
                    "ROUND" => count == 2,
                    _ => return Err(Error::Unsupported("non-static or unknown name call".into())),
                };
                if !valid {
                    return Err(invalid_formula());
                }
                pending.extend(args);
            }
            Expr::Unary { operand, .. } | Expr::Percent(operand) => pending.push(operand),
            Expr::Binary { left, right, .. } => {
                pending.push(left);
                pending.push(right);
            }
            Expr::Number(_) | Expr::Text(_) | Expr::Bool(_) => {}
            _ => {
                return Err(Error::Unsupported(
                    "unsupported defined name expression".into(),
                ))
            }
        }
    }
    Ok(entry)
}

fn extent(first: u32, last: u32) -> Result<usize> {
    last.checked_sub(first)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(invalid_formula)
}

fn cell_limit() -> Error {
    Error::LimitExceeded("named range cells".into())
}

fn add_cells(total: usize, cells: usize) -> Result<usize> {
    total
        .checked_add(cells)
        .filter(|n| *n <= MAX_RANGE_CELLS)
        .ok_or_else(cell_limit)
}

// The same workbook name can have different dependencies on each sheet.
type Node = (usize, usize); // caller sheet, definition index

#[derive(Clone, Copy)]
struct Cost {
    depth: usize,
    cells: usize,
}

struct Frame<'a> {
    node: Node,
    edges: std::slice::Iter<'a, (Scope, String)>,
    cost: Cost,
}

fn frame(node: Node, parsed: &[Definition]) -> Result<Frame<'_>> {
    let entry = parsed.get(node.1).ok_or_else(invalid_formula)?;
    Ok(Frame {
        node,
        edges: entry.edges.iter(),
        cost: Cost {
            depth: 1,
            cells: entry.cells,
        },
    })
}

fn depth_limit() -> Error {
    Error::LimitExceeded("defined name depth".into())
}

// Iterative DFS. Missing states are unseen, None marks the active path, and
// completed nodes retain their full suffix cost, even across different roots.
fn visit(
    root: Node,
    bindings: &Bindings,
    parsed: &[Definition],
    states: &mut BTreeMap<Node, Option<Cost>>,
) -> Result<()> {
    let mut stack = vec![frame(root, parsed)?];
    states.insert(root, None);
    while let Some(current) = stack.last_mut() {
        let cost = if let Some(&(scope, ref key)) = current.edges.next() {
            let caller = scope.unwrap_or(current.node.0);
            let local = bindings.get(&Some(caller)).and_then(|names| names.get(key));
            let id = match scope {
                Some(_) => local,
                None => local.or_else(|| bindings.get(&None)?.get(key)),
            }
            .ok_or_else(|| Error::Invalid("unresolved defined name".into()))?;
            let child = (caller, *id);
            match states.get(&child) {
                Some(None) => return Err(Error::Conflict("defined name cycle".into())),
                Some(Some(cost)) => *cost,
                None => {
                    if stack.len() >= MAX_NAME_DEPTH {
                        return Err(depth_limit());
                    }
                    states.insert(child, None);
                    stack.push(frame(child, parsed)?);
                    continue;
                }
            }
        } else {
            let done = stack.pop().ok_or_else(invalid_formula)?;
            states.insert(done.node, Some(done.cost));
            done.cost
        };
        if let Some(parent) = stack.last_mut() {
            let depth = cost
                .depth
                .checked_add(1)
                .filter(|n| *n <= MAX_NAME_DEPTH)
                .ok_or_else(depth_limit)?;
            parent.cost.depth = parent.cost.depth.max(depth);
            parent.cost.cells = add_cells(parent.cost.cells, cost.cells)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(name: &str, formula: &str, local_sheet_id: Scope) -> ScopedDefinedName {
        ScopedDefinedName {
            name: name.into(),
            formula: formula.into(),
            local_sheet_id,
        }
    }

    fn check(formula: &str) -> Result<()> {
        validate_named_ranges(&["Data", "Other"], &[binding("Total", formula, None)])
    }

    #[test]
    fn validation_errors_redact_names_and_formula_tokens() {
        for (result, expected) in [
            (validate_name("secret-name"), "invalid defined name"),
            (check("=Data!123_secret"), "invalid defined name"),
            (
                validate_named_ranges(&["secret/sheet"], &[]),
                "invalid worksheet name",
            ),
        ] {
            let error = result.unwrap_err();
            assert!(!error.to_string().contains("secret"));
            assert_eq!(error, Error::Invalid(expected.into()));
        }
    }

    #[test]
    fn identifiers_follow_excel_grid_and_reserved_syntax() -> Result<()> {
        for good in [
            "_Cost.2",
            r"\Sales",
            "收入",
            "A1_rate",
            "R1C1x",
            "XFE1",
            "Report2026",
        ] {
            validate_name(good)?;
        }
        validate_name(&"名".repeat(255))?;
        for bad in [
            "",
            " ",
            "Name ",
            "1Rate",
            ".Sum",
            "bad-name",
            "a b",
            "n\u{202e}",
            "a\0b",
            "A1",
            "K1",
            r"\\share",
            "a01",
            "xfd1048576",
            "$B$2",
            "r1C1",
            "R1048576c16384",
            "RC",
            "r3C",
            "RC2",
            "R",
            "c",
            "R[-1]C",
            "true",
            "FALSE",
            "_XLNM.Print_Area",
            "_xlfn.Sum",
            "_xlpm.X",
            "Print_Titles",
            "_FilterDatabase",
            &"名".repeat(256),
        ] {
            assert!(validate_name(bad).is_err(), "{bad:?}");
        }
        Ok(())
    }

    #[test]
    fn forward_references_quoted_sheets_and_local_shadowing() -> Result<()> {
        validate_named_ranges(
            &["O'Brien !", "Data"],
            &[
                binding("Total", "=SUM('O''Brien !'!rAtE,Data!Rate,Rate)", None),
                binding("Rate", "Data!$A1:B$3", Some(0)),
                binding("Rate", "'O''Brien !'!$XFD$1048576", Some(1)),
                binding("Rate", "42", None),
            ],
        )?;
        check("=SUM(data!$B2:Data!C$3, A1, -2)")?;
        check(r#"IF(TRUE,"Total ""[Book]Data!A1"" NOW()",1)"#)?;
        Ok(())
    }

    #[test]
    fn quoted_sheet_names_cannot_hide_parameter_prefixes() -> Result<()> {
        let sheets = ["Q\"1"];
        let valid = [
            binding("Tax_xlpm.Rate", "1", None),
            binding("Cost", r#"'Q"1'!A1+Tax_xlpm.Rate"#, None),
        ];
        validate_named_ranges(&sheets, &valid)?;
        let hidden = binding("Cost", r#"'Q"1'!A1+_XLPM.SUM(1)"#, None);
        assert!(matches!(
            validate_named_ranges(&sheets, &[hidden]),
            Err(Error::Unsupported(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_invalid_scopes_duplicates_and_unresolved_targets() {
        let global = binding("Rate", "1", None);
        assert!(validate_named_ranges(&[] as &[&str], &[]).is_err());
        assert!(validate_named_ranges(&["Data", "data"], &[]).is_err());
        assert!(validate_named_ranges(&["[Book]Data"], &[]).is_err());
        assert!(validate_named_ranges(&["Data"], &[binding("Cost", "1", Some(1))]).is_err());
        assert!(matches!(
            validate_named_ranges(
                &["Data"],
                &[binding("État", "1", None), binding("état", "2", None)]
            ),
            Err(Error::Conflict(_))
        ));
        // A qualified name cannot silently fall back to workbook scope.
        assert!(
            validate_named_ranges(&["Data"], &[global, binding("Cost", "Data!Rate", None)])
                .is_err()
        );
        assert!(validate_named_ranges(
            &["Data", "Other"],
            &[binding("Rate", "1", Some(0)), binding("Cost", "Rate", None)]
        )
        .is_err());
        for bad in [
            "Unknown",
            "Missing!A1",
            "'Missing'!A1",
            "IF(FALSE,Missing,1)",
        ] {
            assert!(check(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn detects_self_mutual_and_cross_sheet_cycles_in_all_branches() {
        assert!(matches!(
            check("=IF(FALSE,-tOtAl%,A1)"),
            Err(Error::Conflict(_))
        ));
        for cycle in [
            vec![binding("One", "Two", None), binding("Two", "One", None)],
            vec![
                binding("One", "'West side'!Two", Some(0)),
                binding("Two", "SUM(1,EAST!oNE)", Some(1)),
            ],
            vec![
                binding("Cost", "Rate", None),
                binding("Rate", "1", None),
                binding("Rate", "Cost", Some(1)),
            ],
        ] {
            assert!(matches!(
                validate_named_ranges(&["East", "West side"], &cycle),
                Err(Error::Conflict(_))
            ));
        }
    }

    #[test]
    fn refuses_dynamic_volatile_external_and_unparsed_syntax() {
        for bad in [
            "NOW()",
            "today()",
            "Rand()",
            "RANDBETWEEN(1,3)",
            "_xlfn.RANDARRAY(2)",
            "SUM(1,OffSet(A1,0,1))",
            r#"INDIRECT("A1")"#,
            "INFO(1)",
            "CELL(1,A1)",
            "IF(FALSE,_xlfn.NoW(),A1)",
            "RAND ()",
            "_xlpm.SUM(A1)",
            "[Book.xlsx]Data!A1",
            "'[1]Data'!$A$1",
            "'[Book.xlsx]Data'!Cost",
            "SUM(A1,'[1]Data'!B1)",
            "Data:Other!A1",
            "Data!A1:Other!B2",
            "app|topic!item",
            r#"WEBSERVICE("x")"#,
            r#"HYPERLINK("x")"#,
            "RTD(1)",
            "Unknown(A1)",
            "A1#",
            "Table[Cost]",
            "#REF!",
            "A:A",
            "1:2",
            "A0",
            "XFE1",
            "A1:B1048577",
            "B2:A1",
            "Data!$A$",
            "A1:",
            "A1:B2:C3",
            "A1 junk",
            "==A1",
            "",
            "=",
            "\0",
        ] {
            assert!(check(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn cell_budget_includes_every_endpoint_branch_and_alias_occurrence() -> Result<()> {
        check("=Data!$A$1:$J$100000")?;
        for bad in [
            "A1:J100001",
            "A1:XFD1048576",
            "SUM(A1:A1000000,B1)",
            "IF(TRUE,A1,Other!A1:A1000000)",
        ] {
            assert!(matches!(check(bad), Err(Error::LimitExceeded(_))), "{bad}");
        }
        let mut names = vec![
            binding("Half", "A1:A500000", Some(0)),
            binding("Whole", "SUM(Data!Half,Data!Half)", None),
        ];
        validate_named_ranges(&["Data"], &names)?;
        names.push(binding("Extra", "Whole+B1", None));
        assert!(matches!(
            validate_named_ranges(&["Data"], &names),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }

    #[test]
    fn bounds_active_stack_and_memoized_suffix_depth() -> Result<()> {
        for forward in [true, false] {
            let mut chain = Vec::new();
            let mut prev = "A1".to_owned();
            for i in 0..=MAX_NAME_DEPTH {
                let n = if forward { MAX_NAME_DEPTH - i } else { i };
                let name = format!("Node_{n:03}");
                if i == MAX_NAME_DEPTH {
                    validate_named_ranges(&["Data"], &chain)?;
                }
                chain.push(binding(&name, &prev, None));
                prev = name;
            }
            assert!(matches!(
                validate_named_ranges(&["Data"], &chain),
                Err(Error::LimitExceeded(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn preflights_input_and_graph_budgets() {
        assert!(matches!(
            check(&"x".repeat(MAX_FORMULA_CHARS + 1)),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            validate_named_ranges(&["Data"], &vec![binding("Cost", "1", None); MAX_NAMES + 1]),
            Err(Error::LimitExceeded(_))
        ));
        let sheets: Vec<_> = (0..256).map(|i| format!("Sheet{i}")).collect();
        let names: Vec<_> = (0..1025)
            .map(|i| binding(&format!("N_{i}"), "1", None))
            .collect();
        assert!(matches!(
            validate_named_ranges(&sheets, &names),
            Err(Error::LimitExceeded(_))
        ));
    }
}
