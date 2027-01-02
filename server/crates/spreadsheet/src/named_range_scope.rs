//! Checked, in-memory snapshot of workbook and worksheet defined names.
//!
//! Scope is the zero-based OOXML localSheetId, or None for the workbook.
//! Only ASCII letters fold in name keys. Sheet identity follows the workbook.
//! Build a batch for forward references. Every definition is checked
//! in its caller's sheet context before publication, including inactive branches.
//! Resolution returns the authored binding without evaluating cells or expanding
//! text. Sheet edits affect this snapshot only.
//!
//! Static formulas accept direct names, A1 targets and built-in expressions.
//! An explicit Sheet!Name requires a local binding. Dynamic references, lexical
//! bindings, external calls and structured table references are outside this
//! profile. The print area is a single absolute rectangle on its owner.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::eval::{is_builtin, parse_with_bindings, Expr};
use crate::formula::{
    identifier_run_end, is_unquoted_sheet_char, normalize_formula, parse_cell_ref_at,
    parse_qualifier_after_colon, parse_quoted_qualifier, parse_whole_column_range,
    parse_whole_row_range, sheet_names_equal, skip_double_quoted,
};
use crate::formula_audit::parse_range;
use crate::model::MAX_FORMULA_CHARS;
use crate::print_pdf::CellRange;
use crate::value::is_xml_safe_text;
use crate::{
    rewrite_sheet_references, scan_sheet_references, validate_defined_name, validate_sheet_name,
    Error, Limits, Result, ScopedDefinedName, Workbook,
};

pub const PRINT_AREA: &str = "_xlnm.Print_Area";
pub const MAX_NAMES: usize = 4096;
pub const MAX_NAME_DEPTH: usize = 64;
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_VISITS: usize = 262_144;
const PARAMETER_PREFIX: &str = "_xlpm.";

type Scope = Option<usize>;

#[derive(Debug, Clone)]
struct Entry {
    definition: ScopedDefinedName,
    // None inherits the calling sheet. A qualifier selects that sheet's local name only.
    dependencies: BTreeSet<(Scope, String)>,
    area: Option<CellRange>,
}

/// Names are ordered by workbook first, then sheet index and ASCII-folded spelling.
#[derive(Debug, Clone)]
pub struct DefinedNameRegistry {
    sheets: Vec<String>,
    sheet_ids: BTreeMap<String, usize>,
    scopes: BTreeMap<Scope, BTreeMap<String, Entry>>,
    bytes: usize,
    count: usize,
}

impl DefinedNameRegistry {
    /// Validate a complete batch, allowing dependencies on later entries.
    pub fn new(sheets: &[impl AsRef<str>], names: &[ScopedDefinedName]) -> Result<Self> {
        if sheets.is_empty() {
            return Err(Error::Invalid("missing worksheets".into()));
        }
        if sheets.len() > Limits::default().max_sheets || names.len() > MAX_NAMES {
            return Err(Error::LimitExceeded("sheet or defined name count".into()));
        }
        let mut registry = Self {
            sheets: Vec::with_capacity(sheets.len()),
            sheet_ids: BTreeMap::new(),
            scopes: BTreeMap::new(),
            bytes: 0,
            count: 0,
        };
        for (index, sheet) in sheets.iter().enumerate() {
            let sheet = sheet.as_ref();
            check_sheet(sheet)?;
            if registry
                .sheet_ids
                .insert(sheet.to_lowercase(), index)
                .is_some()
            {
                return Err(Error::Conflict("duplicate worksheet".into()));
            }
            registry.sheets.push(sheet.to_owned());
        }
        for name in names {
            registry.add(&name.name, &name.formula, name.local_sheet_id)?;
        }
        registry.validate_graph()?;
        Ok(registry)
    }

    /// Take a bounded snapshot without updating the workbook or its XML.
    pub fn from_workbook(book: &Workbook) -> Result<Self> {
        if book.sheet_count() > Limits::default().max_sheets
            || book
                .meta
                .defined_names
                .as_ref()
                .is_some_and(|xml| xml.len() > MAX_BYTES)
        {
            return Err(Error::LimitExceeded("defined name snapshot".into()));
        }
        let sheets: Vec<_> = book.sheets().iter().map(|sheet| sheet.name()).collect();
        Self::new(&sheets, &book.all_defined_names()?)
    }

    pub fn sheet_names(&self) -> &[String] {
        &self.sheets
    }

    pub fn entries(&self) -> impl Iterator<Item = &ScopedDefinedName> {
        self.scopes
            .values()
            .flat_map(|scope| scope.values().map(|entry| &entry.definition))
    }

    fn sheet(&self, index: usize) -> Result<&str> {
        self.sheets
            .get(index)
            .map(String::as_str)
            .ok_or_else(|| Error::Invalid("unknown localSheetId".into()))
    }

    fn lookup(&self, scope: Scope, key: &str) -> Option<&Entry> {
        self.scopes.get(&scope)?.get(key)
    }

    fn visible(&self, caller: usize, key: &str) -> Option<&Entry> {
        self.lookup(Some(caller), key)
            .or_else(|| self.lookup(None, key))
    }

    /// Look up a single scope without fallback.
    pub fn in_scope(&self, name: &str, scope: Option<usize>) -> Result<Option<&ScopedDefinedName>> {
        if let Some(sheet) = scope {
            self.sheet(sheet)?;
        }
        let key = name_key(name)?;
        Ok(self.lookup(scope, &key).map(|entry| &entry.definition))
    }

    /// A local binding shadows the global binding only on its own sheet.
    pub fn resolve(&self, name: &str, caller: usize) -> Result<Option<&ScopedDefinedName>> {
        self.sheet(caller)?;
        let key = name_key(name)?;
        Ok(self.visible(caller, &key).map(|entry| &entry.definition))
    }

    /// The supported print area is one absolute, sheet-qualified A1 rectangle.
    pub fn print_area(&self, sheet: usize) -> Result<Option<CellRange>> {
        self.sheet(sheet)?;
        Ok(self
            .lookup(Some(sheet), &PRINT_AREA.to_ascii_lowercase())
            .and_then(|e| e.area))
    }

    /// Insert a new binding. Collisions and invalidated dependencies leave the
    /// previous snapshot intact, even when the new name shadows a global.
    pub fn insert(&mut self, name: &str, formula: &str, scope: Option<usize>) -> Result<()> {
        let mut next = self.clone();
        next.add(name, formula, scope)?;
        next.validate_graph()?;
        *self = next;
        Ok(())
    }

    fn add(&mut self, name: &str, formula: &str, scope: Scope) -> Result<()> {
        let owner = scope.map(|id| self.sheet(id)).transpose()?;
        let key = name_key(name)?;
        if self.lookup(scope, &key).is_some() {
            return Err(Error::Conflict(format!(
                "duplicate defined name {name:?} in {scope:?}"
            )));
        }
        let bytes = self
            .bytes
            .checked_add(name.len())
            .and_then(|n| n.checked_add(formula.len()))
            .filter(|n| *n <= MAX_BYTES)
            .ok_or_else(|| Error::LimitExceeded("defined name bytes".into()))?;
        let count = self
            .count
            .checked_add(1)
            .filter(|n| *n <= MAX_NAMES)
            .ok_or_else(|| Error::LimitExceeded("defined name count".into()))?;
        if formula.len() > MAX_FORMULA_CHARS * 4 + 1 {
            return Err(Error::LimitExceeded("defined name formula length".into()));
        }
        if !is_xml_safe_text(formula) {
            return Err(Error::Invalid("XML-unsafe defined name formula".into()));
        }
        let formula = normalize_formula(formula).trim();
        if formula.chars().count() > MAX_FORMULA_CHARS {
            return Err(Error::LimitExceeded("defined name formula length".into()));
        }
        if formula.is_empty() || formula.starts_with('=') {
            return Err(Error::Invalid("invalid defined name formula".into()));
        }
        let (area, dependencies) = if name.eq_ignore_ascii_case(PRINT_AREA) {
            let sheet =
                owner.ok_or_else(|| Error::Invalid("print area requires a sheet".into()))?;
            (Some(print_rectangle(formula, sheet)?), BTreeSet::new())
        } else {
            (None, dependencies(formula, &self.sheet_ids)?)
        };
        let definition = ScopedDefinedName {
            name: name.to_owned(),
            formula: formula.to_owned(),
            local_sheet_id: scope,
        };
        self.scopes.entry(scope).or_default().insert(
            key,
            Entry {
                definition,
                dependencies,
                area,
            },
        );
        self.bytes = bytes;
        self.count = count;
        Ok(())
    }

    /// Rename the sheet and its qualifiers atomically, preserving string literals.
    pub fn rename_sheet(&mut self, index: usize, name: &str) -> Result<()> {
        check_sheet(name)?;
        // Quoting an unchanged qualifier can push a valid formula past its limit.
        if self.sheet(index)? == name {
            return Ok(());
        }
        self.edit_sheet(index, Some(name))
    }

    /// Drop owned locals, shift higher localSheetIds, and replace each reference
    /// to the deleted sheet with a complete Excel #REF! error token.
    pub fn delete_sheet(&mut self, index: usize) -> Result<()> {
        self.edit_sheet(index, None)
    }

    fn edit_sheet(&mut self, index: usize, replacement: Option<&str>) -> Result<()> {
        let old = self.sheet(index)?;
        let mut sheets = self.sheets.clone();
        if let Some(new) = replacement {
            let slot = sheets
                .get_mut(index)
                .ok_or_else(|| Error::Invalid("worksheet index".into()))?;
            *slot = new.to_owned();
        } else {
            // The sheet lookup above verified the index in this exact snapshot.
            sheets.remove(index);
        }
        let mut next = Self::new(&sheets, &[])?;
        for definition in self.entries() {
            let mut scope = definition.local_sheet_id;
            let formula = if let Some(new) = replacement {
                rewrite_sheet_references(&definition.formula, old, new)?.0
            } else {
                if scope == Some(index) {
                    continue;
                }
                if let Some(id) = scope.filter(|id| *id > index) {
                    scope = id.checked_sub(1);
                }
                delete_references(&definition.formula, old)?
            };
            next.add(&definition.name, &formula, scope)?;
        }
        next.validate_graph()?;
        *self = next;
        Ok(())
    }

    fn validate_graph(&self) -> Result<()> {
        let mut walk = Walk {
            remaining: MAX_VISITS,
            ..Walk::default()
        };
        for caller in 0..self.sheets.len() {
            for scope in [None, Some(caller)] {
                if let Some(names) = self.scopes.get(&scope) {
                    // Exact-scope lookups can expose a shadowed global too.
                    for entry in names.values() {
                        self.visit(caller, entry, 0, &mut walk)?;
                    }
                }
            }
        }
        Ok(())
    }

    // Memoize height, not just membership. A shared suffix visited first via a
    // short path must still count in full when reached through a longer path.
    fn visit<'a>(
        &'a self,
        caller: usize,
        entry: &'a Entry,
        depth: usize,
        walk: &mut Walk<'a>,
    ) -> Result<usize> {
        walk.remaining = walk
            .remaining
            .checked_sub(1)
            .ok_or_else(|| Error::LimitExceeded("defined name dependency visits".into()))?;
        let key = entry.definition.name.as_str();
        let node = (caller, entry.definition.local_sheet_id, key);
        if let Some(height) = walk.heights.get(&node) {
            return Ok(*height);
        }
        if !walk.active.insert(node) {
            return Err(Error::Conflict(format!(
                "defined name cycle at {key:?} on sheet {caller}"
            )));
        }
        let level = next_depth(depth)?;
        let mut longest = 0;
        for (sheet, child) in &entry.dependencies {
            let dependency = match sheet {
                Some(_) => self.lookup(*sheet, child),
                None => self.visible(caller, child),
            }
            .ok_or_else(|| Error::Invalid(format!("unknown defined name {child:?}")))?;
            let height = self.visit(sheet.unwrap_or(caller), dependency, level, walk)?;
            longest = longest.max(height);
        }
        let height = next_depth(longest)?;
        walk.active.remove(&node);
        walk.heights.insert(node, height);
        Ok(height)
    }
}

#[derive(Default)]
struct Walk<'a> {
    active: BTreeSet<(usize, Scope, &'a str)>,
    heights: BTreeMap<(usize, Scope, &'a str), usize>,
    remaining: usize,
}

fn next_depth(depth: usize) -> Result<usize> {
    depth
        .checked_add(1)
        .filter(|n| *n <= MAX_NAME_DEPTH)
        .ok_or_else(|| Error::LimitExceeded("defined name depth".into()))
}

fn check_sheet(sheet: &str) -> Result<()> {
    if sheet.len() > 31 * 4 {
        return Err(Error::LimitExceeded("worksheet name length".into()));
    }
    validate_sheet_name(sheet)
}

fn name_key(name: &str) -> Result<String> {
    if name.len() > 255 * 4 {
        return Err(Error::LimitExceeded("defined name length".into()));
    }
    validate_defined_name(name)?;
    let key = name.to_ascii_lowercase();
    // Omitted row or column numbers in RC notation mean the current row/column.
    let rc = key
        .strip_prefix('r')
        .and_then(|s| s.split_once('c'))
        .is_some_and(|(r, c)| r.bytes().chain(c.bytes()).all(|b| b.is_ascii_digit()));
    let reserved = matches!(
        key.as_str(),
        "r" | "c" | "print_area" | "print_titles" | "_filterdatabase"
    ) || [
        "_xlnm.",
        "_xlfn.",
        PARAMETER_PREFIX,
        "_xlws.",
        "_xll.",
        "_xludf.",
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix));
    if rc || (reserved && !name.eq_ignore_ascii_case(PRINT_AREA)) {
        return Err(Error::Invalid(format!("reserved Excel name {name:?}")));
    }
    Ok(key)
}

fn print_rectangle(formula: &str, owner: &str) -> Result<CellRange> {
    let (start, end) =
        parse_range(formula).map_err(|_| Error::Invalid("expected one A1 print area".into()))?;
    if !start
        .sheet
        .as_deref()
        .is_some_and(|sheet| sheet_names_equal(owner, sheet))
        || !start.absolute_column
        || !start.absolute_row
        || !end.absolute_column
        || !end.absolute_row
        || start.address.row() > end.address.row()
        || start.address.column() > end.address.column()
    {
        return Err(Error::Invalid(
            "print area must be absolute, ordered and on its owning sheet".into(),
        ));
    }
    Ok(CellRange::new(start.address, end.address))
}

fn invalid_reference() -> Error {
    Error::Invalid("invalid sheet-qualified reference".into())
}

/// Return the target span after '!', including both range endpoints or a spill
/// suffix. The optional key distinguishes a local name from an A1 target.
fn target(text: &str, sheet: &str) -> Result<(usize, Option<String>)> {
    if let Some(first) = parse_cell_ref_at(text, 0) {
        let rest = text.get(first.end..).ok_or_else(invalid_reference)?;
        if let Some(second) = rest.strip_prefix(':') {
            let (qualifier, pos) = parse_qualifier_after_colon(second, 0)?;
            if qualifier.is_some_and(|other| !sheet_names_equal(&other, sheet)) {
                return Err(invalid_reference());
            }
            let last = parse_cell_ref_at(second, pos).ok_or_else(invalid_reference)?;
            let end = text
                .len()
                .checked_sub(second.len())
                .and_then(|n| n.checked_add(last.end))
                .ok_or_else(invalid_reference)?;
            return Ok((end, None));
        }
        let end = first
            .end
            .checked_add(usize::from(rest.starts_with('#')))
            .ok_or_else(invalid_reference)?;
        return Ok((end, None));
    }
    if let Some(range) =
        parse_whole_row_range(text, 0).or_else(|| parse_whole_column_range(text, 0))
    {
        return Ok((range.end, None));
    }
    let end = identifier_run_end(text, 0);
    let name = text.get(..end).ok_or_else(invalid_reference)?;
    Ok((end, Some(name_key(name)?)))
}

// The shared expression parser handles qualified cells but not Sheet!Local.
// Record such edges separately and substitute a scalar only in the parser
// input. For deletion replace entire affected targets in the authored text.
fn scan_targets(
    formula: &str,
    mut replace: impl FnMut(&str, Option<String>) -> Result<Option<&'static str>>,
) -> Result<String> {
    let mut output = String::new();
    let mut cursor = 0;
    for reference in scan_sheet_references(formula)? {
        if reference.start < cursor {
            continue; // A repeated qualifier on the second endpoint was consumed.
        }
        let prefix = formula
            .get(cursor..reference.start)
            .ok_or_else(invalid_reference)?;
        if prefix.trim_end().ends_with(':') {
            // A range may inherit its first qualifier, never its second.
            return Err(invalid_reference());
        }
        let text = formula
            .get(reference.end..)
            .and_then(|s| s.strip_prefix('!'))
            .ok_or_else(invalid_reference)?;
        let (len, key) = target(text, &reference.sheet)?;
        output.push_str(prefix);
        cursor = formula
            .len()
            .checked_sub(text.len())
            .and_then(|n| n.checked_add(len))
            .ok_or_else(invalid_reference)?;
        if let Some(value) = replace(&reference.sheet, key)? {
            output.push_str(value);
        } else {
            output.push_str(
                formula
                    .get(reference.start..cursor)
                    .ok_or_else(invalid_reference)?,
            );
        }
    }
    output.push_str(formula.get(cursor..).ok_or_else(invalid_reference)?);
    Ok(output)
}

fn delete_references(formula: &str, deleted: &str) -> Result<String> {
    scan_targets(formula, |sheet, _| {
        Ok(sheet_names_equal(sheet, deleted).then_some("#REF!"))
    })
}

// The expression parser strips _xlpm. from both names and call targets.
// Check complete identifier runs while the authored spelling is still available.
fn reject_parameter_tokens(mut text: &str) -> Result<()> {
    while let Some(ch) = text.chars().next() {
        let end = match ch {
            '"' => skip_double_quoted(text, 0)?,
            '\'' => parse_quoted_qualifier(text, 0)?.1,
            _ if is_unquoted_sheet_char(ch) => {
                if text
                    .get(..PARAMETER_PREFIX.len())
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PARAMETER_PREFIX))
                {
                    return Err(Error::Unsupported(
                        "lexical parameter in defined name".into(),
                    ));
                }
                identifier_run_end(text, 0)
            }
            _ => ch.len_utf8(),
        };
        text = text.get(end..).ok_or_else(invalid_reference)?;
    }
    Ok(())
}

fn dependencies(
    formula: &str,
    sheets: &BTreeMap<String, usize>,
) -> Result<BTreeSet<(Scope, String)>> {
    reject_parameter_tokens(formula)?;
    let mut edges = BTreeSet::new();
    let input = scan_targets(formula, |sheet, key| {
        check_sheet(sheet)?;
        let &index = sheets
            .get(&sheet.to_lowercase())
            .ok_or_else(|| Error::Invalid(format!("unknown sheet {sheet:?}")))?;
        if let Some(key) = key {
            edges.insert((Some(index), key));
            return Ok(Some(" 0 "));
        }
        Ok(None)
    })?;
    let root = parse_with_bindings(&input, false).map_err(Error::Invalid)?;
    let mut stack = vec![&root];
    while let Some(expr) = stack.pop() {
        match expr {
            Expr::Name(name) => {
                edges.insert((None, name_key(name)?));
            }
            Expr::Call { name, args } => {
                let upper = name.to_ascii_uppercase();
                let bare = upper.strip_prefix("_XLFN.").unwrap_or(&upper);
                if args.len() > crate::LimitProfile::EXCEL_LTSC_2024.max_arguments {
                    return Err(Error::LimitExceeded(
                        "defined name function arguments".into(),
                    ));
                }
                if !is_builtin(&upper)
                    || matches!(
                        bare,
                        "INDIRECT"
                            | "OFFSET"
                            | "LET"
                            | "LAMBDA"
                            | "ISOMITTED"
                            | "BYCOL"
                            | "BYROW"
                            | "MAKEARRAY"
                            | "MAP"
                            | "REDUCE"
                            | "SCAN"
                            | "CUBEMEMBER"
                            | "CUBEMEMBERPROPERTY"
                            | "CUBEKPIMEMBER"
                            | "CUBERANKEDMEMBER"
                            | "CUBESET"
                            | "CUBESETCOUNT"
                            | "CUBEVALUE"
                            | "CALL"
                            | "REGISTER.ID"
                            | "WEBSERVICE"
                            | "FILTERXML"
                            | "ENCODEURL"
                            | "RTD"
                            | "IMAGE"
                            | "STOCKHISTORY"
                            | "DETECTLANGUAGE"
                            | "TRANSLATE"
                            | "HYPERLINK"
                    )
                {
                    return Err(Error::Unsupported(format!(
                        "non-static or unknown name call {name:?}"
                    )));
                }
                stack.extend(args);
            }
            Expr::Invoke { .. } | Expr::StructuredRef(_) => {
                return Err(Error::Unsupported(
                    "indirect defined name dependency".into(),
                ));
            }
            Expr::Array { values, .. } => stack.extend(values),
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => {
                stack.push(operand);
            }
            Expr::Binary { left, right, .. } => {
                stack.push(right);
                stack.push(left);
            }
            Expr::Reference(_)
            | Expr::SpillRef { .. }
            | Expr::Number(_)
            | Expr::Bool(_)
            | Expr::Text(_)
            | Expr::Error(_)
            | Expr::Missing => {}
        }
    }
    Ok(edges)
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

    #[test]
    fn workbook_snapshot_resolves_local_first_and_preserves_spelling() -> Result<()> {
        let mut book = Workbook::with_sheet_name("North")?;
        book.add_sheet("South")?;
        book.set_defined_name("Rate", "=0.25")?;
        book.set_scoped_defined_name("RATE", "=0.5", Some(1))?;
        let mut names = DefinedNameRegistry::from_workbook(&book)?;
        assert_eq!(
            names.resolve("rAte", 1)?,
            Some(&binding("RATE", "0.5", Some(1)))
        );
        assert_eq!(
            names.resolve("RATE", 0)?,
            Some(&binding("Rate", "0.25", None))
        );
        assert_eq!(names.in_scope("rate", Some(0))?, None);
        assert_eq!(names.resolve("Unknown", 1)?, None);
        assert!(names.resolve("Rate", 2).is_err());
        names.insert("rate", "0.75", Some(0))?;
        for scope in [None, Some(0), Some(1)] {
            assert!(matches!(
                names.insert("RatE", "1", scope),
                Err(Error::Conflict(_))
            ));
        }
        assert_eq!(
            names.entries().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["Rate", "rate", "RATE"]
        );
        assert_eq!(book.sheet_defined_names(0)?, []);
        Ok(())
    }

    #[test]
    fn names_fold_only_ascii_and_reject_reserved_or_ambiguous_spellings() -> Result<()> {
        let mut names = DefinedNameRegistry::new(&["S"], &[])?;
        names.insert("État", "1", None)?;
        names.insert("état", "2", None)?;
        assert_eq!(
            names.resolve("ÉTAT", 0)?.map(|n| n.formula.as_str()),
            Some("1")
        );
        for bad in [
            "",
            " A",
            "A1",
            "XFD1048576",
            "R",
            "c",
            "RC",
            "r2C",
            "R1c1",
            "TRUE",
            "False",
            "x!",
            "_xlnm.Print_Titles",
            "_XLNM.Foo",
            "Print_Area",
            "_FilterDatabase",
            "_Xlfn.Test",
            "_xlpm.X",
            &"a".repeat(256),
        ] {
            assert!(names.insert(bad, "1", None).is_err(), "{bad:?}");
        }
        assert!(names.insert("Foo", "1", Some(usize::MAX)).is_err());
        assert!(DefinedNameRegistry::new(&["S", "s"], &[]).is_err());
        assert_eq!(names.entries().count(), 2);
        Ok(())
    }

    #[test]
    fn print_area_is_owned_absolute_and_follows_its_sheet() -> Result<()> {
        let mut names = DefinedNameRegistry::new(&["A", "Bob's !"], &[])?;
        let area = "'Bob''s !'!$A$2:$Z$9";
        assert!(names.insert(PRINT_AREA, area, None).is_err());
        for bad in [
            "A!$A$1",
            "$A$1",
            "'Bob''s !'!A1:B2",
            "'Bob''s !'!$Z$9:$A$2",
            "'Bob''s !'!$A$2:$XFE$9",
            "SUM(A1)",
            "'Bob''s !'!$A$1,A!$B$1",
        ] {
            assert!(names.insert(PRINT_AREA, bad, Some(1)).is_err(), "{bad}");
        }
        names.insert("_XLNM.Print_area", area, Some(1))?;
        assert!(names.insert(PRINT_AREA, area, Some(1)).is_err());
        assert_eq!(names.print_area(0)?, None);
        names.rename_sheet(1, "O'Brien")?;
        names.delete_sheet(0)?;
        assert_eq!(
            names.print_area(0)?,
            Some(CellRange::parse("A2:Z9").unwrap())
        );
        assert_eq!(
            names.resolve(PRINT_AREA, 0)?.unwrap().formula,
            "'O''Brien'!$A$2:$Z$9"
        );
        Ok(())
    }

    #[test]
    fn sheet_edits_rewrite_complete_targets_only_and_reindex_survivors() -> Result<()> {
        let mut names = DefinedNameRegistry::new(
            &["Old", "Oldest"],
            &[
                binding("Rate", "1", Some(0)),
                binding("Rate", "2", Some(1)),
                binding(PRINT_AREA, "Old!$A$1", Some(0)),
                binding(
                    "Value",
                    r#"=SUM(old!$A1:Old!B$2,'OLD'!A:A,Old!1:2,Old!D5#,Old!Rate,Oldest!C1,"Old!A1",Rate)"#,
                    None,
                ),
            ],
        )?;
        assert!(names.rename_sheet(0, "OLDEST").is_err());
        assert!(names.delete_sheet(2).is_err());
        names.rename_sheet(0, "O'Neil!")?;
        assert_eq!(
            names.resolve("Value", 0)?.unwrap().formula,
            r#"SUM('O''Neil!'!$A1:'O''Neil!'!B$2,'O''Neil!'!A:A,'O''Neil!'!1:2,'O''Neil!'!D5#,'O''Neil!'!Rate,Oldest!C1,"Old!A1",Rate)"#
        );
        names.delete_sheet(0)?;
        assert_eq!(names.sheet_names(), ["Oldest"]);
        assert_eq!(
            names.resolve("Value", 0)?.unwrap().formula,
            r#"SUM(#REF!,#REF!,#REF!,#REF!,#REF!,Oldest!C1,"Old!A1",Rate)"#
        );
        assert_eq!(
            names.resolve("rate", 0)?,
            Some(&binding("Rate", "2", Some(0)))
        );
        assert_eq!(names.entries().count(), 2);
        assert!(names.delete_sheet(0).is_err());
        Ok(())
    }

    #[test]
    fn unchanged_sheet_name_preserves_authored_qualifiers_after_move() -> Result<()> {
        let mut book = Workbook::with_sheet_name("Rates")?;
        book.add_sheet("Summary")?;
        book.set_defined_name("Rate", "RATES!$A$2")?;
        book.set_scoped_defined_name("Rate", "rates!$B$2", Some(0))?;
        book.move_sheet(0, 1)?;
        let reopened = Workbook::from_bytes(&book.to_bytes()?)?;
        let mut names = DefinedNameRegistry::from_workbook(&reopened)?;

        assert!(names.rename_sheet(2, "Rates").is_err());
        names.rename_sheet(1, "Rates")?;
        assert_eq!(names.resolve("Rate", 0)?.unwrap().formula, "RATES!$A$2");
        assert_eq!(names.resolve("Rate", 1)?.unwrap().formula, "rates!$B$2");

        // A case-only change is a real rename, including in the local binding.
        names.rename_sheet(1, "rates")?;
        assert_eq!(names.sheet_names(), ["Summary", "rates"]);
        assert_eq!(names.resolve("Rate", 0)?.unwrap().formula, "'rates'!$A$2");
        assert_eq!(names.resolve("Rate", 1)?.unwrap().formula, "'rates'!$B$2");
        Ok(())
    }

    #[test]
    fn failed_rename_rolls_back_every_entry() -> Result<()> {
        let formula = format!("S!A1&\"{}\"", "x".repeat(MAX_FORMULA_CHARS - 7));
        let mut names = DefinedNameRegistry::new(
            &["S"],
            &[
                binding("Alpha", "S!B2", None),
                binding("Zulu", &formula, Some(0)),
            ],
        )?;
        assert!(matches!(
            names.rename_sheet(0, "Longer"),
            Err(Error::LimitExceeded(_))
        ));
        assert_eq!(names.sheet_names(), ["S"]);
        assert_eq!(names.resolve("Alpha", 0)?.unwrap().formula, "S!B2");
        assert_eq!(names.resolve("Zulu", 0)?.unwrap().formula, formula);
        // Retrying the current name must still fit the exact formula limit.
        names.rename_sheet(0, "S")?;
        assert_eq!(names.resolve("Zulu", 0)?.unwrap().formula, formula);
        Ok(())
    }

    #[test]
    fn lexical_parameter_prefix_is_rejected_only_at_unquoted_token_starts() -> Result<()> {
        let mut names = DefinedNameRegistry::new(
            &["_xlpm.Rate", "Bob's _xlpm.Rate"],
            &[
                binding("Rate", "1", None),
                binding("Tax_xlpm.Rate", "2", None),
            ],
        )?;
        for formula in [
            "_xlpm.Rate",
            "_XLPM.rate",
            "_xlpm.SUM(1,2)",
            "IF(FALSE,_XlPm.Rate,0)",
            r#""_xlpm.Rate"&_xlpm.Rate"#,
        ] {
            assert!(
                matches!(
                    names.insert("Test", formula, None),
                    Err(Error::Unsupported(_))
                ),
                "{formula}"
            );
        }
        names.insert("Literal", r#""_xlpm.Rate""#, None)?;
        names.insert("Escaped", r#""a""_xlpm.Rate""b""#, None)?;
        names.insert("Qualified", "'_xlpm.Rate'!A1+'Bob''s _xlpm.Rate'!B2", None)?;
        names.insert("Embedded", "Tax_xlpm.Rate+Rate", None)?;
        Ok(())
    }

    #[test]
    fn static_formulas_reject_malformed_dynamic_and_unknown_targets() -> Result<()> {
        let mut names = DefinedNameRegistry::new(&["S", "Other"], &[])?;
        names.insert("Base", r#" =IF(TRUE,"Base!A1",BASE(LOG10(1E5),2)) "#, None)?;
        for bad in [
            "",
            " = ",
            "==1",
            "1+",
            "SUM(",
            "\"unclosed",
            "1\u{0}",
            "Missing",
            "Other!Base",
            "Missing!A1",
            "[Book]S!A1",
            "'[Book]S'!A1",
            "S:Other!A1",
            "S!A1:Other!B2",
            "A1:Other!B2",
            "S!$XFE$1",
            "INDIRECT(\"Base\")",
            "OFFSET(A1,1,1)",
            "IF(TRUE,1,_xlfn.WEBSERVICE(\"x\"))",
            "CUBEMEMBER(\"Model\",\"Item\")",
            "_xlfn.CUBEVALUE(\"Model\")",
            "FILTERXML(\"<r/>\",\"/r\")",
            "ENCODEURL(\"x\")",
            "ISOMITTED(Base)",
            "_xlfn.MAP(A1,Base)",
            "BYROW(A1,Base)",
            "BYCOL(A1,Base)",
            "MAKEARRAY(1,1,Base)",
            "REDUCE(0,A1,Base)",
            "SCAN(0,A1,Base)",
            "Custom(Base)",
            "Base ()",
            &"(".repeat(300),
            &"x".repeat(MAX_FORMULA_CHARS + 1),
        ] {
            assert!(names.insert("Test", bad, None).is_err(), "{bad}");
        }
        assert_eq!(names.entries().count(), 1);
        Ok(())
    }

    #[test]
    fn cycles_include_inactive_branches_and_caller_specific_shadowing() -> Result<()> {
        let mut names = DefinedNameRegistry::new(
            &["Main", "Data"],
            &[
                binding("Total", "SUM(Rate,Rate)", None),
                binding("Rate", "2", None),
            ],
        )?;
        assert!(matches!(
            names.insert("Rate", "IF(FALSE,tOtAl,0)", Some(1)),
            Err(Error::Conflict(_))
        ));
        assert_eq!(names.resolve("Rate", 1)?.unwrap().local_sheet_id, None);
        assert!(matches!(
            names.insert("Loop", "-loop%", None),
            Err(Error::Conflict(_))
        ));
        let cycle = [
            binding("First", "Data!Second", Some(0)),
            binding("Second", "Main!First", Some(1)),
        ];
        assert!(matches!(
            DefinedNameRegistry::new(&["Main", "Data"], &cycle),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }

    #[test]
    fn shadowed_workbook_entries_are_still_checked_in_their_own_scope() -> Result<()> {
        let mut names = DefinedNameRegistry::new(&["Sheet"], &[binding("Rate", "1", Some(0))])?;
        assert!(matches!(
            names.insert("RATE", "Unknown", None),
            Err(Error::Invalid(_))
        ));
        assert_eq!(names.in_scope("Rate", None)?, None);
        names.insert("RATE", "Sheet!Rate+1", None)?;
        assert_eq!(
            names.in_scope("Rate", None)?.unwrap().formula,
            "Sheet!Rate+1"
        );
        Ok(())
    }

    #[test]
    fn shared_suffix_counts_toward_depth_even_when_cached() -> Result<()> {
        let mut chain = vec![binding("Node_000", "1", None)];
        for i in 1..MAX_NAME_DEPTH {
            let prev = format!("Node_{:03}", i - 1);
            chain.push(binding(
                &format!("Node_{i:03}"),
                &format!("{prev}+{prev}"),
                None,
            ));
        }
        let mut names = DefinedNameRegistry::new(&["S"], &chain)?;
        let last = &chain.last().unwrap().name;
        assert!(matches!(
            names.insert("Tail", last, None),
            Err(Error::LimitExceeded(_))
        ));
        chain.reverse();
        chain.push(binding("Ahead", &chain[0].name, None));
        assert!(matches!(
            DefinedNameRegistry::new(&["S"], &chain),
            Err(Error::LimitExceeded(_))
        ));
        assert!(matches!(
            DefinedNameRegistry::new(&["S"], &vec![binding("Foo", "1", None); MAX_NAMES + 1]),
            Err(Error::LimitExceeded(_))
        ));
        Ok(())
    }
}
