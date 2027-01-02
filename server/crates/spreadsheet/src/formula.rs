//! Sheet-reference scanning, copy-time rewriting and grid-edit translation for
//! plain Excel formulas.
//!
//! The slice does not evaluate formulas. It guarantees that a formula's sheet
//! qualifiers survive sheet insert and move unchanged, that copying a worksheet
//! keeps the copy's explicit self-references pointing at the copy, and that a
//! row/column insert or delete translates every cell, range, whole-row and
//! whole-column reference on the edited sheet. 3D (`Sheet1:Sheet3!A1`),
//! external (`[Book.xlsx]Sheet1!A1`) and structured (`Table1[Column]`)
//! references are outside the profile and are rejected. String literals and
//! error literals are never mistaken for references, and identifiers that
//! merely look similar to addresses (`LOG10`, `A1_total`, defined names) are
//! left alone.

use std::ops::Range;

use crate::address::CellAddr;
use crate::error::{Error, Result};
use crate::grid::{
    shift_point_for_delete, shift_point_for_insert, shift_range_for_delete, shift_range_for_insert,
    GridEdit,
};
use crate::table::{parse_qualified_structured_ref, parse_unqualified_structured_ref_at};
use crate::value::ERROR_LITERALS;

/// One sheet qualifier found in a formula. `start..end` covers the sheet name
/// token (including surrounding quotes when quoted) but not the trailing `!`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SheetReference {
    /// Decoded sheet name.
    pub sheet: String,
    /// Byte offset of the token start in the formula text.
    pub start: usize,
    /// Byte offset one past the token end.
    pub end: usize,
}

impl SheetReference {
    /// Byte span of the sheet-name token.
    pub fn span(&self) -> Range<usize> {
        self.start..self.end
    }
}

/// Strip surrounding whitespace and one optional leading `=` from caller text.
pub(crate) fn normalize_formula(text: &str) -> &str {
    let trimmed = text.trim();
    trimmed
        .strip_prefix('=')
        .filter(|body| !body.trim_start().starts_with('='))
        .unwrap_or(trimmed)
}

/// True when two Excel sheet names are equal under case folding.
pub(crate) fn sheet_names_equal(left: &str, right: &str) -> bool {
    left.to_lowercase() == right.to_lowercase()
}

pub(crate) fn is_unquoted_sheet_char(character: char) -> bool {
    character.is_alphanumeric()
        || matches!(character, '_' | '.' | '\\')
        || (!character.is_ascii() && !character.is_whitespace())
}

pub(crate) fn skip_double_quoted(formula: &str, start: usize) -> Result<usize> {
    let mut index = start + 1;
    while index < formula.len() {
        let character = formula[index..]
            .chars()
            .next()
            .ok_or_else(|| Error::Invalid("formula text ended unexpectedly".to_owned()))?;
        index += character.len_utf8();
        if character == '"' {
            if formula[index..].starts_with('"') {
                index += 1;
            } else {
                return Ok(index);
            }
        }
    }
    Err(Error::Unsupported(
        "formula contains an unterminated string literal".to_owned(),
    ))
}

pub(crate) fn match_error_literal(formula: &str) -> Option<usize> {
    // Longest match first so `#N/A` cannot shadow a longer literal.
    let mut candidates: Vec<&str> = ERROR_LITERALS.to_vec();
    candidates.sort_by_key(|candidate| std::cmp::Reverse(candidate.len()));
    candidates
        .into_iter()
        .find(|candidate| formula.starts_with(candidate))
        .map(str::len)
}

/// True when the text before a sheet qualifier marks a 3D reference rather
/// than the second endpoint of a range such as `Sheet1!A1:Sheet2!B2`.
fn has_3d_prefix(formula: &str, token_start: usize) -> bool {
    let before = formula[..token_start].trim_end();
    let Some(head) = before.strip_suffix(':') else {
        return false;
    };
    let head = head.trim_end();
    if head.ends_with('\'') {
        return true;
    }
    let token_start_index = head
        .char_indices()
        .rev()
        .find(|(_, character)| {
            !(character.is_alphanumeric()
                || matches!(character, '_' | '$' | '.' | '\\')
                || (!character.is_ascii() && !character.is_whitespace()))
        })
        .map(|(index, character)| index + character.len_utf8())
        .unwrap_or(0);
    let token = &head[token_start_index..];
    let stripped: String = token
        .chars()
        .filter(|character| *character != '$')
        .collect();
    !(CellAddr::from_a1(&stripped).is_ok() && !token.is_empty())
}

/// Scan every sheet qualifier in a formula without evaluating it.
pub fn scan_sheet_references(formula: &str) -> Result<Vec<SheetReference>> {
    let mut references = Vec::new();
    let mut index = 0usize;
    while index < formula.len() {
        let character = formula[index..]
            .chars()
            .next()
            .ok_or_else(|| Error::Invalid("formula text ended unexpectedly".to_owned()))?;
        match character {
            '"' => {
                index = skip_double_quoted(formula, index)?;
            }
            '\'' => {
                let start = index;
                index += 1;
                let mut name = String::new();
                let mut closed = false;
                while index < formula.len() {
                    let inner = formula[index..].chars().next().ok_or_else(|| {
                        Error::Invalid("formula text ended unexpectedly".to_owned())
                    })?;
                    if inner == '\'' {
                        if formula[index + 1..].starts_with('\'') {
                            name.push('\'');
                            index += 2;
                        } else {
                            index += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        name.push(inner);
                        index += inner.len_utf8();
                    }
                }
                if !closed {
                    return Err(Error::Unsupported(
                        "formula contains an unterminated quoted sheet name".to_owned(),
                    ));
                }
                if !formula[index..].starts_with('!') {
                    return Err(Error::Unsupported(
                        "a quoted sheet name in a formula must be followed by '!'".to_owned(),
                    ));
                }
                if name.is_empty() {
                    return Err(Error::Invalid(
                        "formula contains an empty quoted sheet name".to_owned(),
                    ));
                }
                if name.contains('[') || name.contains(']') {
                    return Err(Error::Unsupported(
                        "external workbook references in formulas are not supported".to_owned(),
                    ));
                }
                if name.contains(':') || has_3d_prefix(formula, start) {
                    return Err(Error::Unsupported(
                        "3D sheet references in formulas are not supported".to_owned(),
                    ));
                }
                references.push(SheetReference {
                    sheet: name,
                    start,
                    end: index,
                });
                index += 1;
            }
            '#' => {
                if let Some(length) = match_error_literal(&formula[index..]) {
                    index += length;
                } else {
                    index += 1;
                }
            }
            '[' => {
                let (_, end) = parse_unqualified_structured_ref_at(formula, index)?;
                index = end;
            }
            ']' => {
                return Err(Error::Unsupported(
                    "external workbook and structured references in formulas are not supported"
                        .to_owned(),
                ));
            }
            _ if is_unquoted_sheet_char(character) => {
                let start = index;
                while index < formula.len() {
                    let current = formula[index..].chars().next().ok_or_else(|| {
                        Error::Invalid("formula text ended unexpectedly".to_owned())
                    })?;
                    if is_unquoted_sheet_char(current) {
                        index += current.len_utf8();
                    } else {
                        break;
                    }
                }
                if formula[index..].starts_with('!') {
                    if has_3d_prefix(formula, start) {
                        return Err(Error::Unsupported(
                            "3D sheet references in formulas are not supported".to_owned(),
                        ));
                    }
                    references.push(SheetReference {
                        sheet: formula[start..index].to_owned(),
                        start,
                        end: index,
                    });
                    index += 1;
                } else if formula[index..].starts_with('[') {
                    let table_name = &formula[start..index];
                    let (_, end) = parse_qualified_structured_ref(formula, table_name, index)?;
                    index = end;
                }
            }
            _ => {
                index += character.len_utf8();
            }
        }
    }
    Ok(references)
}

/// Quote a sheet name for an Excel formula, escaping apostrophes.
pub fn quote_sheet_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    out.push('\'');
    for character in name.chars() {
        if character == '\'' {
            out.push('\'');
        }
        out.push(character);
    }
    out.push('\'');
    out
}

/// Rewrite sheet qualifiers equal to `from` so they point at `to`.
///
/// Returns the new formula and the number of replaced qualifiers. Unqualified
/// references and qualifiers to other sheets are left untouched.
pub fn rewrite_sheet_references(formula: &str, from: &str, to: &str) -> Result<(String, usize)> {
    let references = scan_sheet_references(formula)?;
    let replacements: Vec<&SheetReference> = references
        .iter()
        .filter(|reference| sheet_names_equal(&reference.sheet, from))
        .collect();
    if replacements.is_empty() {
        return Ok((formula.to_owned(), 0));
    }
    let quoted = quote_sheet_name(to);
    let mut result = formula.to_owned();
    for reference in replacements.iter().rev() {
        result.replace_range(reference.span(), &quoted);
    }
    Ok((result, replacements.len()))
}

/// One parsed A1 cell reference token, with its `$` anchors.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CellRefToken {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) abs_column: bool,
    pub(crate) column: u32,
    pub(crate) abs_row: bool,
    pub(crate) row: u32,
}

impl CellRefToken {
    pub(crate) fn render(&self, column: u32, row: u32) -> String {
        let mut out = String::with_capacity(12);
        if self.abs_column {
            out.push('$');
        }
        out.push_str(&render_column(column));
        if self.abs_row {
            out.push('$');
        }
        out.push_str(&row.to_string());
        out
    }
}

/// One parsed whole-row (`2:4`) or whole-column (`B:D`) reference token.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WholeRangeToken {
    pub(crate) start: usize,
    /// Byte offset of the `:` separating the two endpoints.
    pub(crate) first_end: usize,
    pub(crate) end: usize,
    pub(crate) abs_start: bool,
    pub(crate) abs_end: bool,
    pub(crate) start_value: u32,
    pub(crate) end_value: u32,
}

/// A sheet qualifier decoded from a quoted or unquoted token, plus the byte
/// offset where the token (quote included) starts.
struct Qualifier {
    name: String,
    start: usize,
}

pub(crate) fn render_column(mut column: u32) -> String {
    let mut letters = Vec::new();
    while column > 0 {
        let remainder = (column - 1) % 26;
        letters.push((b'A' + remainder as u8) as char);
        column = (column - 1) / 26;
    }
    letters.reverse();
    letters.into_iter().collect()
}

pub(crate) fn render_whole(abs: bool, value: u32, rows: bool) -> String {
    let mut out = String::new();
    if abs {
        out.push('$');
    }
    if rows {
        out.push_str(&value.to_string());
    } else {
        out.push_str(&render_column(value));
    }
    out
}

pub(crate) fn is_identifier_continue(character: char) -> bool {
    is_unquoted_sheet_char(character) || character == '$'
}

pub(crate) fn column_from_letters(letters: &str) -> Option<u32> {
    if letters.is_empty()
        || letters.len() > 3
        || !letters.bytes().all(|byte| byte.is_ascii_alphabetic())
    {
        return None;
    }
    let mut column = 0u32;
    for byte in letters.bytes() {
        column = column
            .checked_mul(26)?
            .checked_add(u32::from(byte.to_ascii_uppercase() - b'A') + 1)?;
    }
    (column <= CellAddr::MAX_COLUMN).then_some(column)
}

pub(crate) fn parse_cell_ref_at(formula: &str, pos: usize) -> Option<CellRefToken> {
    let bytes = formula.as_bytes();
    let mut index = pos;
    let abs_column = bytes.get(index) == Some(&b'$');
    if abs_column {
        index += 1;
    }
    let letters_start = index;
    while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
        index += 1;
    }
    let column = column_from_letters(&formula[letters_start..index])?;
    let abs_row = bytes.get(index) == Some(&b'$');
    if abs_row {
        index += 1;
    }
    let digits_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index == digits_start {
        return None;
    }
    let row = formula[digits_start..index].parse::<u32>().ok()?;
    if row == 0 || row > CellAddr::MAX_ROW {
        return None;
    }
    if let Some(next) = formula[index..].chars().next() {
        // `LOG10(` is a function name; `A1_total` is a defined name.
        if is_identifier_continue(next) || next == '(' {
            return None;
        }
    }
    Some(CellRefToken {
        start: pos,
        end: index,
        abs_column,
        column,
        abs_row,
        row,
    })
}

fn whole_range_boundary_ok(formula: &str, end: usize) -> bool {
    match formula[end..].chars().next() {
        None => true,
        Some(next) => !(is_identifier_continue(next) || next == ':' || next == '('),
    }
}

pub(crate) fn parse_whole_row_range(formula: &str, pos: usize) -> Option<WholeRangeToken> {
    let bytes = formula.as_bytes();
    let mut index = pos;
    let abs_start = bytes.get(index) == Some(&b'$');
    if abs_start {
        index += 1;
    }
    let start_digits = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index == start_digits {
        return None;
    }
    let start_value = formula[start_digits..index].parse::<u32>().ok()?;
    let first_end = index;
    if bytes.get(index) != Some(&b':') {
        return None;
    }
    index += 1;
    let abs_end = bytes.get(index) == Some(&b'$');
    if abs_end {
        index += 1;
    }
    let end_digits = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index == end_digits {
        return None;
    }
    let end_value = formula[end_digits..index].parse::<u32>().ok()?;
    if start_value == 0
        || start_value > CellAddr::MAX_ROW
        || end_value == 0
        || end_value > CellAddr::MAX_ROW
        || !whole_range_boundary_ok(formula, index)
    {
        return None;
    }
    Some(WholeRangeToken {
        start: pos,
        first_end,
        end: index,
        abs_start,
        abs_end,
        start_value,
        end_value,
    })
}

pub(crate) fn parse_whole_column_range(formula: &str, pos: usize) -> Option<WholeRangeToken> {
    let bytes = formula.as_bytes();
    let mut index = pos;
    let abs_start = bytes.get(index) == Some(&b'$');
    if abs_start {
        index += 1;
    }
    let start_letters = index;
    while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
        index += 1;
    }
    let start_value = column_from_letters(&formula[start_letters..index])?;
    let first_end = index;
    if bytes.get(index) != Some(&b':') {
        return None;
    }
    index += 1;
    let abs_end = bytes.get(index) == Some(&b'$');
    if abs_end {
        index += 1;
    }
    let end_letters = index;
    while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
        index += 1;
    }
    let end_value = column_from_letters(&formula[end_letters..index])?;
    if !whole_range_boundary_ok(formula, index) {
        return None;
    }
    Some(WholeRangeToken {
        start: pos,
        first_end,
        end: index,
        abs_start,
        abs_end,
        start_value,
        end_value,
    })
}

pub(crate) fn identifier_run_end(formula: &str, start: usize) -> usize {
    let mut index = start;
    while let Some(character) = formula[index..].chars().next() {
        if is_unquoted_sheet_char(character) {
            index += character.len_utf8();
        } else {
            break;
        }
    }
    index
}

/// True for an R1C1-shaped identifier (`R1C1`). Excel stores formulas in A1
/// notation in this profile; translating such a token is not attempted.
pub(crate) fn is_r1c1_reference(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 4 || !matches!(bytes[0], b'R' | b'r') {
        return false;
    }
    let mut index = 1;
    let row_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index == row_start || !matches!(bytes.get(index), Some(b'C' | b'c')) {
        return false;
    }
    index += 1;
    let column_start = index;
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    index > column_start && index == bytes.len()
}

pub(crate) fn parse_quoted_qualifier(formula: &str, quote_start: usize) -> Result<(String, usize)> {
    let mut index = quote_start + 1;
    let mut name = String::new();
    let mut closed = false;
    while index < formula.len() {
        let character = formula[index..]
            .chars()
            .next()
            .ok_or_else(|| Error::Invalid("formula text ended unexpectedly".to_owned()))?;
        if character == '\'' {
            if formula[index + 1..].starts_with('\'') {
                name.push('\'');
                index += 2;
            } else {
                index += 1;
                closed = true;
                break;
            }
        } else {
            name.push(character);
            index += character.len_utf8();
        }
    }
    if !closed || !formula[index..].starts_with('!') {
        return Err(Error::Unsupported(
            "a quoted sheet name in a formula must be followed by '!'".to_owned(),
        ));
    }
    Ok((name, index + 1))
}

/// Parse an optional sheet qualifier immediately after a range colon.
pub(crate) fn parse_qualifier_after_colon(
    formula: &str,
    pos: usize,
) -> Result<(Option<String>, usize)> {
    let Some(first) = formula[pos..].chars().next() else {
        return Ok((None, pos));
    };
    if first == '\'' {
        let (name, after) = parse_quoted_qualifier(formula, pos)?;
        return Ok((Some(name), after));
    }
    if !is_unquoted_sheet_char(first) {
        return Ok((None, pos));
    }
    let run_end = identifier_run_end(formula, pos);
    if formula.as_bytes().get(run_end) == Some(&b'!') {
        Ok((Some(formula[pos..run_end].to_owned()), run_end + 1))
    } else {
        Ok((None, pos))
    }
}

/// Consume a numeric literal so exponents such as `1E5` are not mistaken for
/// the cell reference `E5`.
pub(crate) fn skip_number(formula: &str, start: usize) -> usize {
    let bytes = formula.as_bytes();
    let mut index = start;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
    }
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    }
    if matches!(bytes.get(index), Some(b'e' | b'E')) {
        let mut exponent = index + 1;
        if matches!(bytes.get(exponent), Some(b'+' | b'-')) {
            exponent += 1;
        }
        let digits_start = exponent;
        while exponent < bytes.len() && bytes[exponent].is_ascii_digit() {
            exponent += 1;
        }
        if exponent > digits_start {
            index = exponent;
        }
    }
    if index <= start {
        start + 1
    } else {
        index
    }
}

struct Translation<'a> {
    formula: &'a str,
    formula_sheet: Option<&'a str>,
    edited_sheet: &'a str,
    edit: GridEdit,
    edits: Vec<(Range<usize>, String)>,
    changed_groups: usize,
}

impl<'a> Translation<'a> {
    fn resolve_unqualified(&self, context: &str) -> Result<&'a str> {
        self.formula_sheet.ok_or_else(|| {
            Error::Unsupported(format!(
                "{context} uses an unqualified cell reference; defined names with \
                 sheet-relative references are not translated by row/column edits"
            ))
        })
    }

    fn spill_error() -> Error {
        Error::Unsupported(
            "dynamic-array spill references (#) are not supported for row/column edits".to_owned(),
        )
    }

    fn rewrite_at(&mut self, pos: usize, qualifier: Option<Qualifier>) -> Result<Option<usize>> {
        let formula = self.formula;
        if let Some(first) = parse_cell_ref_at(formula, pos) {
            let group_start = qualifier.as_ref().map_or(first.start, |q| q.start);
            let is_spill = formula.as_bytes().get(first.end) == Some(&b'#');
            if !is_spill && formula.as_bytes().get(first.end) == Some(&b':') {
                let (second_qualifier, second_pos) =
                    parse_qualifier_after_colon(formula, first.end + 1)?;
                if let Some(second) = parse_cell_ref_at(formula, second_pos) {
                    if formula.as_bytes().get(second.end) == Some(&b'#') {
                        return Err(Self::spill_error());
                    }
                    let first_target: &str = match &qualifier {
                        Some(qualifier) => qualifier.name.as_str(),
                        None => self.resolve_unqualified("formula range")?,
                    };
                    let second_target: &str = match &second_qualifier {
                        Some(name) => name.as_str(),
                        None => first_target,
                    };
                    let first_on_edited = sheet_names_equal(first_target, self.edited_sheet);
                    let second_on_edited = sheet_names_equal(second_target, self.edited_sheet);
                    if !sheet_names_equal(first_target, second_target) {
                        if first_on_edited || second_on_edited {
                            return Err(Error::Unsupported(format!(
                                "range {:?} spans different worksheets; row/column edits cannot \
                                 translate it safely",
                                &formula[first.start..second.end]
                            )));
                        }
                        return Ok(Some(second.end));
                    }
                    if !first_on_edited {
                        return Ok(Some(second.end));
                    }
                    if first.row > second.row || first.column > second.column {
                        return Err(Error::Unsupported(format!(
                            "range {:?} has reversed endpoints; row/column edits are refused",
                            &formula[first.start..second.end]
                        )));
                    }
                    let mut start_row = first.row;
                    let mut end_row = second.row;
                    let mut start_column = first.column;
                    let mut end_column = second.column;
                    let mut deleted = false;
                    match self.edit {
                        GridEdit::InsertRows { at, count } => {
                            let (start, end) = shift_range_for_insert(
                                start_row,
                                end_row,
                                at,
                                count,
                                CellAddr::MAX_ROW,
                                "rows",
                            )?;
                            start_row = start;
                            end_row = end;
                        }
                        GridEdit::DeleteRows { at, count } => {
                            match shift_range_for_delete(start_row, end_row, at, count) {
                                Some((start, end)) => {
                                    start_row = start;
                                    end_row = end;
                                }
                                None => deleted = true,
                            }
                        }
                        GridEdit::InsertColumns { at, count } => {
                            let (start, end) = shift_range_for_insert(
                                start_column,
                                end_column,
                                at,
                                count,
                                CellAddr::MAX_COLUMN,
                                "columns",
                            )?;
                            start_column = start;
                            end_column = end;
                        }
                        GridEdit::DeleteColumns { at, count } => {
                            match shift_range_for_delete(start_column, end_column, at, count) {
                                Some((start, end)) => {
                                    start_column = start;
                                    end_column = end;
                                }
                                None => deleted = true,
                            }
                        }
                    }
                    if deleted {
                        self.edits
                            .push((group_start..second.end, "#REF!".to_owned()));
                        self.changed_groups += 1;
                        return Ok(Some(second.end));
                    }
                    let new_first = first.render(start_column, start_row);
                    let new_second = second.render(end_column, end_row);
                    let mut changed = false;
                    if formula[first.start..first.end] != new_first {
                        self.edits.push((first.start..first.end, new_first));
                        changed = true;
                    }
                    if formula[second.start..second.end] != new_second {
                        self.edits.push((second.start..second.end, new_second));
                        changed = true;
                    }
                    if changed {
                        self.changed_groups += 1;
                    }
                    return Ok(Some(second.end));
                }
            }
            // A plain (non-range) cell reference, optionally followed by `#`.
            let token_end = if is_spill { first.end + 1 } else { first.end };
            let target: &str = match &qualifier {
                Some(qualifier) => qualifier.name.as_str(),
                None => self.resolve_unqualified("formula reference")?,
            };
            if !sheet_names_equal(target, self.edited_sheet) {
                return Ok(Some(token_end));
            }
            let mut deleted = false;
            let mut new_row = first.row;
            let mut new_column = first.column;
            match self.edit {
                GridEdit::InsertRows { at, count } => {
                    new_row =
                        shift_point_for_insert(first.row, at, count, CellAddr::MAX_ROW, "rows")?;
                }
                GridEdit::DeleteRows { at, count } => {
                    match shift_point_for_delete(first.row, at, count) {
                        Some(row) => new_row = row,
                        None => deleted = true,
                    }
                }
                GridEdit::InsertColumns { at, count } => {
                    new_column = shift_point_for_insert(
                        first.column,
                        at,
                        count,
                        CellAddr::MAX_COLUMN,
                        "columns",
                    )?;
                }
                GridEdit::DeleteColumns { at, count } => {
                    match shift_point_for_delete(first.column, at, count) {
                        Some(column) => new_column = column,
                        None => deleted = true,
                    }
                }
            }
            if deleted {
                self.edits
                    .push((group_start..token_end, "#REF!".to_owned()));
                self.changed_groups += 1;
                return Ok(Some(token_end));
            }
            let rendered = first.render(new_column, new_row);
            if formula[first.start..first.end] != rendered {
                self.edits.push((first.start..first.end, rendered));
                self.changed_groups += 1;
            }
            return Ok(Some(token_end));
        }

        if let Some(range) = parse_whole_row_range(formula, pos) {
            return self.rewrite_whole_range(pos, qualifier, range, true);
        }
        if let Some(range) = parse_whole_column_range(formula, pos) {
            return self.rewrite_whole_range(pos, qualifier, range, false);
        }
        Ok(None)
    }

    fn rewrite_whole_range(
        &mut self,
        pos: usize,
        qualifier: Option<Qualifier>,
        range: WholeRangeToken,
        rows: bool,
    ) -> Result<Option<usize>> {
        let formula = self.formula;
        let group_start = qualifier.as_ref().map_or(pos, |q| q.start);
        if formula.as_bytes().get(range.end) == Some(&b'#') {
            return Err(Self::spill_error());
        }
        let target: &str = match &qualifier {
            Some(qualifier) => qualifier.name.as_str(),
            None => self.resolve_unqualified("formula whole-row/whole-column range")?,
        };
        if !sheet_names_equal(target, self.edited_sheet) {
            return Ok(Some(range.end));
        }
        let applies = (rows && self.edit.is_rows()) || (!rows && !self.edit.is_rows());
        if !applies {
            return Ok(Some(range.end));
        }
        if range.start_value > range.end_value {
            return Err(Error::Unsupported(format!(
                "range {:?} has reversed endpoints; row/column edits are refused",
                &formula[range.start..range.end]
            )));
        }
        let limit = if rows {
            CellAddr::MAX_ROW
        } else {
            CellAddr::MAX_COLUMN
        };
        let axis = if rows { "rows" } else { "columns" };
        let mut start_value = range.start_value;
        let mut end_value = range.end_value;
        let mut deleted = false;
        match self.edit {
            GridEdit::InsertRows { at, count } | GridEdit::InsertColumns { at, count } => {
                let (start, end) =
                    shift_range_for_insert(start_value, end_value, at, count, limit, axis)?;
                start_value = start;
                end_value = end;
            }
            GridEdit::DeleteRows { at, count } | GridEdit::DeleteColumns { at, count } => {
                match shift_range_for_delete(start_value, end_value, at, count) {
                    Some((start, end)) => {
                        start_value = start;
                        end_value = end;
                    }
                    None => deleted = true,
                }
            }
        }
        if deleted {
            self.edits
                .push((group_start..range.end, "#REF!".to_owned()));
            self.changed_groups += 1;
            return Ok(Some(range.end));
        }
        let new_start = render_whole(range.abs_start, start_value, rows);
        let new_end = render_whole(range.abs_end, end_value, rows);
        let mut changed = false;
        if formula[range.start..range.first_end] != new_start {
            self.edits.push((range.start..range.first_end, new_start));
            changed = true;
        }
        if formula[range.first_end + 1..range.end] != new_end {
            self.edits.push((range.first_end + 1..range.end, new_end));
            changed = true;
        }
        if changed {
            self.changed_groups += 1;
        }
        Ok(Some(range.end))
    }
}

/// Rewrite relative references in a formula by a row/column offset, as a
/// copy-paste or fill operation would.
///
/// `$`-anchored row/column components stay fixed while relative components
/// move by the offset. A reference or range endpoint that leaves the worksheet
/// grid becomes `#REF!` (replacing the whole qualified token). Sheet qualifiers
/// and `$` anchors are preserved; string/error literals, function names and
/// defined-name identifiers keep their bytes. Dynamic-array spill references
/// (`A1#`), R1C1-shaped identifiers and ranges whose endpoints name different
/// sheets are outside the profile and return `Error::Unsupported`.
pub fn shift_formula_references(
    formula: &str,
    row_offset: i64,
    column_offset: i64,
) -> Result<String> {
    let _ = scan_sheet_references(formula)?;
    let mut shift = CopyShift {
        formula,
        row_offset,
        column_offset,
        edits: Vec::new(),
    };
    let mut index = 0usize;
    while index < formula.len() {
        let character = formula[index..]
            .chars()
            .next()
            .ok_or_else(|| Error::Invalid("formula text ended unexpectedly".to_owned()))?;
        match character {
            '"' => {
                index = skip_double_quoted(formula, index)?;
            }
            '\'' => {
                let (name, after) = parse_quoted_qualifier(formula, index)?;
                let consumed = shift.rewrite_at(after, Some(Qualifier { name, start: index }))?;
                index = consumed.unwrap_or(after);
            }
            '#' => {
                if let Some(length) = match_error_literal(&formula[index..]) {
                    index += length;
                } else {
                    index += 1;
                }
            }
            '[' => {
                let (_, end) = parse_unqualified_structured_ref_at(formula, index)?;
                index = end;
            }
            ']' => {
                return Err(Error::Unsupported(
                    "external workbook and structured references are not supported".to_owned(),
                ));
            }
            _ if character == '$' => {
                let consumed = shift.rewrite_at(index, None)?;
                index = consumed.unwrap_or(index + 1);
            }
            _ if is_unquoted_sheet_char(character) => {
                let run_end = identifier_run_end(formula, index);
                if formula.as_bytes().get(run_end) == Some(&b'!') {
                    let name = formula[index..run_end].to_owned();
                    let after = run_end + 1;
                    let consumed =
                        shift.rewrite_at(after, Some(Qualifier { name, start: index }))?;
                    index = consumed.unwrap_or(after);
                } else if formula.as_bytes().get(run_end) == Some(&b'[') {
                    let table_name = &formula[index..run_end];
                    let (_, end) = parse_qualified_structured_ref(formula, table_name, run_end)?;
                    index = end;
                } else if character.is_ascii_digit() || character == '.' {
                    let consumed = shift.rewrite_at(index, None)?;
                    index = consumed.unwrap_or_else(|| skip_number(formula, index));
                } else {
                    match shift.rewrite_at(index, None)? {
                        Some(end) => index = end,
                        None => {
                            let run = &formula[index..run_end];
                            if is_r1c1_reference(run) {
                                return Err(Error::Unsupported(format!(
                                    "R1C1-style reference {run:?} is not supported for \
                                     formula copy offsets"
                                )));
                            }
                            index = run_end;
                        }
                    }
                }
            }
            _ => {
                index += character.len_utf8();
            }
        }
    }
    let mut result = formula.to_owned();
    for (span, replacement) in shift.edits.into_iter().rev() {
        result.replace_range(span, &replacement);
    }
    Ok(result)
}

struct CopyShift<'a> {
    formula: &'a str,
    row_offset: i64,
    column_offset: i64,
    edits: Vec<(Range<usize>, String)>,
}

impl<'a> CopyShift<'a> {
    fn shifted(value: u32, offset: i64, limit: u32) -> Option<u32> {
        let shifted = i64::from(value).checked_add(offset)?;
        if shifted < 1 || shifted > i64::from(limit) {
            None
        } else {
            u32::try_from(shifted).ok()
        }
    }

    fn spill_error() -> Error {
        Error::Unsupported(
            "dynamic-array spill references (#) are not supported for formula copy offsets"
                .to_owned(),
        )
    }

    fn rewrite_at(&mut self, pos: usize, qualifier: Option<Qualifier>) -> Result<Option<usize>> {
        let formula = self.formula;
        if let Some(first) = parse_cell_ref_at(formula, pos) {
            let group_start = qualifier
                .as_ref()
                .map_or(first.start, |qualifier| qualifier.start);
            let is_spill = formula.as_bytes().get(first.end) == Some(&b'#');
            if !is_spill && formula.as_bytes().get(first.end) == Some(&b':') {
                let (second_qualifier, second_pos) =
                    parse_qualifier_after_colon(formula, first.end + 1)?;
                if let Some(second) = parse_cell_ref_at(formula, second_pos) {
                    if formula.as_bytes().get(second.end) == Some(&b'#') {
                        return Err(Self::spill_error());
                    }
                    let first_sheet = qualifier.as_ref().map(|q| q.name.as_str());
                    let second_sheet = second_qualifier.as_deref().or(first_sheet);
                    let same_sheet = match (first_sheet, second_sheet) {
                        (None, None) => true,
                        (Some(left), Some(right)) => sheet_names_equal(left, right),
                        _ => false,
                    };
                    if !same_sheet {
                        return Err(Error::Unsupported(format!(
                            "range {:?} spans different worksheets; formula copy offsets cannot \
                             translate it safely",
                            &formula[first.start..second.end]
                        )));
                    }
                    let first_column = if first.abs_column {
                        Some(first.column)
                    } else {
                        Self::shifted(first.column, self.column_offset, CellAddr::MAX_COLUMN)
                    };
                    let first_row = if first.abs_row {
                        Some(first.row)
                    } else {
                        Self::shifted(first.row, self.row_offset, CellAddr::MAX_ROW)
                    };
                    let second_column = if second.abs_column {
                        Some(second.column)
                    } else {
                        Self::shifted(second.column, self.column_offset, CellAddr::MAX_COLUMN)
                    };
                    let second_row = if second.abs_row {
                        Some(second.row)
                    } else {
                        Self::shifted(second.row, self.row_offset, CellAddr::MAX_ROW)
                    };
                    let (
                        Some(first_column),
                        Some(first_row),
                        Some(second_column),
                        Some(second_row),
                    ) = (first_column, first_row, second_column, second_row)
                    else {
                        self.edits
                            .push((group_start..second.end, "#REF!".to_owned()));
                        return Ok(Some(second.end));
                    };
                    let new_first = first.render(first_column, first_row);
                    let new_second = second.render(second_column, second_row);
                    if formula[first.start..first.end] != new_first {
                        self.edits.push((first.start..first.end, new_first));
                    }
                    if formula[second.start..second.end] != new_second {
                        self.edits.push((second.start..second.end, new_second));
                    }
                    return Ok(Some(second.end));
                }
            }
            let token_end = if is_spill { first.end + 1 } else { first.end };
            let new_column = if first.abs_column {
                Some(first.column)
            } else {
                Self::shifted(first.column, self.column_offset, CellAddr::MAX_COLUMN)
            };
            let new_row = if first.abs_row {
                Some(first.row)
            } else {
                Self::shifted(first.row, self.row_offset, CellAddr::MAX_ROW)
            };
            let (Some(new_column), Some(new_row)) = (new_column, new_row) else {
                self.edits
                    .push((group_start..token_end, "#REF!".to_owned()));
                return Ok(Some(token_end));
            };
            let rendered = first.render(new_column, new_row);
            if formula[first.start..first.end] != rendered {
                self.edits.push((first.start..first.end, rendered));
            }
            return Ok(Some(token_end));
        }

        if let Some(range) = parse_whole_row_range(formula, pos) {
            return self.rewrite_whole_range(pos, qualifier, range, true);
        }
        if let Some(range) = parse_whole_column_range(formula, pos) {
            return self.rewrite_whole_range(pos, qualifier, range, false);
        }
        Ok(None)
    }

    fn rewrite_whole_range(
        &mut self,
        pos: usize,
        qualifier: Option<Qualifier>,
        range: WholeRangeToken,
        rows: bool,
    ) -> Result<Option<usize>> {
        let formula = self.formula;
        let group_start = qualifier.as_ref().map_or(pos, |qualifier| qualifier.start);
        if formula.as_bytes().get(range.end) == Some(&b'#') {
            return Err(Self::spill_error());
        }
        let (offset, limit) = if rows {
            (self.row_offset, CellAddr::MAX_ROW)
        } else {
            (self.column_offset, CellAddr::MAX_COLUMN)
        };
        if offset == 0 {
            return Ok(Some(range.end));
        }
        let new_start = if range.abs_start {
            Some(range.start_value)
        } else {
            Self::shifted(range.start_value, offset, limit)
        };
        let new_end = if range.abs_end {
            Some(range.end_value)
        } else {
            Self::shifted(range.end_value, offset, limit)
        };
        let (Some(new_start), Some(new_end)) = (new_start, new_end) else {
            self.edits
                .push((group_start..range.end, "#REF!".to_owned()));
            return Ok(Some(range.end));
        };
        let rendered_start = render_whole(range.abs_start, new_start, rows);
        let rendered_end = render_whole(range.abs_end, new_end, rows);
        if formula[range.start..range.first_end] != rendered_start {
            self.edits
                .push((range.start..range.first_end, rendered_start));
        }
        if formula[range.first_end + 1..range.end] != rendered_end {
            self.edits
                .push((range.first_end + 1..range.end, rendered_end));
        }
        Ok(Some(range.end))
    }
}

/// Translate every cell, range, whole-row and whole-column reference in a
/// formula for a row/column edit on `edited_sheet`.
///
/// `formula_sheet` is the worksheet the formula belongs to; pass `None` for a
/// workbook-scoped defined-name formula, where unqualified references are
/// sheet-relative and therefore refused. References whose qualifier names a
/// different sheet, string literals, error literals, function names and defined
/// names keep their bytes. Returns the new text and the number of reference
/// groups whose text changed.
pub(crate) fn translate_formula_references(
    formula: &str,
    formula_sheet: Option<&str>,
    edited_sheet: &str,
    edit: GridEdit,
) -> Result<(String, usize)> {
    let _ = scan_sheet_references(formula)?;
    let mut translation = Translation {
        formula,
        formula_sheet,
        edited_sheet,
        edit,
        edits: Vec::new(),
        changed_groups: 0,
    };
    let mut index = 0usize;
    while index < formula.len() {
        let character = formula[index..]
            .chars()
            .next()
            .ok_or_else(|| Error::Invalid("formula text ended unexpectedly".to_owned()))?;
        match character {
            '"' => {
                index = skip_double_quoted(formula, index)?;
            }
            '\'' => {
                let (name, after) = parse_quoted_qualifier(formula, index)?;
                let consumed =
                    translation.rewrite_at(after, Some(Qualifier { name, start: index }))?;
                index = consumed.unwrap_or(after);
            }
            '#' => {
                if let Some(length) = match_error_literal(&formula[index..]) {
                    index += length;
                } else {
                    index += 1;
                }
            }
            '[' => {
                let (_, end) = parse_unqualified_structured_ref_at(formula, index)?;
                index = end;
            }
            ']' => {
                return Err(Error::Unsupported(
                    "external workbook and structured references are not supported".to_owned(),
                ));
            }
            _ if character == '$' => {
                let consumed = translation.rewrite_at(index, None)?;
                index = consumed.unwrap_or(index + 1);
            }
            _ if is_unquoted_sheet_char(character) => {
                let run_end = identifier_run_end(formula, index);
                if formula.as_bytes().get(run_end) == Some(&b'!') {
                    let name = formula[index..run_end].to_owned();
                    let after = run_end + 1;
                    let consumed =
                        translation.rewrite_at(after, Some(Qualifier { name, start: index }))?;
                    index = consumed.unwrap_or(after);
                } else if formula.as_bytes().get(run_end) == Some(&b'[') {
                    let table_name = &formula[index..run_end];
                    let (_, end) = parse_qualified_structured_ref(formula, table_name, run_end)?;
                    index = end;
                } else if character.is_ascii_digit() || character == '.' {
                    let consumed = translation.rewrite_at(index, None)?;
                    index = consumed.unwrap_or_else(|| skip_number(formula, index));
                } else {
                    match translation.rewrite_at(index, None)? {
                        Some(end) => index = end,
                        None => {
                            let run = &formula[index..run_end];
                            if is_r1c1_reference(run) {
                                return Err(Error::Unsupported(format!(
                                    "R1C1-style reference {run:?} is not supported for \
                                     row/column edits"
                                )));
                            }
                            index = run_end;
                        }
                    }
                }
            }
            _ => {
                index += character.len_utf8();
            }
        }
    }
    let mut result = formula.to_owned();
    for (span, replacement) in translation.edits.into_iter().rev() {
        result.replace_range(span, &replacement);
    }
    Ok((result, translation.changed_groups))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(formula: &str) -> Vec<String> {
        match scan_sheet_references(formula) {
            Ok(references) => references
                .into_iter()
                .map(|reference| reference.sheet)
                .collect(),
            Err(error) => panic!("unexpected scan error: {error}"),
        }
    }

    #[test]
    fn finds_plain_and_quoted_qualifiers_and_ignores_literals() {
        assert_eq!(
            names("'Data Set'!B2*2+Summary!B1"),
            vec!["Data Set".to_owned(), "Summary".to_owned()]
        );
        assert_eq!(names("'Lookup''s'!A1"), vec!["Lookup's".to_owned()]);
        assert_eq!(names("'A!B'!C1"), vec!["A!B".to_owned()]);
        assert_eq!(names("IF(A1>0,\"yes!\",\"no\")"), Vec::<String>::new());
        assert_eq!(names("IFERROR(A1/B1,#DIV/0!)"), Vec::<String>::new());
        assert_eq!(
            names("SUM(Sheet1!A1:Sheet2!B2)"),
            vec!["Sheet1".to_owned(), "Sheet2".to_owned()]
        );
        assert_eq!(names("A1#+Sheet1!B1"), vec!["Sheet1".to_owned()]);
        assert_eq!(names("1+2"), Vec::<String>::new());
    }

    #[test]
    fn rejects_unsupported_reference_shapes() {
        for formula in [
            "SUM(Sheet1:Sheet3!A1)",
            "'Sheet 1:Sheet 3'!A1",
            "SUM('Sheet1':'Sheet3'!A1)",
            "[Book.xlsx]Sheet1!A1",
            "'[Book.xlsx]Sheet1'!A1",
            "'unterminated!A1",
            "'Sheet1'",
            "Table1[Amount]!A1",
            "[Book.xlsx]Sheet1",
        ] {
            let result = scan_sheet_references(formula);
            assert!(result.is_err(), "{formula:?} must be rejected");
        }
        assert_eq!(
            names("SUM(Table1[Amount])+[@Qty]+Sheet1!B1"),
            vec!["Sheet1".to_owned()]
        );
    }

    #[test]
    fn rewrites_only_the_source_sheet_and_keeps_other_qualifiers() {
        let formula = "Summary!B1+'Summary'!B2+Summary!A1:Summary!B3+'Data Set'!A1";
        let rewritten = rewrite_sheet_references(formula, "Summary", "Summary (2)");
        assert!(rewritten.is_ok());
        if let Ok((text, count)) = rewritten {
            assert_eq!(count, 4);
            assert_eq!(
                text,
                "'Summary (2)'!B1+'Summary (2)'!B2+'Summary (2)'!A1:'Summary (2)'!B3+'Data Set'!A1"
            );
        }
        let untouched = rewrite_sheet_references("A1+B1", "Summary", "Other");
        assert_eq!(untouched, Ok(("A1+B1".to_owned(), 0)));
        let apostrophe = rewrite_sheet_references("'Lookup''s'!A1", "Lookup's", "Lookup's (2)");
        assert_eq!(apostrophe, Ok(("'Lookup''s (2)'!A1".to_owned(), 1)));
    }

    #[test]
    fn quote_sheet_name_always_quotes_and_doubles_apostrophes() {
        assert_eq!(quote_sheet_name("Summary"), "'Summary'");
        assert_eq!(quote_sheet_name("Bob's Sheet"), "'Bob''s Sheet'");
    }

    use crate::grid::GridEdit;

    fn translate_on_sheet(formula: &str, sheet: &str, edit: GridEdit) -> Result<(String, usize)> {
        translate_formula_references(formula, Some(sheet), sheet, edit)
    }

    #[test]
    fn grid_insert_rows_translates_references_ranges_and_anchors() {
        let edit = GridEdit::InsertRows { at: 3, count: 2 };
        assert_eq!(
            translate_on_sheet("A1+$B$2+C$3+$D$4", "Grid", edit),
            Ok(("A1+$B$2+C$5+$D$6".to_owned(), 2))
        );
        assert_eq!(
            translate_on_sheet("SUM(B2:B5)", "Grid", edit),
            Ok(("SUM(B2:B7)".to_owned(), 1))
        );
        assert_eq!(
            translate_on_sheet("SUM(B1:B2)", "Grid", edit),
            Ok(("SUM(B1:B2)".to_owned(), 0))
        );
        assert_eq!(
            translate_on_sheet("SUM(B3:B4)", "Grid", edit),
            Ok(("SUM(B5:B6)".to_owned(), 1))
        );
        assert_eq!(
            translate_on_sheet("SUM($B$2:$B$4)", "Grid", edit),
            Ok(("SUM($B$2:$B$6)".to_owned(), 1))
        );
        assert_eq!(
            translate_on_sheet("SUM(B2:B2)", "Grid", edit),
            Ok(("SUM(B2:B2)".to_owned(), 0))
        );
        assert_eq!(
            translate_on_sheet("SUM(B3:B3)", "Grid", edit),
            Ok(("SUM(B5:B5)".to_owned(), 1))
        );
    }

    #[test]
    fn grid_delete_rows_applies_range_containment_rules() {
        let edit = GridEdit::DeleteRows { at: 3, count: 2 };
        assert_eq!(
            translate_on_sheet("A1+B2+C3+D4+E5+F6", "Grid", edit),
            Ok(("A1+B2+#REF!+#REF!+E3+F4".to_owned(), 4))
        );
        for (before, after) in [
            ("SUM(B2:B5)", "SUM(B2:B3)"),
            ("SUM(B2:B4)", "SUM(B2:B2)"),
            ("SUM(B3:B5)", "SUM(B3:B3)"),
            ("SUM(B3:B4)", "SUM(#REF!)"),
            ("SUM(B1:B2)", "SUM(B1:B2)"),
            ("SUM(B5:B6)", "SUM(B3:B4)"),
            ("SUM(B2:B6)", "SUM(B2:B4)"),
        ] {
            assert_eq!(
                translate_on_sheet(before, "Grid", edit).map(|(text, _)| text),
                Ok(after.to_owned()),
                "{before}"
            );
        }
    }

    #[test]
    fn grid_columns_translate_whole_row_and_whole_column_ranges() {
        let insert = GridEdit::InsertColumns { at: 3, count: 1 };
        assert_eq!(
            translate_on_sheet("SUM(A:A)+SUM(B:D)+SUM(C1:C5)+SUM(1:2)", "Grid", insert),
            Ok(("SUM(A:A)+SUM(B:E)+SUM(D1:D5)+SUM(1:2)".to_owned(), 2))
        );
        let delete = GridEdit::DeleteColumns { at: 3, count: 1 };
        assert_eq!(
            translate_on_sheet(
                "SUM(B:B)+SUM(B:D)+SUM(C:C)+SUM(C1:C5)+SUM(1:2)",
                "Grid",
                delete
            ),
            Ok((
                "SUM(B:B)+SUM(B:C)+SUM(#REF!)+SUM(#REF!)+SUM(1:2)".to_owned(),
                3
            ))
        );
        let rows = GridEdit::InsertRows { at: 3, count: 2 };
        assert_eq!(
            translate_on_sheet("SUM(B:B)+SUM(2:4)", "Grid", rows),
            Ok(("SUM(B:B)+SUM(2:6)".to_owned(), 1))
        );
        let columns = GridEdit::InsertColumns { at: 3, count: 2 };
        assert_eq!(
            translate_on_sheet("SUM(C:C)+SUM(2:4)", "Grid", columns),
            Ok(("SUM(E:E)+SUM(2:4)".to_owned(), 1))
        );
    }

    #[test]
    fn grid_translation_respects_qualifiers_literals_and_function_names() {
        let rows = GridEdit::InsertRows { at: 3, count: 2 };
        // Formula lives on Data; only references that resolve to the edited
        // Grid sheet move.
        assert_eq!(
            translate_formula_references(
                "'Grid'!B4+Grid!B2+'Data'!B4+Other!B4+SUM('Data'!B2:B5)",
                Some("Data"),
                "Grid",
                rows
            ),
            Ok((
                "'Grid'!B6+Grid!B2+'Data'!B4+Other!B4+SUM('Data'!B2:B5)".to_owned(),
                1
            ))
        );
        assert_eq!(
            translate_formula_references(
                "SUM('Lookup''s'!A1:A2)",
                Some("Data"),
                "Lookup's",
                GridEdit::InsertRows { at: 1, count: 1 }
            ),
            Ok(("SUM('Lookup''s'!A2:A3)".to_owned(), 1))
        );
        let top = GridEdit::InsertRows { at: 1, count: 1 };
        assert_eq!(
            translate_on_sheet(
                "IF(LOG10(A1)>0,\"A1:B2\",\"#REF!\")&A1+IFERROR(A1,#REF!)",
                "Grid",
                top
            ),
            Ok((
                "IF(LOG10(A2)>0,\"A1:B2\",\"#REF!\")&A2+IFERROR(A2,#REF!)".to_owned(),
                3
            ))
        );
        assert_eq!(
            translate_on_sheet("Rate*A1_total+A1", "Grid", top),
            Ok(("Rate*A1_total+A2".to_owned(), 1))
        );
        // Unquoted sheet names may start with a digit; the qualifier is still
        // recognised before the token could be mistaken for a numeric literal.
        assert_eq!(
            translate_formula_references("2026!A1+SUM(2026!B1:B2)", Some("Other"), "2026", top),
            Ok(("2026!A2+SUM(2026!B2:B3)".to_owned(), 2))
        );
        // Single-cell spill references translate while preserving `#` and turn
        // into `#REF!` if the anchor is deleted; range spill syntax and
        // R1C1-style names remain refused.
        assert_eq!(
            translate_on_sheet("A1#+SUM($B$2#)", "Grid", top),
            Ok(("A2#+SUM($B$3#)".to_owned(), 2))
        );
        assert_eq!(
            translate_formula_references(
                "'My Sheet'!B2#+1",
                Some("Data"),
                "My Sheet",
                GridEdit::DeleteRows { at: 2, count: 1 }
            ),
            Ok(("#REF!+1".to_owned(), 1))
        );
        for formula in ["SUM(A1:B2#)", "R1C1+1", "R[1]C[1]"] {
            assert!(
                translate_on_sheet(formula, "Grid", top).is_err(),
                "{formula:?} must be refused"
            );
        }
        // A range whose endpoints name different sheets is not a single-sheet
        // range; a grid edit refuses it rather than guessing.
        assert!(translate_formula_references(
            "SUM(Sheet1!A1:Sheet2!B2)",
            Some("Grid"),
            "Sheet1",
            top
        )
        .is_err());
    }

    #[test]
    fn grid_translation_in_defined_names_requires_qualified_references() {
        let rows = GridEdit::InsertRows { at: 1, count: 1 };
        assert!(
            translate_formula_references("A1+1", None, "Grid", rows).is_err(),
            "unqualified defined-name references are sheet-relative"
        );
        assert!(
            translate_formula_references("SUM(A1:B2)", None, "Grid", rows).is_err(),
            "an unqualified defined-name range is also sheet-relative"
        );
        assert_eq!(
            translate_formula_references("Grid!A1+1", None, "Grid", rows),
            Ok(("Grid!A2+1".to_owned(), 1))
        );
        assert_eq!(
            translate_formula_references("42", None, "Grid", rows),
            Ok(("42".to_owned(), 0))
        );
        assert_eq!(
            translate_formula_references("\"Grid!A1\"", None, "Grid", rows),
            Ok(("\"Grid!A1\"".to_owned(), 0))
        );
        assert_eq!(
            translate_formula_references("'Grid'!$A$1+Other!B2", None, "Grid", rows),
            Ok(("'Grid'!$A$2+Other!B2".to_owned(), 1))
        );
    }

    #[test]
    fn grid_insert_then_matching_delete_restores_untouched_formulas() {
        let formula = "A1+$B$2+SUM(C3:D7)+'Grid'!E4+SUM(F:F)+SUM(2:4)";
        let insert = GridEdit::InsertRows { at: 5, count: 2 };
        let delete = GridEdit::DeleteRows { at: 5, count: 2 };
        let (inserted, insert_count) =
            translate_on_sheet(formula, "Grid", insert).expect("insert translation");
        assert_eq!(insert_count, 1);
        assert_eq!(inserted, "A1+$B$2+SUM(C3:D9)+'Grid'!E4+SUM(F:F)+SUM(2:4)");
        let (restored, delete_count) =
            translate_on_sheet(&inserted, "Grid", delete).expect("delete translation");
        assert_eq!(delete_count, 1);
        assert_eq!(restored, formula);

        let column_formula = "A1+C1+SUM(C3:D7)+SUM(C:C)+SUM(2:4)";
        let insert = GridEdit::InsertColumns { at: 3, count: 2 };
        let delete = GridEdit::DeleteColumns { at: 3, count: 2 };
        let (inserted, _) =
            translate_on_sheet(column_formula, "Grid", insert).expect("column insert");
        let (restored, _) = translate_on_sheet(&inserted, "Grid", delete).expect("column delete");
        assert_eq!(restored, column_formula);
    }

    #[test]
    fn copy_shift_preserves_anchors_qualifiers_and_non_references() {
        assert_eq!(
            shift_formula_references("A1+$A$1+$A1+A$1", 2, 3),
            Ok("D3+$A$1+$A3+D$1".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM(A1:B2)", 1, 1),
            Ok("SUM(B2:C3)".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM($A$1:$B2)", 1, 1),
            Ok("SUM($A$1:$B3)".to_owned())
        );
        assert_eq!(
            shift_formula_references("'Data Set'!$B$2:C4*2", 1, 1),
            Ok("'Data Set'!$B$2:D5*2".to_owned())
        );
        assert_eq!(
            shift_formula_references("'Lookup''s'!A1", 1, 1),
            Ok("'Lookup''s'!B2".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM(A:A)+SUM($B:D)+SUM(1:2)+SUM($3:$4)", 1, 2),
            Ok("SUM(C:C)+SUM($B:F)+SUM(2:3)+SUM($3:$4)".to_owned())
        );
        assert_eq!(
            shift_formula_references(
                "IF(LOG10(B2)>0,\"A1:B2\",\"#REF!\")&Rate+A1_total+#DIV/0!",
                1,
                1
            ),
            Ok("IF(LOG10(C3)>0,\"A1:B2\",\"#REF!\")&Rate+A1_total+#DIV/0!".to_owned())
        );
        assert_eq!(
            shift_formula_references("A1+$A$1", 0, 0),
            Ok("A1+$A$1".to_owned())
        );
    }

    #[test]
    fn copy_shift_turns_out_of_grid_references_into_ref_errors() {
        assert_eq!(
            shift_formula_references("A1+$A$1", -1, 0),
            Ok("#REF!+$A$1".to_owned())
        );
        assert_eq!(
            shift_formula_references("Sheet2!A1", -1, 0),
            Ok("#REF!".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM(A1:B2)", -1, 0),
            Ok("SUM(#REF!)".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM(A1:B2)", 0, -1),
            Ok("SUM(#REF!)".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM(A:A)", 0, -1),
            Ok("SUM(#REF!)".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM(1:1)", -1, 0),
            Ok("SUM(#REF!)".to_owned())
        );
        assert_eq!(
            shift_formula_references("A1", i64::MAX, 0),
            Ok("#REF!".to_owned())
        );
        assert_eq!(
            shift_formula_references("XFD1", 0, 1),
            Ok("#REF!".to_owned())
        );
    }

    #[test]
    fn copy_shift_translates_single_cell_spill_refs_and_refuses_unsupported_shapes() {
        assert_eq!(
            shift_formula_references("A1#+$B$2#+Sheet1!C3#+'My Sheet'!D$4#", 2, 1),
            Ok("B3#+$B$2#+Sheet1!D5#+'My Sheet'!E$4#".to_owned())
        );
        assert_eq!(
            shift_formula_references("Sheet1!A1#+1", -1, 0),
            Ok("#REF!+1".to_owned())
        );
        assert_eq!(
            shift_formula_references("A1#+1", 0, 0),
            Ok("A1#+1".to_owned())
        );
        for formula in [
            "SUM(A1:B2#)",
            "R1C1+1",
            "SUM(Sheet1!A1:Sheet2!B2)",
            "SUM(A1:Sheet2!B2)",
        ] {
            let error = shift_formula_references(formula, 1, 1)
                .expect_err("unsupported shape must be refused");
            assert!(
                error.is_unsupported(),
                "{formula:?} expected Unsupported, got {error:?}"
            );
        }
    }

    #[test]
    fn copy_shift_refuses_unsupported_shapes_even_at_zero_axis() {
        for formula in [
            "SUM(A1:B2#)",
            "R1C1+1",
            "R[1]C[1]",
            "SUM(Sheet1!A1:Sheet2!B2)",
            "Sheet1!A1:Sheet2!B2",
        ] {
            let error = shift_formula_references(formula, 0, 0)
                .expect_err("unsupported shape must be refused at zero offset");
            assert!(
                error.is_unsupported(),
                "{formula:?} expected Unsupported, got {error:?}"
            );
        }
    }

    #[test]
    fn copy_shift_handles_mixed_range_endpoints_and_whole_range_spill_or_zero_axis() {
        assert_eq!(
            shift_formula_references("SUM(A1:B$2)+SUM($A$1:B2)", 2, 3),
            Ok("SUM(D3:E$2)+SUM($A$1:E4)".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM(A:A)+SUM(1:1)", 2, 0),
            Ok("SUM(A:A)+SUM(3:3)".to_owned())
        );
        assert_eq!(
            shift_formula_references("SUM(A:A)+SUM(1:1)", 0, 2),
            Ok("SUM(C:C)+SUM(1:1)".to_owned())
        );
        for formula in ["SUM(A:A#)", "SUM(1:1#)"] {
            let error = shift_formula_references(formula, 1, 1)
                .expect_err("spill operator on whole range must be refused");
            assert!(error.is_unsupported(), "{formula:?}: {error:?}");
        }
    }
}
