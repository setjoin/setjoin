//! Formula expression parser and evaluator for the C02 slice.
//!
//! The parser covers Excel's operator precedence (parentheses, unary `+/-`,
//! postfix `%`, `^`, `* /`, `+ -`, `&` concatenation and comparisons), A1
//! references with `$` anchors, ranges, whole-row/whole-column references,
//! cross-sheet qualifiers (quoted or unquoted), error literals, defined names
//! and function calls. Evaluation ignores cached `<v>` values and computes from
//! literal cells and formulas with explicit Excel-style coercion and error
//! propagation rules.
//!
//! Dynamic array functions use the same dense range reads and budgets as
//! element-wise operators. Unknown functions evaluate to `#NAME?`.

mod array_shape;
mod bonds;
mod continuous;
#[path = "criteria.rs"]
mod criteria;
mod cube;
mod database;
mod discrete;
mod engineering;
mod external;
mod filter_sort;
mod finance;
mod financial;
#[path = "functions_x01.rs"]
pub(crate) mod functions_x01;
#[path = "functions_x06.rs"]
pub(crate) mod functions_x06;
#[path = "functions_x12.rs"]
mod functions_x12;
#[path = "functions_x13.rs"]
pub(crate) mod functions_x13;
#[path = "functions_x14.rs"]
mod functions_x14;
#[path = "functions_x31.rs"]
pub(crate) mod functions_x31;
mod info;
mod lambda;
mod legacy;
pub(crate) mod random_seq;
mod regression;
mod statistics;
mod stats_var;

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::address::CellAddr;
use crate::entity_fields::{resolve_field_ref, EntityAccessPolicy, EntityFieldValue, EntityValue};
use crate::formula::{
    is_unquoted_sheet_char, match_error_literal, parse_cell_ref_at, parse_qualifier_after_colon,
    parse_quoted_qualifier, parse_whole_column_range, parse_whole_row_range, sheet_names_equal,
};
use crate::model::Workbook;
use crate::recalc::CellLocation;
use crate::spill::{SpillDiagnostic, SpillRange, SpillState, MAX_SPILL_CELLS};
use crate::table::{
    parse_qualified_structured_ref, parse_unqualified_structured_ref_at, resolve_structured_ref,
    StructuredRef,
};
use crate::value::{is_supported_error, CellValue, MAX_TEXT_UNITS};

pub(crate) use external::guard_imported_cache;
pub(crate) use info::uses_sheet_layout;
use random_seq::{Generator, RandomStream};

/// Maximum nesting depth accepted while parsing or evaluating one formula.
pub(crate) const MAX_FORMULA_DEPTH: usize = 256;
/// Work budget for one standalone evaluation (expression nodes, range cells
/// and cached defined-name values visited) and for each formula cell evaluated
/// during a recalculation run, so one pathological cell cannot consume the
/// whole run's allowance before recalculation fails closed.
pub(crate) const EVAL_WORK_BUDGET: usize = 4_000_000;
/// Work budget shared by every formula evaluated in one recalculation run.
/// Exceeding it fails the recalculation closed instead of caching partial
/// `#VALUE!` results.
pub(crate) const RECALC_EVAL_WORK_BUDGET: usize = 64_000_000;
/// Hard cap on materialized `Value` elements (range cells, cached defined-name
/// ranges and their clones) per budget, independent of work units so a small
/// formula cannot pin gigabytes of heap while staying under the work budget.
pub(crate) const MAX_EVAL_VALUE_ELEMENTS: usize = 1_000_000;
/// Hard cap on retained defined-name cache payload bytes (exact text/error
/// bytes plus per-element overhead) per evaluation budget. Alias chains over
/// text-heavy ranges must fail closed instead of cloning every payload again
/// within the UTF-16 work budget.
pub(crate) const MAX_NAME_CACHE_BYTES: usize = 8 * 1024 * 1024;

pub(crate) const ERR_DIV0: &str = "#DIV/0!";
pub(crate) const ERR_VALUE: &str = "#VALUE!";
const ERR_REF: &str = "#REF!";
pub(crate) const ERR_NAME: &str = "#NAME?";
pub(crate) const ERR_NA: &str = "#N/A";
pub(crate) const ERR_NUM: &str = "#NUM!";
const ERR_SPILL: &str = "#SPILL!";
const ERR_CALC: &str = "#CALC!";
/// Internal cycle marker; never accepted by `CellValue` or written to OOXML.
const ERR_CYCLE: &str = "#CYCLE!";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Power,
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefShape {
    Cells {
        start_row: u32,
        start_column: u32,
        end_row: u32,
        end_column: u32,
    },
    WholeColumns {
        start: u32,
        end: u32,
    },
    WholeRows {
        start: u32,
        end: u32,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Reference {
    pub(crate) sheet: Option<String>,
    pub(crate) shape: RefShape,
    /// The grid editor leaves a quoted INDIRECT address at its original coordinates.
    pub(crate) literal_indirect: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Expr {
    Number(f64),
    Text(String),
    Bool(bool),
    Error(String),
    Missing,
    Reference(Reference),
    /// Dynamic-array spill-range reference (`A1#`, `Sheet1!A1#`).
    SpillRef {
        sheet: Option<String>,
        row: u32,
        column: u32,
    },
    /// Structured table reference (`Table1[Amount]`, `[@Qty]`, etc.).
    StructuredRef(StructuredRef),
    /// Array literal (`{1,2;3,4}`), stored row-major.
    Array {
        rows: usize,
        cols: usize,
        values: Vec<Expr>,
    },
    /// Explicit implicit-intersection operator (`@expr`).
    ImplicitIntersect(Box<Expr>),
    Name(String),
    Unary {
        negate: bool,
        operand: Box<Expr>,
    },
    Percent(Box<Expr>),
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Call {
        name: String,
        args: Vec<Expr>,
    },
    /// Postfix application of an expression, including a returned closure.
    Invoke {
        callee: Box<Expr>,
        args: Vec<Expr>,
    },
}

impl Drop for Expr {
    fn drop(&mut self) {
        let mut stack = Vec::new();
        detach_expr_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            detach_expr_children(&mut node, &mut stack);
        }
    }
}

fn detach_expr_children(expr: &mut Expr, stack: &mut Vec<Expr>) {
    match expr {
        Expr::Unary { operand, .. } => {
            stack.push(std::mem::replace(operand.as_mut(), Expr::Missing));
        }
        Expr::Percent(operand) | Expr::ImplicitIntersect(operand) => {
            stack.push(std::mem::replace(operand.as_mut(), Expr::Missing));
        }
        Expr::Binary { left, right, .. } => {
            stack.push(std::mem::replace(left.as_mut(), Expr::Missing));
            stack.push(std::mem::replace(right.as_mut(), Expr::Missing));
        }
        Expr::Call { args, .. } => stack.append(args),
        Expr::Invoke { callee, args } => {
            stack.push(std::mem::replace(callee.as_mut(), Expr::Missing));
            stack.append(args);
        }
        Expr::Array { values, .. } => stack.append(values),
        Expr::Number(_)
        | Expr::Text(_)
        | Expr::Bool(_)
        | Expr::Error(_)
        | Expr::Missing
        | Expr::Reference(_)
        | Expr::SpillRef { .. }
        | Expr::StructuredRef(_)
        | Expr::Name(_) => {}
    }
}

/// Parse a formula (with or without its leading `=`) into an AST.
pub(crate) fn parse_formula(text: &str) -> std::result::Result<Expr, String> {
    parse_with_bindings(text, true)
}

/// Comparison must see authored INDIRECT calls before X06 folds literal targets.
pub(crate) fn parse_with_bindings(
    text: &str,
    bind_calls: bool,
) -> std::result::Result<Expr, String> {
    parse_with_options(text, bind_calls, true)
}

pub(crate) fn parse_with_options(
    text: &str,
    bind_calls: bool,
    align_sumif: bool,
) -> std::result::Result<Expr, String> {
    let trimmed = text.trim();
    let formula = trimmed.strip_prefix('=').unwrap_or(trimmed);
    let mut parser = Parser {
        bind_calls,
        align_sumif,
        formula,
        pos: 0,
        depth: 0,
    };
    parser.skip_whitespace();
    if parser.pos >= parser.formula.len() {
        return Err("formula must not be empty".to_owned());
    }
    let expr = parser.parse_binary(1)?;
    parser.skip_whitespace();
    if parser.pos != parser.formula.len() {
        return Err(format!(
            "unexpected trailing formula text at byte {}",
            parser.pos
        ));
    }
    if expr_depth(&expr) > MAX_FORMULA_DEPTH {
        return Err(format!(
            "formula nesting exceeds {MAX_FORMULA_DEPTH} expression levels"
        ));
    }
    Ok(expr)
}

fn expr_depth(expr: &Expr) -> usize {
    let mut stack: Vec<(&Expr, usize)> = vec![(expr, 1)];
    let mut maximum = 0usize;
    while let Some((node, depth)) = stack.pop() {
        maximum = maximum.max(depth);
        match node {
            Expr::Unary { operand, .. }
            | Expr::Percent(operand)
            | Expr::ImplicitIntersect(operand) => {
                stack.push((operand, depth + 1));
            }
            Expr::Binary { left, right, .. } => {
                stack.push((left, depth + 1));
                stack.push((right, depth + 1));
            }
            Expr::Call { args, .. } | Expr::Invoke { args, .. } => {
                if let Expr::Invoke { callee, .. } = node {
                    stack.push((callee, depth + 1));
                }
                for arg in args {
                    stack.push((arg, depth + 1));
                }
            }
            Expr::Array { values, .. } => {
                for value in values {
                    stack.push((value, depth + 1));
                }
            }
            Expr::Number(_)
            | Expr::Text(_)
            | Expr::Bool(_)
            | Expr::Error(_)
            | Expr::Missing
            | Expr::Reference(_)
            | Expr::SpillRef { .. }
            | Expr::StructuredRef(_)
            | Expr::Name(_) => {}
        }
    }
    maximum
}

struct Parser<'a> {
    bind_calls: bool,
    align_sumif: bool,
    formula: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_whitespace(&mut self) {
        while let Some(character) = self.formula[self.pos..].chars().next() {
            if character.is_whitespace() {
                self.pos += character.len_utf8();
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.formula[self.pos..].chars().next()
    }

    fn enter(&mut self) -> std::result::Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_FORMULA_DEPTH {
            return Err(format!(
                "formula nesting exceeds {MAX_FORMULA_DEPTH} expression levels"
            ));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    // Precedence climbing avoids retaining a frame for every unused
    // precedence level at every nested call. All binary operators here
    // are left-associative.
    fn parse_binary(&mut self, minimum: u8) -> std::result::Result<Expr, String> {
        let mut left = self.parse_unary()?;
        let mut wraps = 0;
        loop {
            self.skip_whitespace();
            let rest = &self.formula[self.pos..];
            let (op, precedence, length) = match rest.as_bytes() {
                [b'<', b'>', ..] => (BinaryOp::Ne, 1, 2),
                [b'<', b'=', ..] => (BinaryOp::Le, 1, 2),
                [b'>', b'=', ..] => (BinaryOp::Ge, 1, 2),
                [b'=', ..] => (BinaryOp::Eq, 1, 1),
                [b'<', ..] => (BinaryOp::Lt, 1, 1),
                [b'>', ..] => (BinaryOp::Gt, 1, 1),
                [b'&', ..] => (BinaryOp::Concat, 2, 1),
                [b'+', ..] => (BinaryOp::Add, 3, 1),
                [b'-', ..] => (BinaryOp::Sub, 3, 1),
                [b'*', ..] => (BinaryOp::Mul, 4, 1),
                [b'/', ..] => (BinaryOp::Div, 4, 1),
                [b'^', ..] => (BinaryOp::Power, 5, 1),
                _ => break,
            };
            if precedence < minimum {
                break;
            }
            self.pos += length;
            self.enter()?;
            wraps += 1;
            let right = self.parse_binary(precedence + 1)?;
            left = Expr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        for _ in 0..wraps {
            self.leave();
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> std::result::Result<Expr, String> {
        self.skip_whitespace();
        self.enter()?;
        let result = match self.peek() {
            Some('@') => {
                self.pos += 1;
                self.parse_unary()
                    .map(|operand| Expr::ImplicitIntersect(Box::new(operand)))
            }
            Some(sign @ ('+' | '-')) => {
                self.pos += 1;
                self.parse_unary().map(|operand| Expr::Unary {
                    negate: sign == '-',
                    operand: Box::new(operand),
                })
            }
            _ => self.parse_postfix(),
        };
        self.leave();
        result
    }

    fn parse_postfix(&mut self) -> std::result::Result<Expr, String> {
        let mut value = self.parse_primary()?;
        let mut wraps = 0usize;
        loop {
            self.skip_whitespace();
            let Some(operator @ ('%' | '(')) = self.peek() else {
                break;
            };
            self.pos += 1;
            self.enter()?;
            wraps += 1;
            value = if operator == '%' {
                Expr::Percent(Box::new(value))
            } else {
                Expr::Invoke {
                    callee: Box::new(value),
                    args: self.parse_arguments()?,
                }
            };
        }
        for _ in 0..wraps {
            self.leave();
        }
        Ok(value)
    }

    fn parse_primary(&mut self) -> std::result::Result<Expr, String> {
        self.skip_whitespace();
        self.enter()?;
        let result = self.parse_primary_inner();
        self.leave();
        result
    }

    fn parse_primary_inner(&mut self) -> std::result::Result<Expr, String> {
        let Some(character) = self.peek() else {
            return Err("formula ended unexpectedly".to_owned());
        };
        match character {
            '(' => {
                self.pos += 1;
                let inner = functions_x06::parenthesized(self)?;
                self.skip_whitespace();
                if self.peek() != Some(')') {
                    return Err("missing closing parenthesis".to_owned());
                }
                self.pos += 1;
                Ok(inner)
            }
            '{' => self.parse_array_literal(),
            '"' => self.parse_string_literal().map(Expr::Text),
            '#' => {
                let rest = &self.formula[self.pos..];
                let Some(length) = match_error_literal(rest) else {
                    return Err("unrecognized error literal".to_owned());
                };
                let literal = rest[..length].to_owned();
                self.pos += length;
                Ok(Expr::Error(literal))
            }
            '\'' => {
                let (sheet, after) = parse_quoted_qualifier(self.formula, self.pos)
                    .map_err(|error| error.to_string())?;
                self.pos = after;
                self.parse_reference_shape(Some(sheet))
            }
            '$' => self.parse_reference_shape(None),
            '[' => {
                let (sref, end) = parse_unqualified_structured_ref_at(self.formula, self.pos)
                    .map_err(|error| error.to_string())?;
                self.pos = end;
                Ok(Expr::StructuredRef(sref))
            }
            '0'..='9' | '.' => {
                let run_end = crate::formula::identifier_run_end(self.formula, self.pos);
                if self.formula.as_bytes().get(run_end) == Some(&b'!') {
                    let sheet = self.formula[self.pos..run_end].to_owned();
                    self.pos = run_end + 1;
                    return self.parse_reference_shape(Some(sheet));
                }
                if character.is_ascii_digit() {
                    if let Some(range) = parse_whole_row_range(self.formula, self.pos) {
                        self.pos = range.end;
                        return Ok(Expr::Reference(Reference {
                            literal_indirect: false,
                            sheet: None,
                            shape: RefShape::WholeRows {
                                start: range.start_value,
                                end: range.end_value,
                            },
                        }));
                    }
                }
                self.parse_number()
            }
            _ if is_unquoted_sheet_char(character) => {
                let run_end = crate::formula::identifier_run_end(self.formula, self.pos);
                if self.formula.as_bytes().get(run_end) == Some(&b'!') {
                    let sheet = self.formula[self.pos..run_end].to_owned();
                    self.pos = run_end + 1;
                    return self.parse_reference_shape(Some(sheet));
                }
                if self.formula.as_bytes().get(run_end) == Some(&b'(') {
                    let name = lambda::identifier(&self.formula[self.pos..run_end], true);
                    self.pos = run_end + 1;
                    let mut args = self.parse_arguments()?;
                    if let Some(spill) = stored_spill_reference(&name, &args) {
                        return Ok(spill);
                    }
                    if self.align_sumif && name.eq_ignore_ascii_case("SUMIF") {
                        functions_x01::align_sum_range(&mut args);
                    }
                    return Ok(if self.bind_calls {
                        functions_x31::bind_aggregate(&name, &mut args);
                        functions_x06::bind_call(name, args)
                    } else {
                        Expr::Call { name, args }
                    });
                }
                if self.formula.as_bytes().get(run_end) == Some(&b'[') {
                    let table_name = self.formula[self.pos..run_end].to_owned();
                    let (sref, end) =
                        parse_qualified_structured_ref(self.formula, &table_name, run_end)
                            .map_err(|error| error.to_string())?;
                    self.pos = end;
                    return Ok(Expr::StructuredRef(sref));
                }
                let identifier = &self.formula[self.pos..run_end];
                if identifier.eq_ignore_ascii_case("TRUE") {
                    self.pos = run_end;
                    return Ok(Expr::Bool(true));
                }
                if identifier.eq_ignore_ascii_case("FALSE") {
                    self.pos = run_end;
                    return Ok(Expr::Bool(false));
                }
                self.parse_reference_or_name(run_end)
            }
            _ => Err(format!("unexpected character {character:?} in formula")),
        }
    }

    fn parse_string_literal(&mut self) -> std::result::Result<String, String> {
        let mut index = self.pos + 1;
        let mut text = String::new();
        while index < self.formula.len() {
            let character = self.formula[index..]
                .chars()
                .next()
                .ok_or_else(|| "formula text ended unexpectedly".to_owned())?;
            index += character.len_utf8();
            if character == '"' {
                if self.formula[index..].starts_with('"') {
                    text.push('"');
                    index += 1;
                } else {
                    if text.encode_utf16().count() > MAX_TEXT_UNITS {
                        return Err(format!(
                            "string literal exceeds {MAX_TEXT_UNITS} UTF-16 code units"
                        ));
                    }
                    self.pos = index;
                    return Ok(text);
                }
            } else {
                text.push(character);
            }
        }
        Err("unterminated string literal".to_owned())
    }

    fn parse_number(&mut self) -> std::result::Result<Expr, String> {
        let start = self.pos;
        let bytes = self.formula.as_bytes();
        let mut index = start;
        let mut saw_digits = false;
        if bytes.get(index) == Some(&b'.') {
            index += 1;
        }
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
            saw_digits = true;
        }
        if bytes.get(index) == Some(&b'.') {
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_digit() {
                index += 1;
                saw_digits = true;
            }
        }
        if !saw_digits {
            return Err("invalid numeric literal".to_owned());
        }
        if matches!(bytes.get(index), Some(b'e' | b'E')) {
            let mut exponent = index + 1;
            if matches!(bytes.get(exponent), Some(b'+' | b'-')) {
                exponent += 1;
            }
            let exponent_digits = exponent;
            while exponent < bytes.len() && bytes[exponent].is_ascii_digit() {
                exponent += 1;
            }
            if exponent > exponent_digits {
                index = exponent;
            }
        }
        if let Some(next) = self.formula[index..].chars().next() {
            if crate::formula::is_identifier_continue(next) || next == '(' {
                return Err(format!("invalid numeric literal followed by {next:?}"));
            }
        }
        let text = &self.formula[start..index];
        let number: f64 = text
            .parse()
            .map_err(|_| format!("invalid numeric literal {text:?}"))?;
        if !number.is_finite() {
            return Err("numeric literal must be finite".to_owned());
        }
        self.pos = index;
        Ok(Expr::Number(number))
    }

    fn parse_arguments(&mut self) -> std::result::Result<Vec<Expr>, String> {
        let mut args = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(')') {
            self.pos += 1;
            return Ok(args);
        }
        loop {
            self.skip_whitespace();
            match self.peek() {
                Some(',') | Some(')') => args.push(Expr::Missing),
                None => return Err("unterminated function call".to_owned()),
                _ => args.push(self.parse_binary(1)?),
            }
            self.skip_whitespace();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                }
                Some(')') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("expected ',' or ')' in function call".to_owned()),
            }
        }
        Ok(args)
    }

    fn parse_reference_or_name(&mut self, run_end: usize) -> std::result::Result<Expr, String> {
        let start = self.pos;
        if parse_cell_ref_at(self.formula, start).is_some() {
            return self.parse_reference_shape(None);
        }
        if let Some(range) = parse_whole_row_range(self.formula, start) {
            self.pos = range.end;
            return Ok(Expr::Reference(Reference {
                literal_indirect: false,
                sheet: None,
                shape: RefShape::WholeRows {
                    start: range.start_value,
                    end: range.end_value,
                },
            }));
        }
        if let Some(range) = parse_whole_column_range(self.formula, start) {
            self.pos = range.end;
            return Ok(Expr::Reference(Reference {
                literal_indirect: false,
                sheet: None,
                shape: RefShape::WholeColumns {
                    start: range.start_value,
                    end: range.end_value,
                },
            }));
        }
        let identifier = lambda::identifier(&self.formula[start..run_end], false);
        self.pos = run_end;
        Ok(Expr::Name(identifier))
    }

    fn parse_array_literal(&mut self) -> std::result::Result<Expr, String> {
        self.pos += 1; // consume '{'
        self.skip_whitespace();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(Expr::Array {
                rows: 0,
                cols: 0,
                values: Vec::new(),
            });
        }
        let mut values = Vec::new();
        let mut rows = 0usize;
        let mut expected_cols: Option<usize> = None;
        loop {
            let mut row_cols = 0usize;
            loop {
                self.skip_whitespace();
                if matches!(self.peek(), Some(',' | ';' | '}') | None) {
                    return Err("missing element in array literal".to_owned());
                }
                values.push(self.parse_unary()?);
                row_cols += 1;
                if values.len() > MAX_SPILL_CELLS {
                    return Err("array literal exceeds maximum spill cell limit".to_owned());
                }
                self.skip_whitespace();
                match self.peek() {
                    Some(',') => {
                        self.pos += 1;
                    }
                    Some(';' | '}') => break,
                    _ => return Err("expected ',', ';' or '}' in array literal".to_owned()),
                }
            }
            rows += 1;
            match expected_cols {
                None => expected_cols = Some(row_cols),
                Some(cols) if cols != row_cols => {
                    return Err("array literal rows must have equal column counts".to_owned());
                }
                Some(_) => {}
            }
            match self.peek() {
                Some(';') => {
                    self.pos += 1;
                }
                Some('}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("unterminated array literal".to_owned()),
            }
        }
        Ok(Expr::Array {
            rows,
            cols: expected_cols.unwrap_or(0),
            values,
        })
    }

    fn parse_reference_shape(
        &mut self,
        sheet: Option<String>,
    ) -> std::result::Result<Expr, String> {
        let start = self.pos;
        if let Some(first) = parse_cell_ref_at(self.formula, start) {
            if self.formula.as_bytes().get(first.end) == Some(&b'#') {
                self.pos = first.end + 1;
                return Ok(Expr::SpillRef {
                    sheet,
                    row: first.row,
                    column: first.column,
                });
            }
            let mut end_row = first.row;
            let mut end_column = first.column;
            let mut next = first.end;
            if self.formula.as_bytes().get(first.end) == Some(&b':') {
                let (second_sheet, second_pos) =
                    parse_qualifier_after_colon(self.formula, first.end + 1)
                        .map_err(|error| error.to_string())?;
                let second = parse_cell_ref_at(self.formula, second_pos)
                    .ok_or_else(|| "invalid range endpoint".to_owned())?;
                if self.formula.as_bytes().get(second.end) == Some(&b'#') {
                    return Err("spill operator (#) cannot be applied to a range".to_owned());
                }
                if let Some(second_sheet) = second_sheet {
                    let same = match &sheet {
                        Some(first_sheet) => sheet_names_equal(first_sheet, &second_sheet),
                        None => false,
                    };
                    if !same {
                        self.pos = second.end;
                        return Ok(Expr::Error(ERR_REF.to_owned()));
                    }
                }
                end_row = second.row;
                end_column = second.column;
                next = second.end;
            }
            self.pos = next;
            return Ok(Expr::Reference(Reference {
                literal_indirect: false,
                sheet,
                shape: RefShape::Cells {
                    start_row: first.row,
                    start_column: first.column,
                    end_row,
                    end_column,
                },
            }));
        }
        if let Some(range) = parse_whole_row_range(self.formula, start) {
            if self.formula.as_bytes().get(range.end) == Some(&b'#') {
                return Err("spill operator (#) cannot be applied to a whole-row range".to_owned());
            }
            self.pos = range.end;
            return Ok(Expr::Reference(Reference {
                literal_indirect: false,
                sheet,
                shape: RefShape::WholeRows {
                    start: range.start_value,
                    end: range.end_value,
                },
            }));
        }
        if let Some(range) = parse_whole_column_range(self.formula, start) {
            if self.formula.as_bytes().get(range.end) == Some(&b'#') {
                return Err(
                    "spill operator (#) cannot be applied to a whole-column range".to_owned(),
                );
            }
            self.pos = range.end;
            return Ok(Expr::Reference(Reference {
                literal_indirect: false,
                sheet,
                shape: RefShape::WholeColumns {
                    start: range.start_value,
                    end: range.end_value,
                },
            }));
        }
        Err("invalid cell or range reference".to_owned())
    }
}

/// Excel stores A1# as a call. Give dependency collection and reference
/// consumers the same node for either spelling, retaining the authored text.
fn stored_spill_reference(name: &str, args: &[Expr]) -> Option<Expr> {
    if !name.eq_ignore_ascii_case("_xlfn.ANCHORARRAY") {
        return None;
    }
    // Grid deletion replaces the qualified argument, leaving the wrapper.
    if matches!(args, [Expr::Error(error)] if error == ERR_REF) {
        return Some(Expr::Error(ERR_REF.to_owned()));
    }
    let [Expr::Reference(reference)] = args else {
        return None;
    };
    let RefShape::Cells {
        start_row,
        start_column,
        end_row,
        end_column,
    } = reference.shape
    else {
        return None;
    };
    if start_row != end_row || start_column != end_column {
        return None;
    }
    Some(Expr::SpillRef {
        sheet: reference.sheet.clone(),
        row: start_row,
        column: start_column,
    })
}

/// Coordinates of a range reference kept alongside sparse items so
/// aggregates stay sparse while dynamic-array/spill/implicit-intersection
/// contexts can materialize the exact 2D rectangle (including blank cells).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RangeOrigin {
    pub(crate) sheet: usize,
    pub(crate) row_start: u32,
    pub(crate) row_end: u32,
    pub(crate) column_start: u32,
    pub(crate) column_end: u32,
}

/// Result of evaluating one expression node.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Value {
    Empty,
    /// Index into the current evaluation's closure arena. Never serialized.
    Lambda(usize),
    Number(f64),
    Text(String),
    Bool(bool),
    Error(String),
    #[allow(dead_code)]
    Range(Vec<Value>),
    /// Unevaluated multi-cell range carrying its coordinates so aggregates stay
    /// sparse (safe on `SUM(A:A)`) while array/spill/implicit-intersection
    /// contexts can inspect or materialize the 2D shape.
    RangeRef {
        origin: RangeOrigin,
        // Entries are sparse, in worksheet order, including any spill followers.
        addresses: Vec<CellAddr>,
        items: Vec<Value>,
    },
    /// Rectangular 2D dynamic array stored row-major (`rows * cols == values.len()`).
    Array {
        rows: usize,
        cols: usize,
        values: Vec<Value>,
        origin: Option<RangeOrigin>,
    },
    /// A scalar read through a single-cell reference. Operators and scalar
    /// functions dereference it, while aggregate functions preserve reference
    /// semantics (ignoring empty/text/boolean items for SUM/AVERAGE/COUNT and
    /// not coercing direct literals the same way).
    Reference(Box<Value>, Option<(usize, CellAddr)>),
}

/// Top-level result of evaluating a formula cell for the recalculation engine.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum EvalOutput {
    Scalar(CellValue),
    Array {
        rows: u32,
        cols: u32,
        values: Vec<CellValue>,
    },
    /// Target range overflows the worksheet grid boundary relative to the anchor.
    BoundaryOverflow {
        rows: u32,
        cols: u32,
    },
    /// Empty dynamic array (`0x0`).
    EmptyArray,
}

impl Value {
    fn reference(value: Box<Value>, sheet: usize, address: CellAddr) -> Self {
        Self::Reference(value, Some((sheet, address)))
    }
    fn error(literal: &str) -> Self {
        Self::Error(literal.to_owned())
    }

    fn error_literal(&self) -> Option<&str> {
        match self {
            Self::Error(literal) => Some(literal),
            Self::Reference(inner, ..) => inner.error_literal(),
            _ => None,
        }
    }

    fn dereference(self) -> Self {
        match self {
            Self::Reference(inner, ..) => *inner,
            other => other,
        }
    }

    fn from_cell_value(value: &CellValue) -> Self {
        match value {
            CellValue::Empty => Self::Empty,
            CellValue::Text(text) => Self::Text(text.clone()),
            CellValue::Number(number) => Self::Number(*number),
            CellValue::Date(date) => Self::Number(date.serial()),
            CellValue::Boolean(flag) => Self::Bool(*flag),
            CellValue::Error(literal) => Self::Error(literal.clone()),
        }
    }

    pub(crate) fn scalar(self) -> std::result::Result<Self, String> {
        if contains_cycle_error(&self) {
            return Err(ERR_CYCLE.to_owned());
        }
        match self {
            Self::Error(literal) => Err(literal),
            Self::Range(_) | Self::RangeRef { .. } | Self::Array { .. } => {
                Err(ERR_VALUE.to_owned())
            }
            Self::Reference(inner, ..) => inner.scalar(),
            other => Ok(other),
        }
    }

    pub(crate) fn coerce_number(self) -> std::result::Result<f64, String> {
        match self.scalar()? {
            Self::Empty => Ok(0.0),
            Self::Number(number) => Ok(number),
            Self::Bool(flag) => Ok(if flag { 1.0 } else { 0.0 }),
            Self::Text(text) => parse_number_text(&text).ok_or_else(|| ERR_VALUE.to_owned()),
            Self::Error(literal) => Err(literal),
            Self::Range(_) | Self::RangeRef { .. } | Self::Array { .. } => {
                Err(ERR_VALUE.to_owned())
            }
            Self::Lambda(_) | Self::Reference(..) => Err(ERR_VALUE.to_owned()),
        }
    }

    pub(crate) fn coerce_text(self) -> std::result::Result<String, String> {
        match self.scalar()? {
            Self::Empty => Ok(String::new()),
            Self::Text(text) => Ok(text),
            Self::Number(number) => Ok(format_number(number)),
            Self::Bool(flag) => Ok(if flag { "TRUE" } else { "FALSE" }.to_owned()),
            Self::Error(literal) => Err(literal),
            Self::Range(_) | Self::RangeRef { .. } | Self::Array { .. } => {
                Err(ERR_VALUE.to_owned())
            }
            Self::Lambda(_) | Self::Reference(..) => Err(ERR_VALUE.to_owned()),
        }
    }

    fn coerce_bool(self) -> std::result::Result<bool, String> {
        match self.scalar()? {
            Self::Empty => Ok(false),
            Self::Bool(flag) => Ok(flag),
            Self::Number(number) => Ok(number != 0.0),
            Self::Text(text) if text.eq_ignore_ascii_case("TRUE") => Ok(true),
            Self::Text(text) if text.eq_ignore_ascii_case("FALSE") => Ok(false),
            Self::Text(_) => Err(ERR_VALUE.to_owned()),
            Self::Error(literal) => Err(literal),
            Self::Range(_) | Self::RangeRef { .. } | Self::Array { .. } => {
                Err(ERR_VALUE.to_owned())
            }
            Self::Lambda(_) | Self::Reference(..) => Err(ERR_VALUE.to_owned()),
        }
    }
}

fn format_number(number: f64) -> String {
    if number == 0.0 {
        "0".to_owned()
    } else if number.fract() == 0.0 && number.abs() < 1e15 {
        number.to_string()
    } else {
        // Round only the text conversion to 15 significant digits. Parsing
        // back keeps plain decimal notation and drops insignificant zeros.
        format!("{number:.14e}")
            .parse::<f64>()
            .ok()
            .filter(|rounded| rounded.is_finite())
            .unwrap_or(number)
            .to_string()
    }
}

fn parse_number_text(text: &str) -> Option<f64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (number_text, is_percent) = match trimmed.strip_suffix('%') {
        Some(rest) => (rest.trim(), true),
        None => (trimmed, false),
    };
    if number_text.is_empty() || number_text.ends_with('%') {
        return None;
    }
    let value: f64 = number_text.parse().ok()?;
    if !value.is_finite() {
        return None;
    }
    let scaled = if is_percent { value / 100.0 } else { value };
    scaled.is_finite().then_some(scaled)
}

fn compare_values(left: Value, right: Value) -> std::result::Result<Ordering, String> {
    let left = left.scalar()?;
    let right = right.scalar()?;
    let left = coerce_empty_for_comparison(left, &right);
    let right = coerce_empty_for_comparison(right, &left);
    let left_rank = type_rank(&left)?;
    let right_rank = type_rank(&right)?;
    if left_rank != right_rank {
        return Ok(left_rank.cmp(&right_rank));
    }
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => {
            left.partial_cmp(&right).ok_or_else(|| ERR_NUM.to_owned())
        }
        (Value::Text(left), Value::Text(right)) => {
            Ok(left.to_lowercase().cmp(&right.to_lowercase()))
        }
        (Value::Bool(left), Value::Bool(right)) => Ok(left.cmp(&right)),
        (Value::Empty, Value::Empty) => Ok(Ordering::Equal),
        _ => Err(ERR_VALUE.to_owned()),
    }
}

fn coerce_empty_for_comparison(value: Value, other: &Value) -> Value {
    if !matches!(value, Value::Empty) {
        return value;
    }
    match other {
        Value::Number(_) => Value::Number(0.0),
        Value::Text(_) => Value::Text(String::new()),
        Value::Bool(_) => Value::Bool(false),
        Value::Empty => Value::Empty,
        Value::Error(_)
        | Value::Range(_)
        | Value::RangeRef { .. }
        | Value::Array { .. }
        | Value::Lambda(_)
        | Value::Reference(..) => value,
    }
}

fn type_rank(value: &Value) -> std::result::Result<u8, String> {
    match value {
        Value::Number(_) => Ok(0),
        Value::Text(_) => Ok(1),
        Value::Bool(_) => Ok(2),
        Value::Empty => Ok(0),
        Value::Error(literal) => Err(literal.clone()),
        Value::Range(_) | Value::RangeRef { .. } | Value::Array { .. } => Err(ERR_VALUE.to_owned()),
        Value::Lambda(_) | Value::Reference(..) => Err(ERR_VALUE.to_owned()),
    }
}

/// Parsed workbook and worksheet-scoped defined names keyed by
/// `(local_sheet_id, case-folded name)`. `None` denotes workbook scope.
/// `None` value means the name exists but its definition failed to parse and
/// evaluates to `#VALUE!`.
pub(crate) type ParsedNames = BTreeMap<(Option<usize>, String), Option<Expr>>;

/// A cell formula's evaluated result overlay keyed by `(sheet index, address)`.
pub(crate) type ResultOverlay = BTreeMap<(usize, CellAddr), CellValue>;

/// Shared evaluation work budget. A single cell evaluation gets its own
/// budget; one recalculation shares a larger budget across all formula cells.
pub(crate) struct EvalBudget {
    /// First unpublished dynamic target. The scheduler retries after it runs.
    pub(crate) pending_target: Option<(usize, CellAddr)>,
    /// Top-level error handler array extent for workbook comparison.
    pub(crate) branch_shape: Option<(u32, u32)>,
    pub(crate) dynamic_depth: usize,
    pub(crate) clock_sample: Option<f64>,
    remaining: usize,
    value_elements_remaining: usize,
    name_cache_bytes_remaining: usize,
    truncated: bool,
}

impl EvalBudget {
    #[cfg(test)]
    pub(crate) fn new(limit: usize) -> Self {
        Self::with_value_limit(limit, MAX_EVAL_VALUE_ELEMENTS)
    }

    pub(crate) fn with_value_limit(limit: usize, value_limit: usize) -> Self {
        Self::with_limits(limit, value_limit, MAX_NAME_CACHE_BYTES)
    }

    fn with_limits(limit: usize, value_limit: usize, cache_byte_limit: usize) -> Self {
        Self {
            pending_target: None,
            branch_shape: None,
            dynamic_depth: 0,
            clock_sample: None,
            remaining: limit,
            value_elements_remaining: value_limit,
            name_cache_bytes_remaining: cache_byte_limit,
            truncated: false,
        }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.remaining
    }

    /// A suspended cell keeps its own remaining allowances. Other cells may
    /// have consumed some of the run budget since the previous attempt.
    pub(crate) fn restrict_to_run(&mut self, work: usize, elements: usize) {
        self.remaining = self.remaining.min(work);
        self.value_elements_remaining = self.value_elements_remaining.min(elements);
    }

    pub(crate) fn remaining_value_elements(&self) -> usize {
        self.value_elements_remaining
    }

    pub(crate) fn remaining_name_cache_bytes(&self) -> usize {
        self.name_cache_bytes_remaining
    }

    pub(crate) fn is_truncated(&self) -> bool {
        self.truncated
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.remaining == 0
            || self.value_elements_remaining == 0
            || self.name_cache_bytes_remaining == 0
            || self.is_truncated()
    }

    fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    fn charge(&mut self, units: usize) -> bool {
        let units = units.max(1);
        match self.remaining.checked_sub(units) {
            Some(remaining) => {
                self.remaining = remaining;
                true
            }
            None => {
                self.remaining = 0;
                false
            }
        }
    }

    fn charge_value_elements(&mut self, elements: usize) -> bool {
        match self.value_elements_remaining.checked_sub(elements) {
            Some(remaining) => {
                self.value_elements_remaining = remaining;
                true
            }
            None => {
                self.value_elements_remaining = 0;
                false
            }
        }
    }

    fn charge_name_cache_bytes(&mut self, bytes: usize) -> bool {
        match self.name_cache_bytes_remaining.checked_sub(bytes) {
            Some(remaining) => {
                self.name_cache_bytes_remaining = remaining;
                true
            }
            None => {
                self.name_cache_bytes_remaining = 0;
                false
            }
        }
    }
}

type EntityBindings<'a> = (
    &'a BTreeMap<(usize, CellAddr), EntityValue>,
    EntityAccessPolicy,
);

pub(crate) struct EvalContext<'a> {
    entities: Option<EntityBindings<'a>>,
    random: RandomStream,
    lambdas: lambda::State<'a>,
    workbook: &'a Workbook,
    names: &'a ParsedNames,
    overlay: &'a ResultOverlay,
    dynamic_depths: Option<&'a BTreeMap<(usize, CellAddr), usize>>,
    /// Active live spill ranges for resolving `A1#` references and range reads.
    spill_ranges: &'a BTreeMap<(usize, CellAddr), SpillRange>,
    /// Active blocked spill diagnostics so `A1#` propagates `#SPILL!` only
    /// from genuinely blocked spill anchors (non-spilling errors yield `#REF!`).
    blocked_spills: &'a BTreeMap<(usize, CellAddr), SpillDiagnostic>,
    /// Cell currently being evaluated, used for implicit intersection (`@`).
    current_cell: Option<(usize, CellAddr)>,
    /// Set when an array/range operation overflows the worksheet boundary
    /// relative to `current_cell` before hitting `MAX_SPILL_CELLS`.
    boundary_overflow: Option<(u32, u32)>,
    name_stack: Vec<(Option<usize>, String)>,
    /// Memoized defined-name results keyed by calling sheet and lowercased
    /// name. Unqualified references inside a name resolve against the caller
    /// sheet, so the sheet is part of the key.
    name_cache: BTreeMap<(usize, String), Value>,
    budget: &'a mut EvalBudget,
    truncated: bool,
    /// Number of detected active-stack name cycles during this evaluation.
    cycle_hits: usize,
}

impl EvalContext<'_> {
    pub(crate) fn charge(&mut self, units: usize) -> bool {
        let allowed = self.budget.charge(units);
        if !allowed {
            self.truncated = true;
            self.budget.mark_truncated();
        }
        allowed
    }

    pub(crate) fn charge_text(&mut self, text: &str) -> bool {
        self.charge(text.len().max(1))
    }

    pub(crate) fn charge_range_elements(&mut self, elements: usize) -> bool {
        let allowed = self.budget.charge_value_elements(elements);
        if !allowed {
            self.truncated = true;
            self.budget.mark_truncated();
        }
        allowed
    }

    fn charge_name_cache_bytes(&mut self, bytes: usize) -> bool {
        let allowed = self.budget.charge_name_cache_bytes(bytes);
        if !allowed {
            self.truncated = true;
            self.budget.mark_truncated();
        }
        allowed
    }
}

fn value_work_units(value: &Value) -> usize {
    match value {
        Value::Text(text) => 1usize.saturating_add(text.encode_utf16().count()),
        Value::Error(literal) => 1usize.saturating_add(literal.len()),
        Value::Range(items) | Value::RangeRef { items, .. } => {
            items.iter().fold(1usize, |total, item| {
                total.saturating_add(value_work_units(item))
            })
        }
        Value::Array { values, .. } => values.iter().fold(1usize, |total, item| {
            total.saturating_add(value_work_units(item))
        }),
        Value::Reference(inner, ..) => 1usize.saturating_add(value_work_units(inner)),
        Value::Lambda(_) | Value::Empty | Value::Number(_) | Value::Bool(_) => 1,
    }
}

fn value_range_elements(value: &Value) -> usize {
    match value {
        Value::Range(items) | Value::RangeRef { items, .. } => items.len(),
        Value::Array { values, .. } => values.len(),
        Value::Reference(inner, ..) => value_range_elements(inner),
        _ => 0,
    }
}

/// Retained bytes for one cached defined-name value: exact text/error payload
/// bytes plus per-value overhead for every scalar, range item and wrapper.
fn value_cache_bytes(value: &Value) -> usize {
    let overhead = std::mem::size_of::<Value>()
        + match value {
            Value::RangeRef { addresses, .. } => std::mem::size_of_val(addresses.as_slice()),
            _ => 0,
        };
    match value {
        Value::Text(text) => overhead.saturating_add(text.len()),
        Value::Error(literal) => overhead.saturating_add(literal.len()),
        Value::Range(items) | Value::RangeRef { items, .. } => {
            items.iter().fold(overhead, |total, item| {
                total.saturating_add(value_cache_bytes(item))
            })
        }
        Value::Array { values, .. } => values.iter().fold(overhead, |total, item| {
            total.saturating_add(value_cache_bytes(item))
        }),
        Value::Reference(inner, ..) => overhead.saturating_add(value_cache_bytes(inner)),
        Value::Lambda(_) | Value::Empty | Value::Number(_) | Value::Bool(_) => overhead,
    }
}

/// Evaluate an AST in the context of `sheet_index`.
fn evaluate_expr<'a>(
    expr: &'a Expr,
    sheet_index: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Value {
    if ctx.lambdas.exhausted(depth) {
        return Value::error(ERR_NUM);
    }
    if ctx.truncated {
        return Value::error(ERR_VALUE);
    }
    if depth > MAX_FORMULA_DEPTH {
        ctx.truncated = true;
        ctx.budget.mark_truncated();
        return Value::error(ERR_VALUE);
    }
    if !ctx.charge(1) {
        return Value::error(ERR_VALUE);
    }
    let value = match expr {
        Expr::Number(number) => Value::Number(*number),
        Expr::Text(text) => {
            if !ctx.charge_text(text) {
                return Value::error(ERR_VALUE);
            }
            Value::Text(text.clone())
        }
        Expr::Bool(flag) => Value::Bool(*flag),
        Expr::Error(literal) => Value::Error(literal.clone()),
        Expr::Missing => Value::Empty,
        Expr::Reference(reference) => evaluate_reference(reference, sheet_index, ctx),
        Expr::SpillRef { sheet, row, column } => {
            evaluate_spill_ref(sheet.as_deref(), *row, *column, sheet_index, ctx)
        }
        Expr::Array { rows, cols, values } => {
            let mut evaluated = Vec::with_capacity(values.len());
            for item in values {
                let value = evaluate_expr(item, sheet_index, ctx, depth + 1);
                if ctx.truncated {
                    return Value::error(ERR_VALUE);
                }
                if contains_cycle_error(&value) {
                    return Value::error(ERR_CYCLE);
                }
                if !ctx.charge_range_elements(1) {
                    return Value::error(ERR_VALUE);
                }
                if is_array_like(&value) || matches!(value, Value::Lambda(_)) {
                    return Value::error(ERR_CALC);
                }
                evaluated.push(value.dereference());
            }
            Value::Array {
                rows: *rows,
                cols: *cols,
                values: evaluated,
                origin: None,
            }
        }
        Expr::ImplicitIntersect(operand) => {
            let value = evaluate_expr(operand, sheet_index, ctx, depth + 1);
            if ctx.truncated {
                return Value::error(ERR_VALUE);
            }
            if contains_cycle_error(&value) {
                return Value::error(ERR_CYCLE);
            }
            evaluate_implicit_intersect(value, ctx)
        }
        Expr::Name(name) => evaluate_name(name, sheet_index, ctx, depth),
        Expr::StructuredRef(sref) => evaluate_structured_ref(sref, sheet_index, ctx),
        Expr::Unary { negate, operand } => {
            let value = evaluate_expr(operand, sheet_index, ctx, depth + 1);
            if ctx.truncated {
                return Value::error(ERR_VALUE);
            }
            let negate = *negate;
            apply_elementwise_unary(value, ctx, |item| {
                if negate {
                    match item.coerce_number() {
                        Ok(number) => {
                            let negated = -number;
                            if negated.is_finite() {
                                Value::Number(negated)
                            } else {
                                Value::error(ERR_NUM)
                            }
                        }
                        Err(literal) => Value::Error(literal),
                    }
                } else {
                    match item.coerce_number() {
                        Ok(number) => Value::Number(number),
                        Err(literal) => Value::Error(literal),
                    }
                }
            })
        }
        Expr::Percent(operand) => {
            let value = evaluate_expr(operand, sheet_index, ctx, depth + 1);
            if ctx.truncated {
                return Value::error(ERR_VALUE);
            }
            apply_elementwise_unary(value, ctx, |item| match item.coerce_number() {
                Ok(number) => {
                    let scaled = number / 100.0;
                    if scaled.is_finite() {
                        Value::Number(scaled)
                    } else {
                        Value::error(ERR_NUM)
                    }
                }
                Err(literal) => Value::Error(literal),
            })
        }
        Expr::Binary { op, left, right } => {
            let left = evaluate_expr(left, sheet_index, ctx, depth + 1);
            if ctx.truncated {
                return Value::error(ERR_VALUE);
            }
            if contains_cycle_error(&left) {
                return Value::error(ERR_CYCLE);
            }
            // A non-cycle left error still evaluates the right operand so a
            // cycle or uncomputed formula cell there cannot be skipped and
            // masked by IFERROR; otherwise the left error propagates first.
            let left_error = left.error_literal().map(str::to_owned);
            let right = evaluate_expr(right, sheet_index, ctx, depth + 1);
            if ctx.truncated {
                return Value::error(ERR_VALUE);
            }
            if contains_cycle_error(&right) {
                return Value::error(ERR_CYCLE);
            }
            if let Some(literal) = left_error {
                return Value::Error(literal);
            }
            if let Some(literal) = right.error_literal() {
                return Value::Error(literal.to_owned());
            }
            evaluate_binary_or_array(*op, left, right, ctx)
        }
        Expr::Call { name, args } => evaluate_call(name, args, sheet_index, ctx, depth),
        Expr::Invoke { callee, args } => {
            if !ctx.lambdas.enter(depth) {
                return Value::error(ERR_NUM);
            }
            let function = evaluate_expr(callee, sheet_index, ctx, depth + 1);
            lambda::apply(function, args, sheet_index, ctx, depth)
        }
    };
    if ctx.lambdas.exhausted(depth) {
        Value::error(ERR_NUM)
    } else if ctx.truncated {
        Value::error(ERR_VALUE)
    } else {
        value
    }
}

fn evaluate_binary(op: BinaryOp, left: Value, right: Value, ctx: &mut EvalContext<'_>) -> Value {
    match op {
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
            let left_number = match left.coerce_number() {
                Ok(number) => number,
                Err(literal) => return Value::Error(literal),
            };
            let right_number = match right.coerce_number() {
                Ok(number) => number,
                Err(literal) => return Value::Error(literal),
            };
            let result = match op {
                BinaryOp::Add => left_number + right_number,
                BinaryOp::Sub => left_number - right_number,
                BinaryOp::Mul => left_number * right_number,
                BinaryOp::Div => {
                    if right_number == 0.0 {
                        return Value::error(ERR_DIV0);
                    }
                    left_number / right_number
                }
                _ => 0.0,
            };
            if result.is_finite() {
                Value::Number(result)
            } else {
                Value::error(ERR_NUM)
            }
        }
        BinaryOp::Power => {
            let base = match left.coerce_number() {
                Ok(number) => number,
                Err(literal) => return Value::Error(literal),
            };
            let exponent = match right.coerce_number() {
                Ok(number) => number,
                Err(literal) => return Value::Error(literal),
            };
            if base == 0.0 && exponent < 0.0 {
                return Value::error(ERR_DIV0);
            }
            if (base == 0.0 && exponent == 0.0) || (base < 0.0 && exponent.fract() != 0.0) {
                return Value::error(ERR_NUM);
            }
            let result = base.powf(exponent);
            if result.is_finite() {
                Value::Number(result)
            } else {
                Value::error(ERR_NUM)
            }
        }
        BinaryOp::Concat => {
            let left_text = match left.coerce_text() {
                Ok(text) => text,
                Err(literal) => return Value::Error(literal),
            };
            let right_text = match right.coerce_text() {
                Ok(text) => text,
                Err(literal) => return Value::Error(literal),
            };
            if !ctx.charge_text(&left_text) || !ctx.charge_text(&right_text) {
                return Value::error(ERR_VALUE);
            }
            let mut output = left_text;
            let mut units = output.encode_utf16().count();
            if !append_within_text_limit(&mut output, &mut units, &right_text) {
                return Value::error(ERR_VALUE);
            }
            Value::Text(output)
        }
        BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
            if let (Value::Text(left_text), Value::Text(right_text)) = (&left, &right) {
                if !ctx.charge_text(left_text) || !ctx.charge_text(right_text) {
                    return Value::error(ERR_VALUE);
                }
            } else if let Value::Reference(inner, ..) = &left {
                if let Value::Text(left_text) = inner.as_ref() {
                    if !ctx.charge_text(left_text) {
                        return Value::error(ERR_VALUE);
                    }
                }
            }
            if let Value::Reference(inner, ..) = &right {
                if let Value::Text(right_text) = inner.as_ref() {
                    if !ctx.charge_text(right_text) {
                        return Value::error(ERR_VALUE);
                    }
                }
            }
            match compare_values(left, right) {
                Ok(ordering) => {
                    let result = match op {
                        BinaryOp::Eq => ordering == Ordering::Equal,
                        BinaryOp::Ne => ordering != Ordering::Equal,
                        BinaryOp::Lt => ordering == Ordering::Less,
                        BinaryOp::Le => ordering != Ordering::Greater,
                        BinaryOp::Gt => ordering == Ordering::Greater,
                        BinaryOp::Ge => ordering != Ordering::Less,
                        _ => false,
                    };
                    Value::Bool(result)
                }
                Err(literal) => Value::Error(literal),
            }
        }
    }
}

fn evaluate_name(name: &str, sheet_index: usize, ctx: &mut EvalContext<'_>, depth: usize) -> Value {
    if !ctx.charge_text(name) {
        return Value::error(ERR_VALUE);
    }
    let folded = name.to_lowercase();
    if let Some(value) = lambda::lookup(&folded, ctx) {
        return value;
    }
    let key = (sheet_index, folded.clone());
    if let Some((cost, elements)) = ctx
        .name_cache
        .get(&key)
        .map(|value| (value_work_units(value), value_range_elements(value)))
    {
        if !ctx.charge(cost) || !ctx.charge_range_elements(elements) {
            return Value::error(ERR_VALUE);
        }
        if let Some(cached) = ctx.name_cache.get(&key) {
            return cached.clone();
        }
    }
    let names = ctx.names;
    let local_key = (Some(sheet_index), folded.clone());
    let global_key = (None, folded);
    let (resolved_scope, definition) = if let Some(def) = names.get(&local_key) {
        (local_key, def)
    } else if let Some(def) = names.get(&global_key) {
        (global_key, def)
    } else {
        return Value::error(ERR_NAME);
    };
    if ctx.name_stack.iter().any(|entry| entry == &resolved_scope) {
        ctx.cycle_hits = ctx.cycle_hits.saturating_add(1);
        return Value::error(ERR_CYCLE);
    }
    let Some(expr) = definition else {
        return Value::error(ERR_VALUE);
    };
    let hits_before = ctx.cycle_hits;
    ctx.name_stack.push(resolved_scope);
    // Workbook definitions have their own lexical root, even on a cache miss.
    let caller = std::mem::take(&mut ctx.lambdas.scope);
    let value = evaluate_expr(expr, sheet_index, ctx, depth + 1);
    ctx.lambdas.scope = caller;
    ctx.name_stack.pop();
    if !ctx.truncated && ctx.cycle_hits == hits_before && !contains_cycle_error(&value) {
        // Cloning a range or text-heavy value into the cache materializes
        // another full copy, so charge its elements and exact payload bytes and
        // refuse oversized entries fail-closed.
        if ctx.charge_range_elements(value_range_elements(&value))
            && ctx.charge_name_cache_bytes(value_cache_bytes(&value))
        {
            ctx.name_cache.insert(key, value.clone());
        }
    }
    value
}

fn evaluate_structured_ref(
    sref: &StructuredRef,
    sheet_index: usize,
    ctx: &mut EvalContext<'_>,
) -> Value {
    let caller_cell = ctx.current_cell.map(|(_, addr)| addr);
    let (target_sheet, start, end) =
        match resolve_structured_ref(sref, &ctx.workbook.tables, sheet_index, caller_cell) {
            Ok(resolved) => resolved,
            Err(literal) => return Value::error(literal),
        };
    let reference = Reference {
        literal_indirect: false,
        sheet: None,
        shape: RefShape::Cells {
            start_row: start.row(),
            start_column: start.column(),
            end_row: end.row(),
            end_column: end.column(),
        },
    };
    evaluate_reference(&reference, target_sheet, ctx)
}

fn evaluate_reference(
    reference: &Reference,
    sheet_index: usize,
    ctx: &mut EvalContext<'_>,
) -> Value {
    let workbook = ctx.workbook;
    let overlay = ctx.overlay;
    let target_sheet = match &reference.sheet {
        Some(name) => match workbook.sheet_index(name) {
            Some(index) => index,
            None => return Value::error(ERR_REF),
        },
        None => sheet_index,
    };
    if workbook.sheet(target_sheet).is_none() {
        return Value::error(ERR_REF);
    }
    let (row_start, row_end, column_start, column_end) = match reference.shape {
        RefShape::Cells {
            start_row,
            start_column,
            end_row,
            end_column,
        } => (
            start_row.min(end_row),
            start_row.max(end_row),
            start_column.min(end_column),
            start_column.max(end_column),
        ),
        RefShape::WholeColumns { start, end } => {
            (1, CellAddr::MAX_ROW, start.min(end), start.max(end))
        }
        RefShape::WholeRows { start, end } => {
            (start.min(end), start.max(end), 1, CellAddr::MAX_COLUMN)
        }
    };
    if row_start == row_end && column_start == column_end {
        let Some(address) = CellAddr::new(row_start, column_start).ok() else {
            return Value::error(ERR_REF);
        };
        let value = functions_x06::read(ctx, target_sheet, address);
        let cost = value_work_units(&value);
        if !ctx.charge(cost) {
            return Value::error(ERR_VALUE);
        }
        return Value::reference(Box::new(value), target_sheet, address);
    }
    let Some(sheet) = workbook.sheet(target_sheet) else {
        return Value::error(ERR_REF);
    };
    // Range-query only live spill ranges on `target_sheet` up to `row_end`
    // and charge work per inspected range so repeated disjoint multi-cell
    // range references cannot bypass `EVAL_WORK_BUDGET`.
    let mut overlapping_spills: Vec<&SpillRange> = Vec::new();
    if !ctx.spill_ranges.is_empty() {
        if let (Ok(min_addr), Ok(max_addr)) = (
            CellAddr::new(1, 1),
            CellAddr::new(row_end, CellAddr::MAX_COLUMN),
        ) {
            for (_, range) in ctx
                .spill_ranges
                .range((target_sheet, min_addr)..=(target_sheet, max_addr))
            {
                if !ctx.charge(1) {
                    return Value::error(ERR_VALUE);
                }
                if range.anchor.row() <= row_end
                    && range.end.row() >= row_start
                    && range.anchor.column() <= column_end
                    && range.end.column() >= column_start
                {
                    overlapping_spills.push(range);
                }
            }
        }
    }
    let mut values = Vec::new();
    let mut addresses = Vec::new();
    if overlapping_spills.is_empty() {
        for (row_index, row) in sheet.rows.range(row_start..=row_end) {
            if !ctx.charge(1) {
                return Value::error(ERR_VALUE);
            }
            for (column, _cell) in row.cells.range(column_start..=column_end) {
                let Ok(address) = CellAddr::new(*row_index, *column) else {
                    continue;
                };
                if !ctx.charge_range_elements(1) {
                    return Value::error(ERR_VALUE);
                }
                let value = functions_x06::read(ctx, target_sheet, address);
                let cost = value_work_units(&value);
                if !ctx.charge(cost) {
                    return Value::error(ERR_VALUE);
                }
                addresses.push(address);
                values.push(value);
            }
        }
    } else {
        let mut merged: BTreeMap<CellAddr, Value> = BTreeMap::new();
        for (row_index, row) in sheet.rows.range(row_start..=row_end) {
            if !ctx.charge(1) {
                return Value::error(ERR_VALUE);
            }
            for (column, _cell) in row.cells.range(column_start..=column_end) {
                let Ok(address) = CellAddr::new(*row_index, *column) else {
                    continue;
                };
                if !ctx.charge_range_elements(1) {
                    return Value::error(ERR_VALUE);
                }
                let value = functions_x06::read(ctx, target_sheet, address);
                let cost = value_work_units(&value);
                if !ctx.charge(cost) {
                    return Value::error(ERR_VALUE);
                }
                merged.insert(address, value);
            }
        }
        for range in overlapping_spills {
            let r_lo = range.anchor.row().max(row_start);
            let r_hi = range.end.row().min(row_end);
            let c_lo = range.anchor.column().max(column_start);
            let c_hi = range.end.column().min(column_end);
            for r in r_lo..=r_hi {
                for c in c_lo..=c_hi {
                    if r == range.anchor.row() && c == range.anchor.column() {
                        continue;
                    }
                    let Ok(address) = CellAddr::new(r, c) else {
                        continue;
                    };
                    if let std::collections::btree_map::Entry::Vacant(slot) = merged.entry(address)
                    {
                        if !ctx.charge_range_elements(1) {
                            return Value::error(ERR_VALUE);
                        }
                        let value = read_cell_value(workbook, overlay, target_sheet, address);
                        let cost = value_work_units(&value);
                        if !ctx.charge(cost) {
                            return Value::error(ERR_VALUE);
                        }
                        slot.insert(value);
                    } else if let Some(existing) = merged.get(&address) {
                        // A ghost cell shadows an explicit styled blank cell.
                        if matches!(existing, Value::Empty) {
                            let value = read_cell_value(workbook, overlay, target_sheet, address);
                            let cost = value_work_units(&value);
                            if !ctx.charge(cost) {
                                return Value::error(ERR_VALUE);
                            }
                            merged.insert(address, value);
                        }
                    }
                }
            }
        }
        (addresses, values) = merged.into_iter().unzip();
    }
    Value::RangeRef {
        origin: RangeOrigin {
            sheet: target_sheet,
            row_start,
            row_end,
            column_start,
            column_end,
        },
        addresses,
        items: values,
    }
}

fn is_array_like(value: &Value) -> bool {
    matches!(value, Value::Array { .. } | Value::RangeRef { .. })
}

fn check_shape_boundary(rows: u32, cols: u32, ctx: &mut EvalContext<'_>) -> bool {
    let Some((_, anchor)) = ctx.current_cell else {
        return false;
    };
    if rows == 0 || cols == 0 || (rows == 1 && cols == 1) {
        return false;
    }
    let fits_row = anchor
        .row()
        .checked_add(rows - 1)
        .is_some_and(|r| r <= CellAddr::MAX_ROW);
    let fits_col = anchor
        .column()
        .checked_add(cols - 1)
        .is_some_and(|c| c <= CellAddr::MAX_COLUMN);
    if !fits_row || !fits_col {
        ctx.boundary_overflow = Some((rows, cols));
        return true;
    }
    false
}

fn materialize_origin_dense(
    origin: RangeOrigin,
    ctx: &mut EvalContext<'_>,
) -> std::result::Result<(usize, usize, Vec<Value>), Value> {
    let rows_u32 = origin.row_end - origin.row_start + 1;
    let cols_u32 = origin.column_end - origin.column_start + 1;
    let rows = rows_u32 as usize;
    let cols = cols_u32 as usize;
    let total = rows.saturating_mul(cols);
    if total > MAX_SPILL_CELLS {
        if check_shape_boundary(rows_u32, cols_u32, ctx) {
            return Err(Value::error(ERR_SPILL));
        }
        return Err(Value::error(ERR_VALUE));
    }
    if !ctx.charge(total.max(1)) || !ctx.charge_range_elements(total) {
        return Err(Value::error(ERR_VALUE));
    }
    let mut values = Vec::with_capacity(total);
    for row in origin.row_start..=origin.row_end {
        for col in origin.column_start..=origin.column_end {
            let Ok(address) = CellAddr::new(row, col) else {
                values.push(Value::error(ERR_REF));
                continue;
            };
            let cell_val = functions_x06::read(ctx, origin.sheet, address);
            if contains_cycle_error(&cell_val) {
                return Err(Value::error(ERR_CYCLE));
            }
            let cost = value_work_units(&cell_val);
            if !ctx.charge(cost) {
                return Err(Value::error(ERR_VALUE));
            }
            values.push(cell_val);
        }
    }
    Ok((rows, cols, values))
}

pub(crate) fn materialize_value_to_array(
    value: Value,
    ctx: &mut EvalContext<'_>,
) -> std::result::Result<(usize, usize, Vec<Value>, Option<RangeOrigin>), Value> {
    match value {
        Value::Array {
            rows,
            cols,
            values,
            origin,
        } => Ok((rows, cols, values, origin)),
        Value::RangeRef { origin, .. } => {
            let (rows, cols, values) = materialize_origin_dense(origin, ctx)?;
            Ok((rows, cols, values, Some(origin)))
        }
        other => Ok((1, 1, vec![other.dereference()], None)),
    }
}

fn apply_elementwise_unary(
    value: Value,
    ctx: &mut EvalContext<'_>,
    op: impl Fn(Value) -> Value,
) -> Value {
    if !is_array_like(&value) {
        return op(value);
    }
    let (rows, cols, values, origin) = match materialize_value_to_array(value, ctx) {
        Ok(arr) => arr,
        Err(err) => return err,
    };
    if rows == 0 || cols == 0 {
        return Value::Array {
            rows: 0,
            cols: 0,
            values: Vec::new(),
            origin: None,
        };
    }
    let mut out = Vec::with_capacity(values.len());
    for item in values {
        if !ctx.charge(1) {
            return Value::error(ERR_VALUE);
        }
        let result = op(item);
        if contains_cycle_error(&result) {
            return Value::error(ERR_CYCLE);
        }
        out.push(result);
    }
    Value::Array {
        rows,
        cols,
        values: out,
        origin,
    }
}

fn broadcast_index(rows: usize, cols: usize, row: usize, col: usize) -> Option<usize> {
    let row = if rows == 1 { 0 } else { row };
    let col = if cols == 1 { 0 } else { col };
    (row < rows && col < cols).then_some(row * cols + col)
}

fn evaluate_binary_or_array(
    op: BinaryOp,
    left: Value,
    right: Value,
    ctx: &mut EvalContext<'_>,
) -> Value {
    if !is_array_like(&left) && !is_array_like(&right) {
        return evaluate_binary(op, left, right, ctx);
    }
    let (lr, lc, lv, lo) = match materialize_value_to_array(left, ctx) {
        Ok(arr) => arr,
        Err(err) => return err,
    };
    let (rr, rc, rv, ro) = match materialize_value_to_array(right, ctx) {
        Ok(arr) => arr,
        Err(err) => return err,
    };
    if lr == 0 || lc == 0 || rr == 0 || rc == 0 {
        return Value::Array {
            rows: 0,
            cols: 0,
            values: Vec::new(),
            origin: None,
        };
    }
    let out_rows = lr.max(rr);
    let out_cols = lc.max(rc);
    let total = out_rows.saturating_mul(out_cols);
    if total > MAX_SPILL_CELLS {
        if check_shape_boundary(
            u32::try_from(out_rows).unwrap_or(u32::MAX),
            u32::try_from(out_cols).unwrap_or(u32::MAX),
            ctx,
        ) {
            return Value::error(ERR_SPILL);
        }
        return Value::error(ERR_VALUE);
    }
    if !ctx.charge_range_elements(total) {
        return Value::error(ERR_VALUE);
    }
    let mut out = Vec::with_capacity(total);
    for r in 0..out_rows {
        for c in 0..out_cols {
            if !ctx.charge(1) {
                return Value::error(ERR_VALUE);
            }
            let l_idx = broadcast_index(lr, lc, r, c);
            let r_idx = broadcast_index(rr, rc, r, c);
            let (Some(li), Some(ri)) = (l_idx, r_idx) else {
                out.push(Value::error(ERR_NA));
                continue;
            };
            // Charge operand work units BEFORE cloning/coercing so wide text
            // broadcasts (e.g. `=A1=C1:YZ100`) fail closed without heap churn.
            let operand_cost = value_work_units(&lv[li]).saturating_add(value_work_units(&rv[ri]));
            if !ctx.charge(operand_cost) {
                return Value::error(ERR_VALUE);
            }
            let res = evaluate_binary(op, lv[li].clone(), rv[ri].clone(), ctx);
            if ctx.truncated {
                return Value::error(ERR_VALUE);
            }
            if contains_cycle_error(&res) {
                return Value::error(ERR_CYCLE);
            }
            out.push(res);
        }
    }
    let origin = match (lo, ro) {
        (Some(o), None) if lr == out_rows && lc == out_cols => Some(o),
        (None, Some(o)) if rr == out_rows && rc == out_cols => Some(o),
        _ => None,
    };
    Value::Array {
        rows: out_rows,
        cols: out_cols,
        values: out,
        origin,
    }
}

fn evaluate_spill_ref(
    sheet: Option<&str>,
    row: u32,
    column: u32,
    sheet_index: usize,
    ctx: &mut EvalContext<'_>,
) -> Value {
    let target_sheet = match sheet {
        Some(name) => match ctx.workbook.sheet_index(name) {
            Some(index) => index,
            None => return Value::error(ERR_REF),
        },
        None => sheet_index,
    };
    let Ok(anchor) = CellAddr::new(row, column) else {
        return Value::error(ERR_REF);
    };
    if let Some(range) = ctx.spill_ranges.get(&(target_sheet, anchor)) {
        let rows = range.rows as usize;
        let cols = range.cols as usize;
        let total = rows.saturating_mul(cols);
        if total > MAX_SPILL_CELLS || !ctx.charge(total.max(1)) || !ctx.charge_range_elements(total)
        {
            return Value::error(ERR_VALUE);
        }
        let mut values = Vec::with_capacity(total);
        let mut addresses = Vec::with_capacity(total);
        for r in range.anchor.row()..=range.end.row() {
            for c in range.anchor.column()..=range.end.column() {
                let Ok(addr) = CellAddr::new(r, c) else {
                    values.push(Value::error(ERR_REF));
                    continue;
                };
                addresses.push(addr);
                let value = read_cell_value(ctx.workbook, ctx.overlay, target_sheet, addr);
                if contains_cycle_error(&value) {
                    return Value::error(ERR_CYCLE);
                }
                let cost = value_work_units(&value);
                if !ctx.charge(cost) {
                    return Value::error(ERR_VALUE);
                }
                values.push(value);
            }
        }
        // A spill reference retains its identity. An array computed from
        // it can still carry coordinates for implicit intersection.
        return Value::RangeRef {
            addresses,
            items: values,
            origin: RangeOrigin {
                sheet: target_sheet,
                row_start: range.anchor.row(),
                row_end: range.end.row(),
                column_start: range.anchor.column(),
                column_end: range.end.column(),
            },
        };
    }
    let value = read_cell_value(ctx.workbook, ctx.overlay, target_sheet, anchor);
    let cost = value_work_units(&value);
    if !ctx.charge(cost) {
        return Value::error(ERR_VALUE);
    }
    if contains_cycle_error(&value) {
        return Value::error(ERR_CYCLE);
    }
    if ctx.blocked_spills.contains_key(&(target_sheet, anchor)) {
        return Value::error(ERR_SPILL);
    }
    // Excel returns `#REF!` when `#` is applied to any non-spilling cell
    // (including literals, empty cells, and non-spill scalar error formulas).
    Value::error(ERR_REF)
}

fn intersect_origin_with_caller(
    origin: RangeOrigin,
    current_cell: Option<(usize, CellAddr)>,
    ctx: &EvalContext<'_>,
) -> Value {
    let single_row = origin.row_start == origin.row_end;
    let single_col = origin.column_start == origin.column_end;
    let (row, column) = match (single_row, single_col, current_cell) {
        (true, true, _) => (origin.row_start, origin.column_start),
        (true, false, Some((_, caller)))
            if (origin.column_start..=origin.column_end).contains(&caller.column()) =>
        {
            (origin.row_start, caller.column())
        }
        (false, true, Some((_, caller)))
            if (origin.row_start..=origin.row_end).contains(&caller.row()) =>
        {
            (caller.row(), origin.column_start)
        }
        _ => return Value::error(ERR_VALUE),
    };
    let Ok(address) = CellAddr::new(row, column) else {
        return Value::error(ERR_REF);
    };
    let sheet_index = origin.sheet;
    let value = read_cell_value(ctx.workbook, ctx.overlay, sheet_index, address);
    Value::reference(Box::new(value), sheet_index, address)
}

fn evaluate_implicit_intersect(value: Value, ctx: &EvalContext<'_>) -> Value {
    match value {
        Value::RangeRef { origin, .. } => {
            intersect_origin_with_caller(origin, ctx.current_cell, ctx)
        }
        Value::Array {
            rows,
            cols,
            values,
            origin,
        } => {
            if rows == 0 || cols == 0 {
                return Value::error(ERR_VALUE);
            }
            if rows == 1 && cols == 1 {
                return values.into_iter().next().unwrap_or(Value::Empty);
            }
            if let Some(origin) = origin {
                if rows == 1 {
                    if let Some((_, caller)) = ctx.current_cell {
                        if caller.column() >= origin.column_start
                            && caller.column() <= origin.column_end
                        {
                            let idx = (caller.column() - origin.column_start) as usize;
                            return values
                                .into_iter()
                                .nth(idx)
                                .unwrap_or_else(|| Value::error(ERR_VALUE));
                        }
                    }
                    return Value::error(ERR_VALUE);
                }
                if cols == 1 {
                    if let Some((_, caller)) = ctx.current_cell {
                        if caller.row() >= origin.row_start && caller.row() <= origin.row_end {
                            let idx = (caller.row() - origin.row_start) as usize;
                            return values
                                .into_iter()
                                .nth(idx)
                                .unwrap_or_else(|| Value::error(ERR_VALUE));
                        }
                    }
                    return Value::error(ERR_VALUE);
                }
                return Value::error(ERR_VALUE);
            }
            // Constant array literal (no grid origin): Excel returns top-left element.
            values.into_iter().next().unwrap_or(Value::Empty)
        }
        Value::Range(items) => {
            if items.len() == 1 {
                items.into_iter().next().unwrap_or(Value::Empty)
            } else {
                Value::error(ERR_VALUE)
            }
        }
        other => other,
    }
}

fn read_cell_value(
    workbook: &Workbook,
    overlay: &ResultOverlay,
    sheet_index: usize,
    address: CellAddr,
) -> Value {
    match lookup_cell_value(workbook, overlay, sheet_index, address) {
        Ok(cell) => Value::from_cell_value(cell),
        Err(literal) => Value::error(literal),
    }
}

/// Borrow first so array operations can budget repeated text before copying.
fn lookup_cell_value<'a>(
    workbook: &'a Workbook,
    overlay: &'a ResultOverlay,
    sheet_index: usize,
    address: CellAddr,
) -> Result<&'a CellValue, &'static str> {
    // Check overlay first so live spilled ghost values shadow absent sheet
    // slots, while formula cells never fall back to untrusted `cell.cached`.
    if let Some(result) = overlay.get(&(sheet_index, address)) {
        return Ok(result);
    }
    let sheet = workbook.sheet(sheet_index).ok_or(ERR_REF)?;
    let Some(cell) = sheet.cell(address) else {
        return Ok(&CellValue::Empty);
    };
    if cell.formula.is_some() {
        return Err(ERR_CYCLE);
    }
    Ok(&cell.value)
}

/// A selected branch is evaluated once, even when many cells select it.
struct ArrayBranch {
    rows: usize,
    cols: usize,
    values: Vec<Value>,
}

impl ArrayBranch {
    fn new(value: Value, ctx: &mut EvalContext<'_>) -> Result<Self, Value> {
        if ctx.truncated {
            return Err(Value::error(ERR_VALUE));
        }
        if contains_cycle_error(&value) {
            return Err(Value::error(ERR_CYCLE));
        }
        let (rows, cols, values, _) = materialize_value_to_array(value, ctx)?;
        Ok(Self { rows, cols, values })
    }

    fn copy_at(&self, row: usize, col: usize, ctx: &mut EvalContext<'_>) -> Result<Value, Value> {
        let Some(index) = broadcast_index(self.rows, self.cols, row, col) else {
            return Ok(Value::error(ERR_NA));
        };
        let item = &self.values[index];
        // A single large text result may be repeated across the entire spill.
        if !ctx.charge(value_work_units(item)) {
            return Err(Value::error(ERR_VALUE));
        }
        Ok(item.clone())
    }
}

fn reserve_conditional_output(
    rows: usize,
    cols: usize,
    ctx: &mut EvalContext<'_>,
) -> Result<Vec<Value>, Value> {
    // A column and a row can exceed the limit together even though both
    // operands fit. Keep resource exhaustion outside IFERROR.
    if rows.saturating_mul(cols) > MAX_SPILL_CELLS {
        if check_shape_boundary(rows as u32, cols as u32, ctx) {
            return Err(Value::error(ERR_SPILL));
        }
        ctx.truncated = true;
        ctx.budget.mark_truncated();
        return Err(Value::error(ERR_VALUE));
    }
    lambda::reserve(rows, cols, ctx)
}

fn evaluate_array_if<'a>(
    test: Value,
    yes: &'a Expr,
    no: Option<&'a Expr>,
    sheet_index: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Result<Value, Value> {
    let (rows, cols, mut tests, origin) = materialize_value_to_array(test, ctx)?;
    if tests.is_empty() {
        return Err(Value::error(ERR_CALC));
    }
    if !ctx.charge(tests.len()) {
        return Err(Value::error(ERR_VALUE));
    }
    let mut need_yes = false;
    let mut need_no = false;
    for test in &mut tests {
        *test = match std::mem::replace(test, Value::Empty).coerce_bool() {
            Ok(flag) => {
                need_yes |= flag;
                need_no |= !flag;
                Value::Bool(flag)
            }
            Err(error) if error == ERR_CYCLE => return Err(Value::Error(error)),
            Err(error) => Value::Error(error),
        };
    }
    let mut branch = |expr: Option<&'a Expr>| {
        let value = match expr {
            Some(expr) => evaluate_expr(expr, sheet_index, ctx, depth + 1),
            None => Value::Bool(false),
        };
        ArrayBranch::new(value, ctx)
    };
    let yes = branch(need_yes.then_some(yes))?;
    let no = branch(no.filter(|_| need_no))?;
    let out_rows = rows.max(yes.rows).max(no.rows);
    let out_cols = cols.max(yes.cols).max(no.cols);
    let mut values = reserve_conditional_output(out_rows, out_cols, ctx)?;
    for r in 0..out_rows {
        for c in 0..out_cols {
            let test = broadcast_index(rows, cols, r, c).map(|i| &tests[i]);
            values.push(match test {
                Some(Value::Bool(true)) => yes.copy_at(r, c, ctx)?,
                Some(Value::Bool(false)) => no.copy_at(r, c, ctx)?,
                Some(Value::Error(error)) => Value::Error(error.clone()),
                _ => Value::error(ERR_NA),
            });
        }
    }
    Ok(Value::Array {
        rows: out_rows,
        cols: out_cols,
        values,
        origin: origin.filter(|_| rows == out_rows && cols == out_cols),
    })
}

fn replace_array_errors<'a>(
    value: Value,
    fallback: &'a Expr,
    catch_all: bool,
    saved_boundary: Option<(u32, u32)>,
    sheet_index: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Result<Value, Value> {
    let (rows, cols, mut values, origin) = materialize_value_to_array(value, ctx)?;
    if !ctx.charge(values.len()) {
        return Err(Value::error(ERR_VALUE));
    }
    let catches = |item: &Value| {
        item.error_literal()
            .is_some_and(|e| catch_all || e == ERR_NA)
    };
    let mut errors = values
        .iter_mut()
        .enumerate()
        .filter(|(_, item)| catches(item))
        .peekable();
    if errors.peek().is_some() {
        // Only IFERROR consumes a boundary #SPILL!, even when IFNA replaces
        // a different element. The fallback may raise its own diagnostic.
        if catch_all {
            ctx.boundary_overflow = saved_boundary;
        }
        let value = evaluate_expr(fallback, sheet_index, ctx, depth + 1);
        let replacement = ArrayBranch::new(value, ctx)?;
        let out_rows = rows.max(replacement.rows);
        let out_cols = cols.max(replacement.cols);
        if (out_rows, out_cols) != (rows, cols) {
            let mut output = reserve_conditional_output(out_rows, out_cols, ctx)?;
            let input = ArrayBranch { rows, cols, values };
            for r in 0..out_rows {
                for c in 0..out_cols {
                    let replace = broadcast_index(rows, cols, r, c)
                        .is_some_and(|i| catches(&input.values[i]));
                    let branch = if replace { &replacement } else { &input };
                    output.push(branch.copy_at(r, c, ctx)?);
                }
            }
            return Ok(Value::Array {
                rows: out_rows,
                cols: out_cols,
                values: output,
                origin: None,
            });
        }
        for (index, item) in errors {
            *item = replacement.copy_at(index / cols, index % cols, ctx)?;
        }
    }
    Ok(Value::Array {
        rows,
        cols,
        values,
        origin,
    })
}

/// Leave results and later tests as expressions until their turn. The graph
/// still tracks every argument so edits can change the selected branch.
fn evaluate_conditional<'a>(
    name: &str,
    args: &'a [Expr],
    sheet_index: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Value {
    let (selector, branches) = match (name, args) {
        ("IF", [test, yes, no @ ..]) if no.len() <= 1 => {
            let test = evaluate_expr(test, sheet_index, ctx, depth + 1);
            if is_array_like(&test) {
                return evaluate_array_if(test, yes, no.first(), sheet_index, ctx, depth)
                    .unwrap_or_else(|error| error);
            }
            let selected = match test.coerce_bool() {
                Ok(true) => yes,
                Ok(false) => match no.first() {
                    Some(expr) => expr,
                    None => return Value::Bool(false),
                },
                Err(error) => return Value::Error(error),
            };
            return evaluate_expr(selected, sheet_index, ctx, depth + 1).dereference();
        }
        ("IFS", _) if (2..=254).contains(&args.len()) && args.len().is_multiple_of(2) => {
            (None, args)
        }
        ("SWITCH", [key, rest @ ..]) if (2..=253).contains(&rest.len()) => {
            let key = match evaluate_expr(key, sheet_index, ctx, depth + 1).scalar() {
                Ok(value) => value,
                Err(error) => return Value::Error(error),
            };
            (Some(key), rest)
        }
        _ => return malformed_arity_error(args, sheet_index, ctx, depth),
    };

    let (pairs, default) = branches.as_chunks::<2>();
    for [test, result] in pairs {
        let test = evaluate_expr(test, sheet_index, ctx, depth + 1);
        let condition = match &selector {
            Some(key) => evaluate_binary(BinaryOp::Eq, key.clone(), test.dereference(), ctx),
            None => test,
        };
        match condition.coerce_bool() {
            Ok(true) => return evaluate_branch(result, sheet_index, ctx, depth),
            Ok(false) => continue,
            Err(error) => return Value::Error(error),
        }
    }
    match default.first() {
        Some(expr) => evaluate_branch(expr, sheet_index, ctx, depth),
        None => Value::error(ERR_NA),
    }
}

fn evaluate_branch<'a>(
    expr: &'a Expr,
    sheet_index: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Value {
    let value = evaluate_expr(expr, sheet_index, ctx, depth + 1);
    branch_value(value, ctx)
}

fn branch_value(value: Value, ctx: &EvalContext<'_>) -> Value {
    // A lambda callback validates the shape of its own result.
    if ctx.lambdas.in_callback() {
        value.dereference()
    } else {
        value.scalar().unwrap_or_else(Value::Error)
    }
}

/// Keep ordinary function calls independent of similarly spelled workbook
/// names. The graph and evaluator must make the same resolution decision.
pub(crate) fn is_builtin(upper: &str) -> bool {
    resolve_call(upper).is_some()
}

enum Builtin {
    FieldValue,
    Microsoft365,
    Reference(std::ops::RangeInclusive<usize>),
    Lambda,
    Filter,
    Conditional,
    ErrorHandler,
    Generate(Generator),
    Eager(EagerFunction),
}

fn resolve_call(upper: &str) -> Option<Builtin> {
    let canonical = upper.strip_prefix("_XLFN.").unwrap_or(upper);
    if let Some(arity) = functions_x06::arity(upper) {
        return Some(Builtin::Reference(arity));
    }
    Some(match upper {
        "FIELDVALUE" | "_XLFN.FIELDVALUE" => Builtin::FieldValue,
        _ if functions_x31::is_function(canonical) => Builtin::Microsoft365,
        _ if lambda::is_function(canonical) => Builtin::Lambda,
        "FILTER" | "_XLFN._XLWS.FILTER" | "_XLFN.FILTER" => Builtin::Filter,
        "IF" | "IFS" | "SWITCH" | "_XLFN.IFS" | "_XLFN.SWITCH" => Builtin::Conditional,
        "IFERROR" | "IFNA" | "_XLFN.IFNA" => Builtin::ErrorHandler,
        _ => match Generator::parse(upper) {
            Some(generator) => Builtin::Generate(generator),
            None => Builtin::Eager(EagerFunction::lookup(upper)?),
        },
    })
}

fn evaluate_field_value(args: &[Value], ctx: &mut EvalContext<'_>) -> Value {
    let [input, selector] = args else {
        return Value::error(ERR_VALUE);
    };
    if let Some(error) = input.error_literal().or_else(|| selector.error_literal()) {
        return Value::error(error);
    }
    let selector = match selector {
        Value::Reference(inner, _) => inner.as_ref(),
        other => other,
    };
    let Value::Text(path) = selector else {
        return Value::error(ERR_VALUE);
    };
    let (Value::Reference(_, Some(location)), Some((entities, policy))) = (input, ctx.entities)
    else {
        return Value::error("#FIELD!");
    };
    let Some(entity) = entities.get(location) else {
        return Value::error("#FIELD!");
    };
    if !ctx.charge_text(path) {
        return Value::error(ERR_VALUE);
    }
    match resolve_field_ref(entity, path, policy) {
        Ok(EntityFieldValue::Text(text)) if ctx.charge_text(text) => Value::Text(text.clone()),
        Ok(EntityFieldValue::Number(n) | EntityFieldValue::DateSerial(n)) => Value::Number(*n),
        Ok(EntityFieldValue::Bool(flag)) => Value::Bool(*flag),
        // A rich result needs another dot segment before it can become a cell scalar.
        Ok(_) => Value::error(ERR_VALUE),
        Err(error) => Value::error(error.literal()),
    }
}

fn evaluate_call<'a>(
    name: &str,
    args: &'a [Expr],
    sheet_index: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Value {
    if ctx.truncated {
        return Value::error(ERR_VALUE);
    }
    if !ctx.charge_text(name) {
        return Value::error(ERR_VALUE);
    }
    let upper = name.to_ascii_uppercase();
    let name = upper.as_str();
    let canonical = name.strip_prefix("_XLFN.").unwrap_or(name);
    let call = resolve_call(name);
    match call {
        Some(Builtin::Reference(arity)) => {
            return functions_x06::evaluate(canonical, arity, args, sheet_index, ctx, depth);
        }
        Some(Builtin::Lambda) => {
            if !ctx.lambdas.enter(depth) {
                return Value::error(ERR_NUM);
            }
            return lambda::evaluate(canonical, args, sheet_index, ctx, depth)
                .unwrap_or_else(|error| error);
        }
        Some(Builtin::Filter) => return filter_sort::filter(args, sheet_index, ctx, depth),
        Some(Builtin::Conditional) => {
            return evaluate_conditional(canonical, args, sheet_index, ctx, depth)
        }
        Some(Builtin::ErrorHandler) => {
            if args.len() != 2 {
                return malformed_arity_error(args, sheet_index, ctx, depth);
            }
            let (Some(value), Some(fallback)) = (args.first(), args.get(1)) else {
                return Value::error(ERR_VALUE);
            };
            let saved_boundary = ctx.boundary_overflow;
            let value = evaluate_expr(value, sheet_index, ctx, depth + 1);
            if ctx.truncated {
                return Value::error(ERR_VALUE);
            }
            if contains_cycle_error(&value) {
                return Value::error(ERR_CYCLE);
            }
            let array_input = is_array_like(&value);
            let catch_all = name == "IFERROR";
            let selected = if array_input {
                replace_array_errors(
                    value,
                    fallback,
                    catch_all,
                    saved_boundary,
                    sheet_index,
                    ctx,
                    depth,
                )
                .unwrap_or_else(|error| error)
            } else if value
                .error_literal()
                .is_some_and(|e| catch_all || e == ERR_NA)
            {
                // A caught boundary error must not leak onto the fallback.
                ctx.boundary_overflow = saved_boundary;
                evaluate_expr(fallback, sheet_index, ctx, depth + 1)
            } else {
                value
            };
            if depth == 0 {
                ctx.budget.branch_shape = match &selected {
                    Value::Array { rows, cols, .. } => Some((*rows as u32, *cols as u32)),
                    Value::RangeRef { origin, .. } => Some((
                        origin.row_end - origin.row_start + 1,
                        origin.column_end - origin.column_start + 1,
                    )),
                    _ => None,
                };
            }
            return if array_input {
                selected
            } else {
                branch_value(selected, ctx)
            };
        }
        None if lambda::is_bound(name, sheet_index, ctx) => {
            if !ctx.lambdas.enter(depth) {
                return Value::error(ERR_NUM);
            }
            let function = evaluate_name(name, sheet_index, ctx, depth);
            return lambda::apply(function, args, sheet_index, ctx, depth);
        }
        _ => {}
    }
    if (matches!(
        canonical,
        "ERROR.TYPE"
            | "ISREF"
            | "ISFORMULA"
            | "ISERR"
            | "ISERROR"
            | "ISNA"
            | "ISBLANK"
            | "ISLOGICAL"
            | "ISNONTEXT"
            | "ISNUMBER"
            | "ISTEXT"
            | "ISEVEN"
            | "ISODD"
    ) && args.len() != 1)
        || (name == "SUBTOTAL" && !(2..=255).contains(&args.len()))
    {
        return malformed_arity_error(args, sheet_index, ctx, depth);
    }
    let saved_boundary = ctx.boundary_overflow;
    let mut evaluated = Vec::with_capacity(args.len());
    for argument in args {
        if ctx.truncated {
            return Value::error(ERR_VALUE);
        }
        let value = evaluate_expr(argument, sheet_index, ctx, depth + 1);
        if ctx.truncated {
            return Value::error(ERR_VALUE);
        }
        if contains_cycle_error(&value) {
            return Value::error(ERR_CYCLE);
        }
        let mut value = value;
        if matches!(upper.as_str(), "SUBTOTAL" | "AGGREGATE" | "_XLFN.AGGREGATE")
            && functions_x01::calculated_array(argument)
        {
            if let Value::Array { origin, .. } = &mut value {
                *origin = None;
            }
        }
        evaluated.push(value);
    }
    let result = match call {
        Some(Builtin::FieldValue) => evaluate_field_value(&evaluated, ctx),
        Some(Builtin::Microsoft365) => {
            functions_x31::evaluate(canonical, evaluated, sheet_index, ctx, depth)
                .unwrap_or_else(|error| error)
        }
        Some(Builtin::Generate(generator)) => generator
            .evaluate(args, evaluated, ctx)
            .unwrap_or_else(Value::Error),
        Some(Builtin::Eager(function)) => function.evaluate(name, evaluated, sheet_index, ctx),
        _ => Value::error(ERR_NAME),
    };
    // Information predicates can consume an intermediate #SPILL!. A later
    // unrelated error must not inherit that array's boundary diagnostic.
    if result.error_literal() != Some(ERR_SPILL) {
        ctx.boundary_overflow = saved_boundary;
    }
    result
}

/// Arguments of a malformed-arity call are still evaluated in order so a
/// cycle or missing formula-cell result cannot be hidden behind the arity
/// error and masked by an outer error handler.
fn malformed_arity_error<'a>(
    args: &'a [Expr],
    sheet_index: usize,
    ctx: &mut EvalContext<'a>,
    depth: usize,
) -> Value {
    for argument in args {
        if ctx.truncated {
            return Value::error(ERR_VALUE);
        }
        let value = evaluate_expr(argument, sheet_index, ctx, depth + 1);
        if ctx.truncated {
            return Value::error(ERR_VALUE);
        }
        if contains_cycle_error(&value) {
            return Value::error(ERR_CYCLE);
        }
    }
    Value::error(ERR_VALUE)
}

// Resolve eager worksheet calls before reading any arguments. The graph uses
// this same dispatch table, including each family's accepted OOXML aliases.
enum EagerFunction {
    Cube,
    Database,
    Depreciation,
    Unique,
    Sort,
    SortBy,
    ConditionalSum,
    SumProduct,
    Rounding,
    Aggregate,
    Sum,
    ConditionalStats,
    DescriptiveStats,
    Count,
    CountA,
    Logical,
    Not,
    Boolean,
    External,
    Legacy,
    Information,
    Complex,
    Engineering,
    Bonds,
    Finance,
    Discrete,
    Statistics,
    Continuous,
    Regression,
    Calendar,
    TextFormat,
    Text,
    ArrayShape,
    Math,
    Trig(crate::functions_x03::Function),
    Matrix(crate::functions_x04::Function),
    Variance(stats_var::Function),
}

impl EagerFunction {
    fn lookup(name: &str) -> Option<Self> {
        if let Some(function) = crate::functions_x03::lookup(name) {
            return Some(Self::Trig(function));
        }
        if let Some(function) = stats_var::Function::lookup(name) {
            return Some(Self::Variance(function));
        }
        if let Some(function) = crate::functions_x04::lookup(name) {
            return Some(Self::Matrix(function));
        }
        Some(match name {
            "DCOUNT" | "DCOUNTA" | "DGET" | "DAVERAGE" | "DMAX" | "DMIN" | "DSUM" | "DPRODUCT"
            | "DSTDEV" | "DSTDEVP" | "DVAR" | "DVARP" => Self::Database,
            "SLN" | "SYD" | "DB" | "DDB" | "VDB" | "AMORLINC" | "AMORDEGRC" | "DOLLARDE"
            | "DOLLARFR" | "EUROCONVERT" => Self::Depreciation,
            "UNIQUE" | "_XLFN.UNIQUE" => Self::Unique,
            "SORT" | "_XLFN._XLWS.SORT" | "_XLFN.SORT" => Self::Sort,
            "SORTBY" | "_XLFN.SORTBY" => Self::SortBy,
            "SUMIF" | "SUMIFS" => Self::ConditionalSum,
            "SUMPRODUCT" => Self::SumProduct,
            "ROUND" | "ROUNDUP" | "ROUNDDOWN" | "MROUND" => Self::Rounding,
            "SUBTOTAL" | "AGGREGATE" | "_XLFN.AGGREGATE" => Self::Aggregate,
            "SUM" | "SUMSQ" => Self::Sum,
            "COUNTBLANK" | "COUNTIF" | "COUNTIFS" | "AVERAGEIF" | "AVERAGEIFS" | "MAXIFS"
            | "MINIFS" | "_XLFN.MAXIFS" | "_XLFN.MINIFS" => Self::ConditionalStats,
            "AVERAGE" | "AVERAGEA" | "MIN" | "MINA" | "MAX" | "MAXA" | "GEOMEAN" | "HARMEAN"
            | "TRIMMEAN" | "AVEDEV" | "DEVSQ" | "MEDIAN" | "MODE.MULT" | "MODE.SNGL"
            | "_XLFN.MODE.MULT" | "_XLFN.MODE.SNGL" => Self::DescriptiveStats,
            "COUNT" => Self::Count,
            "COUNTA" => Self::CountA,
            "AND" | "OR" | "XOR" | "_XLFN.XOR" => Self::Logical,
            "NOT" => Self::Not,
            "TRUE" | "FALSE" => Self::Boolean,
            "MODE" | "STDEV" | "STDEVP" | "VAR" | "VARP" | "PERCENTILE" | "PERCENTRANK"
            | "QUARTILE" | "RANK" | "COVAR" | "FTEST" | "CHITEST" | "TTEST" | "ZTEST"
            | "NORMSDIST" | "NORMSINV" | "CEILING" | "FLOOR" | "CHIDIST" | "CHIINV" | "TINV"
            | "CRITBINOM" | "EXPONDIST" | "GAMMAINV" | "NEGBINOMDIST" | "POISSON" | "LOGINV"
            | "LOGNORMDIST" | "NORMINV" | "CONFIDENCE" | "FDIST" | "FINV" | "TDIST"
            | "BINOMDIST" | "GAMMADIST" | "HYPGEOMDIST" | "NORMDIST" | "WEIBULL" | "BETADIST"
            | "BETAINV" => Self::Legacy,
            "COUPDAYBS" | "COUPDAYS" | "COUPDAYSNC" | "COUPNCD" | "COUPNUM" | "COUPPCD"
            | "PRICE" | "YIELD" | "DURATION" | "MDURATION" | "ODDFPRICE" | "ODDFYIELD"
            | "ODDLPRICE" | "ODDLYIELD" | "PRICEDISC" | "YIELDDISC" | "DISC" | "INTRATE"
            | "RECEIVED" | "PRICEMAT" | "YIELDMAT" | "ACCRINTM" | "ACCRINT" | "TBILLEQ"
            | "TBILLPRICE" | "TBILLYIELD" => Self::Bonds,
            "IRR" | "MIRR" | "NPV" | "XIRR" | "XNPV" | "FVSCHEDULE" | "CUMIPMT" | "CUMPRINC"
            | "IPMT" | "ISPMT" | "PMT" | "PPMT" | "EFFECT" | "FV" | "NOMINAL" | "NPER"
            | "PDURATION" | "PV" | "RATE" | "RRI" | "_XLFN.PDURATION" | "_XLFN.RRI" => {
                Self::Finance
            }
            "_XLFN.UNICHAR" | "_XLFN.UNICODE" | "_XLFN.DBCS" | "CHAR" | "UNICHAR" | "CODE"
            | "UNICODE" | "PHONETIC" | "EXACT" | "LEN" | "LENB" | "LEFT" | "LEFTB" | "RIGHT"
            | "RIGHTB" | "MID" | "MIDB" | "FIND" | "FINDB" | "SEARCH" | "SEARCHB" | "ASC"
            | "DBCS" | "JIS" | "CLEAN" | "LOWER" | "UPPER" | "TRIM" | "PROPER" => Self::Text,
            _ if array_shape::arity(name).is_some() => Self::ArrayShape,
            _ => match name.strip_prefix("_XLFN.").unwrap_or(name) {
                "ABS" | "ARABIC" | "BASE" | "CEILING.MATH" | "FLOOR.MATH" | "CEILING.PRECISE"
                | "FLOOR.PRECISE" | "ISO.CEILING" | "DECIMAL" | "EVEN" | "ODD" | "EXP" | "INT"
                | "LN" | "LOG" | "LOG10" | "MOD" | "QUOTIENT" | "PI" | "POWER" | "PRODUCT"
                | "ROMAN" | "SIGN" | "SQRT" | "SQRTPI" | "TRUNC" => Self::Math,
                "CUBEMEMBER" | "CUBEMEMBERPROPERTY" | "CUBEKPIMEMBER" | "CUBERANKEDMEMBER"
                | "CUBESET" | "CUBESETCOUNT" | "CUBEVALUE" => Self::Cube,
                "CALL" | "REGISTER.ID" | "WEBSERVICE" | "RTD" | "IMAGE" | "STOCKHISTORY"
                | "ENCODEURL" | "FILTERXML" => Self::External,
                "INFO" | "ISREF" | "ISFORMULA" | "SHEET" | "SHEETS" | "TYPE" | "ERROR.TYPE"
                | "ISERR" | "ISERROR" | "ISNA" | "ISBLANK" | "ISLOGICAL" | "ISNONTEXT"
                | "ISNUMBER" | "ISTEXT" | "ISEVEN" | "ISODD" | "N" | "CELL" | "NA" => {
                    Self::Information
                }
                "ERF" | "ERF.PRECISE" | "ERFC" | "ERFC.PRECISE" | "BESSELI" | "BESSELJ"
                | "BESSELK" | "BESSELY" | "COMPLEX" | "IMSUM" | "IMPRODUCT" | "IMSUB" | "IMDIV"
                | "IMPOWER" | "IMABS" | "IMAGINARY" | "IMARGUMENT" | "IMCONJUGATE" | "IMREAL"
                | "IMEXP" | "IMLN" | "IMLOG10" | "IMLOG2" | "IMSQRT" | "IMCOS" | "IMCOSH"
                | "IMCOT" | "IMCSC" | "IMCSCH" | "IMSEC" | "IMSECH" | "IMSIN" | "IMSINH"
                | "IMTAN" => Self::Complex,
                "CONVERT" | "DELTA" | "GESTEP" | "BITAND" | "BITOR" | "BITXOR" | "BITLSHIFT"
                | "BITRSHIFT" | "BIN2OCT" | "BIN2DEC" | "BIN2HEX" | "OCT2BIN" | "OCT2DEC"
                | "OCT2HEX" | "DEC2BIN" | "DEC2OCT" | "DEC2HEX" | "HEX2BIN" | "HEX2OCT"
                | "HEX2DEC" => Self::Engineering,
                "BINOM.DIST" | "BINOM.DIST.RANGE" | "BINOM.INV" | "POISSON.DIST"
                | "NEGBINOM.DIST" | "HYPGEOM.DIST" | "PERMUT" | "PERMUTATIONA" | "PROB" => {
                    Self::Discrete
                }
                "CHISQ.TEST" | "F.TEST" | "T.TEST" | "Z.TEST" | "CONFIDENCE.NORM"
                | "CONFIDENCE.T" | "CHISQ.DIST" | "CHISQ.DIST.RT" | "CHISQ.INV"
                | "CHISQ.INV.RT" | "F.DIST" | "F.DIST.RT" | "F.INV" | "F.INV.RT" | "T.DIST"
                | "T.DIST.RT" | "T.DIST.2T" | "T.INV" | "T.INV.2T" => Self::Statistics,
                "BETA.DIST" | "BETA.INV" | "GAMMA" | "GAMMALN" | "GAMMALN.PRECISE"
                | "GAMMA.DIST" | "GAMMA.INV" | "WEIBULL.DIST" | "NORM.DIST" | "LOGNORM.DIST"
                | "NORM.S.DIST" | "NORM.INV" | "LOGNORM.INV" | "NORM.S.INV" | "PHI" | "GAUSS"
                | "EXPON.DIST" | "FISHER" | "FISHERINV" => Self::Continuous,
                "CORREL"
                | "COVARIANCE.P"
                | "COVARIANCE.S"
                | "PEARSON"
                | "RSQ"
                | "INTERCEPT"
                | "SLOPE"
                | "STEYX"
                | "FORECAST"
                | "FORECAST.LINEAR"
                | "LINEST"
                | "LOGEST"
                | "TREND"
                | "GROWTH"
                | "FORECAST.ETS"
                | "FORECAST.ETS.STAT"
                | "FORECAST.ETS.CONFINT"
                | "FORECAST.ETS.SEASONALITY" => Self::Regression,
                "TODAY" | "NOW" | "DAY" | "MONTH" | "YEAR" | "DATEVALUE" | "HOUR" | "MINUTE"
                | "SECOND" | "TIMEVALUE" | "ISOWEEKNUM" | "WEEKDAY" | "WEEKNUM" | "DAYS"
                | "EDATE" | "EOMONTH" | "DAYS360" | "YEARFRAC" | "NETWORKDAYS" | "WORKDAY"
                | "NETWORKDAYS.INTL" | "WORKDAY.INTL" | "DATE" | "TIME" | "DATEDIF" => {
                    Self::Calendar
                }
                "T" | "BAHTTEXT" | "VALUE" | "ARRAYTOTEXT" | "VALUETOTEXT" | "DOLLAR" | "FIXED"
                | "NUMBERVALUE" | "CONCAT" | "CONCATENATE" | "TEXTJOIN" | "TEXTAFTER"
                | "TEXTBEFORE" | "TEXTSPLIT" | "REPLACE" | "REPLACEB" | "SUBSTITUTE" | "REPT"
                | "TEXT" => Self::TextFormat,
                _ => return None,
            },
        })
    }

    fn evaluate(
        self,
        name: &str,
        args: Vec<Value>,
        sheet_index: usize,
        ctx: &mut EvalContext<'_>,
    ) -> Value {
        let array_result = |result| match result {
            Ok(value) | Err(value) => value,
        };
        match self {
            Self::Matrix(function) => array_result(function(args, ctx)),
            Self::Variance(function) => function.evaluate(args, ctx),
            Self::Math => crate::functions_x02::evaluate(name, args),
            Self::Trig(function) => {
                function.evaluate(name, args.into_iter().map(Value::coerce_number))
            }
            Self::Cube => cube::evaluate(name, args),
            Self::Database => match database::evaluate(name, args, ctx) {
                Ok(value) | Err(value) => value,
            },
            Self::Depreciation => financial::evaluate(name, args, ctx),
            Self::Unique => array_result(filter_sort::unique(args, ctx)),
            Self::Sort => array_result(filter_sort::sort(args, ctx)),
            Self::SortBy => array_result(filter_sort::sort_by(args, ctx)),
            Self::ConditionalSum => functions_x01::conditional_sum(name, args, ctx),
            Self::SumProduct => functions_x01::sumproduct(args, ctx),
            Self::Rounding => functions_x01::round(name, args),
            Self::Aggregate => functions_x01::aggregate(name, args, sheet_index, ctx),
            Self::Sum => {
                if args.is_empty() || args.len() > 255 {
                    return Value::error(ERR_VALUE);
                }
                let mut total = 0.0;
                for arg in args {
                    match collect_numbers(arg, &mut total, |sum, value| {
                        *sum += if name == "SUMSQ" {
                            value * value
                        } else {
                            value
                        };
                        Ok(())
                    }) {
                        Ok(()) => {}
                        Err(value) => return value,
                    }
                }
                if total.is_finite() {
                    Value::Number(total)
                } else {
                    Value::error(ERR_NUM)
                }
            }
            Self::ConditionalStats => {
                functions_x14::conditional(name.trim_start_matches("_XLFN."), &args, ctx)
                    .unwrap_or_else(|error| error)
            }
            Self::DescriptiveStats => {
                functions_x14::statistic(name.trim_start_matches("_XLFN."), args, ctx)
            }
            Self::Count | Self::CountA if args.len() > 255 => Value::error(ERR_VALUE),
            Self::Count => {
                let mut count = 0usize;
                for arg in args {
                    match count_numbers(arg) {
                        Ok(value) => count += value,
                        Err(value) => return value,
                    }
                }
                Value::Number(count as f64)
            }
            Self::CountA => {
                let mut count = 0usize;
                for arg in args {
                    if contains_cycle_error(&arg) {
                        return Value::error(ERR_CYCLE);
                    }
                    count += count_non_empty(arg);
                }
                Value::Number(count as f64)
            }
            Self::Logical => {
                if !(1..=255).contains(&args.len()) {
                    return Value::error(ERR_VALUE);
                }
                let mut result = name == "AND";
                let mut seen = false;
                for arg in args {
                    let mut booleans = Vec::new();
                    if let Err(value) = collect_booleans(arg, &mut booleans) {
                        return value;
                    }
                    for flag in booleans {
                        seen = true;
                        result = match name {
                            "AND" => result && flag,
                            "OR" => result || flag,
                            _ => result ^ flag,
                        };
                    }
                }
                if seen {
                    Value::Bool(result)
                } else {
                    Value::error(ERR_VALUE)
                }
            }
            Self::Not => {
                if args.len() != 1 {
                    return Value::error(ERR_VALUE);
                }
                match args.into_iter().next().map(Value::coerce_bool) {
                    Some(Ok(flag)) => Value::Bool(!flag),
                    Some(Err(literal)) => Value::Error(literal),
                    None => Value::error(ERR_VALUE),
                }
            }
            Self::Boolean if args.is_empty() => Value::Bool(name == "TRUE"),
            Self::Boolean => Value::error(ERR_VALUE),
            Self::External => external::evaluate(name, args, ctx),
            Self::Legacy => legacy::evaluate(name, args, ctx),
            Self::Information => info::evaluate(name, args, sheet_index, ctx),
            Self::Complex => {
                engineering::evaluate_complex(name, args, ctx).unwrap_or_else(Value::Error)
            }
            Self::Engineering => engineering::evaluate(name, args).unwrap_or_else(Value::Error),
            Self::Bonds => bonds::evaluate(name, args, ctx),
            Self::Finance => finance::evaluate(name, args, ctx),
            Self::Discrete => discrete::evaluate(name, args, ctx),
            Self::Statistics => statistics::evaluate(name, args, ctx),
            Self::Continuous => continuous::evaluate(name, args, ctx),
            Self::Regression => regression::evaluate(name, args, ctx).unwrap_or_else(|error| error),
            Self::Calendar => functions_x13::evaluate(name, args, ctx),
            Self::TextFormat => functions_x12::evaluate(name, args, ctx),
            Self::Text => {
                crate::functions_x11::evaluate(name, args, ctx).unwrap_or_else(Value::Error)
            }
            Self::ArrayShape => array_result(array_shape::evaluate(name, args, ctx)),
        }
    }
}

pub(crate) fn collect_numbers<T>(
    value: Value,
    state: &mut T,
    mut apply: impl FnMut(&mut T, f64) -> std::result::Result<(), Value>,
) -> std::result::Result<(), Value> {
    match value {
        Value::Range(items) | Value::RangeRef { items, .. } => {
            for item in items {
                collect_reference_number(item, state, &mut apply)?;
            }
            Ok(())
        }
        Value::Array { values, .. } => {
            for item in values {
                collect_reference_number(item, state, &mut apply)?;
            }
            Ok(())
        }
        Value::Reference(inner, ..) => collect_reference_number(*inner, state, &mut apply),
        Value::Error(literal) => Err(Value::Error(literal)),
        other => {
            let number = other.coerce_number().map_err(Value::Error)?;
            apply(state, number)
        }
    }
}

fn collect_reference_number<T>(
    item: Value,
    state: &mut T,
    apply: &mut impl FnMut(&mut T, f64) -> std::result::Result<(), Value>,
) -> std::result::Result<(), Value> {
    match item {
        Value::Lambda(_) => Err(Value::error(ERR_CALC)),
        Value::Error(literal) => Err(Value::Error(literal)),
        Value::Number(number) => apply(state, number),
        Value::Empty | Value::Text(_) | Value::Bool(_) => Ok(()),
        Value::Range(_) | Value::RangeRef { .. } | Value::Array { .. } | Value::Reference(..) => {
            Err(Value::error(ERR_VALUE))
        }
    }
}

fn collect_plain_numbers(
    value: Value,
    output: &mut Vec<f64>,
    include_text_and_logicals: bool,
) -> std::result::Result<(), Value> {
    match value {
        Value::Range(items)
        | Value::RangeRef { items, .. }
        | Value::Array { values: items, .. } => {
            for item in items {
                collect_reference_plain_number(item, output, include_text_and_logicals)?;
            }
            Ok(())
        }
        Value::Reference(inner, ..) => {
            collect_reference_plain_number(*inner, output, include_text_and_logicals)
        }
        Value::Error(literal) => Err(Value::Error(literal)),
        other => {
            let number = other.coerce_number().map_err(Value::Error)?;
            output.push(number);
            Ok(())
        }
    }
}

fn collect_reference_plain_number(
    item: Value,
    output: &mut Vec<f64>,
    include_text_and_logicals: bool,
) -> std::result::Result<(), Value> {
    match item {
        Value::Lambda(_) => Err(Value::error(ERR_CALC)),
        Value::Error(literal) => Err(Value::Error(literal)),
        Value::Number(number) => {
            output.push(number);
            Ok(())
        }
        Value::Text(_) | Value::Bool(_) if include_text_and_logicals => {
            output.push(if matches!(item, Value::Bool(true)) {
                1.0
            } else {
                0.0
            });
            Ok(())
        }
        Value::Empty | Value::Text(_) | Value::Bool(_) => Ok(()),
        Value::Range(_) | Value::RangeRef { .. } | Value::Array { .. } | Value::Reference(..) => {
            Err(Value::error(ERR_VALUE))
        }
    }
}

fn count_numbers(value: Value) -> std::result::Result<usize, Value> {
    match value {
        Value::Range(items) | Value::RangeRef { items, .. } => Ok(items
            .into_iter()
            .filter(|item| matches!(item, Value::Number(_)))
            .count()),
        Value::Array { values, .. } => Ok(values
            .into_iter()
            .filter(|item| matches!(item, Value::Number(_)))
            .count()),
        Value::Reference(inner, ..) => Ok(usize::from(matches!(*inner, Value::Number(_)))),
        Value::Error(literal) => Err(Value::Error(literal)),
        Value::Lambda(_) => Err(Value::error(ERR_CALC)),
        Value::Number(_) => Ok(1),
        Value::Text(ref text) if parse_number_text(text).is_some() => Ok(1),
        Value::Bool(_) => Ok(1),
        Value::Text(_) | Value::Empty => Ok(0),
    }
}

fn count_non_empty(value: Value) -> usize {
    match value {
        Value::Range(items) | Value::RangeRef { items, .. } => items
            .into_iter()
            .filter(|item| !matches!(item, Value::Empty))
            .count(),
        Value::Array { values, .. } => values
            .into_iter()
            .filter(|item| !matches!(item, Value::Empty))
            .count(),
        Value::Reference(inner, ..) => usize::from(!matches!(*inner, Value::Empty)),
        Value::Empty => 0,
        _ => 1,
    }
}

fn contains_cycle_error(value: &Value) -> bool {
    match value {
        Value::Error(literal) => literal == ERR_CYCLE,
        Value::Reference(inner, ..) => contains_cycle_error(inner),
        Value::Range(items) | Value::RangeRef { items, .. } => {
            items.iter().any(contains_cycle_error)
        }
        Value::Array { values, .. } => values.iter().any(contains_cycle_error),
        _ => false,
    }
}

fn collect_booleans(value: Value, output: &mut Vec<bool>) -> std::result::Result<(), Value> {
    match value {
        Value::Range(items) | Value::RangeRef { items, .. } => {
            for item in items {
                collect_reference_boolean(item, output)?;
            }
            Ok(())
        }
        Value::Array { values, .. } => {
            for item in values {
                collect_reference_boolean(item, output)?;
            }
            Ok(())
        }
        Value::Reference(inner, ..) => collect_reference_boolean(*inner, output),
        Value::Error(literal) => Err(Value::Error(literal)),
        other => {
            let flag = other.coerce_bool().map_err(Value::Error)?;
            output.push(flag);
            Ok(())
        }
    }
}

fn collect_reference_boolean(
    item: Value,
    output: &mut Vec<bool>,
) -> std::result::Result<(), Value> {
    match item {
        Value::Lambda(_) => Err(Value::error(ERR_CALC)),
        Value::Error(literal) => Err(Value::Error(literal)),
        Value::Bool(flag) => {
            output.push(flag);
            Ok(())
        }
        Value::Number(number) => {
            output.push(number != 0.0);
            Ok(())
        }
        Value::Empty | Value::Text(_) => Ok(()),
        Value::Range(_) | Value::RangeRef { .. } | Value::Array { .. } | Value::Reference(..) => {
            Err(Value::error(ERR_VALUE))
        }
    }
}

fn flatten_text(value: Value) -> std::result::Result<String, Value> {
    match value {
        Value::Range(items) | Value::RangeRef { items, .. } => {
            let mut output = String::new();
            let mut units = 0usize;
            for item in items {
                let text = flatten_text(item)?;
                if !append_within_text_limit(&mut output, &mut units, &text) {
                    return Err(Value::error(ERR_VALUE));
                }
            }
            Ok(output)
        }
        Value::Array { values, .. } => {
            let mut output = String::new();
            let mut units = 0usize;
            for item in values {
                let text = flatten_text(item)?;
                if !append_within_text_limit(&mut output, &mut units, &text) {
                    return Err(Value::error(ERR_VALUE));
                }
            }
            Ok(output)
        }
        Value::Reference(inner, ..) => flatten_text(*inner),
        Value::Error(literal) => Err(Value::Error(literal)),
        other => other.coerce_text().map_err(Value::Error),
    }
}

fn append_within_text_limit(output: &mut String, units: &mut usize, text: &str) -> bool {
    let total = units.saturating_add(text.encode_utf16().count());
    if total > MAX_TEXT_UNITS {
        return false;
    }
    *units = total;
    output.push_str(text);
    true
}

/// Convert a final expression value into the scalar cell result stored in a
/// formula cache. A remaining range is a `#VALUE!` error because dynamic
/// arrays are outside the C02 profile; an empty reference result becomes 0.
pub(crate) fn finalize_value(value: Value) -> CellValue {
    match value {
        Value::Lambda(_) => CellValue::Error(ERR_CALC.to_owned()),
        Value::Empty => CellValue::Number(0.0),
        Value::Number(number) => {
            if number.is_finite() {
                CellValue::Number(number)
            } else {
                CellValue::Error(ERR_NUM.to_owned())
            }
        }
        Value::Text(text) => {
            // Control characters can occur inside CLEAN(CHAR(...)), but a final cache must be valid XML.
            if crate::value::validate_text(&text).is_err() {
                CellValue::Error(ERR_VALUE.to_owned())
            } else {
                CellValue::Text(text)
            }
        }
        Value::Bool(flag) => CellValue::Boolean(flag),
        Value::Error(literal) => {
            if is_supported_error(&literal) {
                CellValue::Error(literal)
            } else {
                CellValue::Error(ERR_VALUE.to_owned())
            }
        }
        Value::Range(_) | Value::RangeRef { .. } | Value::Array { .. } => {
            CellValue::Error(ERR_VALUE.to_owned())
        }
        Value::Reference(inner, ..) => finalize_value(*inner),
    }
}

/// Evaluate one parsed AST without touching the workbook caches. Used by the
/// recalculator and by already-parsed testing helpers.
#[cfg(test)]
pub(crate) fn evaluate_to_cell_value(
    expr: &Expr,
    sheet_index: usize,
    workbook: &Workbook,
    names: &ParsedNames,
    overlay: &ResultOverlay,
) -> CellValue {
    let mut budget = EvalBudget::new(EVAL_WORK_BUDGET);
    evaluate_to_cell_value_with_budget(expr, sheet_index, workbook, names, overlay, &mut budget)
}

/// Evaluate one parsed AST using a caller-owned work budget so a whole
/// recalculation run can bound its total evaluation work.
#[cfg(test)]
pub(crate) fn evaluate_to_cell_value_with_budget(
    expr: &Expr,
    sheet_index: usize,
    workbook: &Workbook,
    names: &ParsedNames,
    overlay: &ResultOverlay,
    budget: &mut EvalBudget,
) -> CellValue {
    let empty_spills = BTreeMap::new();
    let empty_blocked = BTreeMap::new();
    let mut ctx = EvalContext {
        entities: None,
        random: RandomStream::standalone(workbook),
        lambdas: lambda::State::default(),
        workbook,
        names,
        overlay,
        dynamic_depths: None,
        spill_ranges: &empty_spills,
        blocked_spills: &empty_blocked,
        current_cell: None,
        boundary_overflow: None,
        name_stack: Vec::new(),
        name_cache: BTreeMap::new(),
        budget,
        truncated: false,
        cycle_hits: 0,
    };
    let value = evaluate_expr(expr, sheet_index, &mut ctx, 0);
    if ctx.truncated {
        return CellValue::Error(ERR_VALUE.to_owned());
    }
    finalize_value(value)
}

/// Evaluate a formula cell at `location` for dynamic-array spill execution.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_for_spill_with_budget(
    expr: &Expr,
    location: CellLocation,
    workbook: &Workbook,
    names: &ParsedNames,
    overlay: &ResultOverlay,
    dynamic_depths: Option<&BTreeMap<(usize, CellAddr), usize>>,
    spill: &SpillState,
    run_seed: u64,
    budget: &mut EvalBudget,
) -> EvalOutput {
    let sheet_index = location.sheet_index;
    let anchor = location.address;
    budget.dynamic_depth = usize::from(dynamic_depths.is_some());
    let mut ctx = EvalContext {
        entities: None,
        random: RandomStream::for_cell(run_seed, location),
        lambdas: lambda::State::default(),
        workbook,
        names,
        overlay,
        dynamic_depths,
        spill_ranges: &spill.ranges,
        blocked_spills: &spill.blocked,
        current_cell: Some((sheet_index, anchor)),
        boundary_overflow: None,
        name_stack: Vec::new(),
        name_cache: BTreeMap::new(),
        budget,
        truncated: false,
        cycle_hits: 0,
    };
    let value = evaluate_expr(expr, sheet_index, &mut ctx, 0);
    if let Some((rows, cols)) = ctx.boundary_overflow {
        if matches!(&value, Value::Error(lit) if lit == ERR_SPILL) {
            return EvalOutput::BoundaryOverflow { rows, cols };
        }
    }
    if ctx.truncated {
        return EvalOutput::Scalar(CellValue::Error(ERR_VALUE.to_owned()));
    }
    match value {
        Value::RangeRef { origin, .. } => {
            let rows = origin.row_end - origin.row_start + 1;
            let cols = origin.column_end - origin.column_start + 1;
            let fits_row = anchor
                .row()
                .checked_add(rows - 1)
                .is_some_and(|r| r <= CellAddr::MAX_ROW);
            let fits_col = anchor
                .column()
                .checked_add(cols - 1)
                .is_some_and(|c| c <= CellAddr::MAX_COLUMN);
            if !fits_row || !fits_col {
                return EvalOutput::BoundaryOverflow { rows, cols };
            }
            if (u64::from(rows) * u64::from(cols)) > MAX_SPILL_CELLS as u64 {
                ctx.truncated = true;
                ctx.budget.mark_truncated();
                return EvalOutput::Scalar(CellValue::Error(ERR_VALUE.to_owned()));
            }
            match materialize_origin_dense(origin, &mut ctx) {
                Ok((r, c, vals)) => {
                    let finalized = vals.into_iter().map(finalize_value).collect();
                    EvalOutput::Array {
                        rows: r as u32,
                        cols: c as u32,
                        values: finalized,
                    }
                }
                Err(Value::Error(lit)) if lit == ERR_CYCLE => {
                    EvalOutput::Scalar(CellValue::Error(ERR_VALUE.to_owned()))
                }
                Err(other) => EvalOutput::Scalar(finalize_value(other)),
            }
        }
        Value::Array {
            rows, cols, values, ..
        } => {
            if rows == 0 || cols == 0 {
                return EvalOutput::EmptyArray;
            }
            if rows == 1 && cols == 1 {
                return EvalOutput::Scalar(
                    values
                        .into_iter()
                        .next()
                        .map(finalize_value)
                        .unwrap_or(CellValue::Error(ERR_CALC.to_owned())),
                );
            }
            let finalized = values.into_iter().map(finalize_value).collect();
            EvalOutput::Array {
                rows: rows as u32,
                cols: cols as u32,
                values: finalized,
            }
        }
        other => EvalOutput::Scalar(finalize_value(other)),
    }
}

/// Build the parsed defined-name table from definitions already decoded from
/// `<definedNames>`, keyed by `(local_sheet_id, lowercased name)`.
pub(crate) fn parse_defined_name_expressions(
    definitions: &[(Option<usize>, String, String)],
) -> ParsedNames {
    let mut parsed = ParsedNames::new();
    for (scope, name, formula) in definitions {
        parsed.insert((*scope, name.to_lowercase()), parse_formula(formula).ok());
    }
    parsed
}

/// Build an overlay from valid calculated caches and live spill values.
fn build_effective_overlay(workbook: &Workbook) -> ResultOverlay {
    let mut overlay = ResultOverlay::new();
    if workbook.calc.is_clean() {
        for (sheet_index, sheet) in workbook.sheets.iter().enumerate() {
            for (addr, cell) in sheet.cells() {
                if cell.formula.is_some() {
                    if let Some(cached) = &cell.cached {
                        overlay.insert((sheet_index, addr), cached.clone());
                    }
                }
            }
        }
        for (&key, value) in &workbook.calc.spill.ghost_values {
            overlay.insert(key, value.clone());
        }
    }
    overlay
}

/// Ensure a clean workbook view for CF/DV evaluation without trusting stale `<v>` caches.
pub(crate) fn fresh_eval_workbook(
    workbook: &Workbook,
) -> crate::error::Result<std::borrow::Cow<'_, Workbook>> {
    if workbook.calc.is_clean() {
        return Ok(std::borrow::Cow::Borrowed(workbook));
    }
    let has_formulas = workbook
        .sheets
        .iter()
        .any(|sheet| sheet.cells().any(|(_, c)| c.formula.is_some()));
    // The last formula may have been replaced while manual mode still
    // displays its followers. A validation or formatting probe must see
    // neither the old reference nor a previous obstruction.
    let spill = &workbook.calc.spill;
    if !has_formulas && spill.ranges.is_empty() && spill.blocked.is_empty() {
        return Ok(std::borrow::Cow::Borrowed(workbook));
    }
    let mut clone = workbook.clone_without_undo();
    crate::recalc::recalculate(&mut clone, crate::recalc::RecalcMode::Full)?;
    Ok(std::borrow::Cow::Owned(clone))
}

/// Evaluate a standalone formula/expression against a workbook (used by data
/// validation and conditional formatting). Never trusts uncalculated `<v>` caches.
pub(crate) fn evaluate_formula_text(
    workbook: &Workbook,
    sheet_index: usize,
    current_cell: Option<CellAddr>,
    formula: &str,
) -> crate::error::Result<CellValue> {
    evaluate_with_bindings(workbook, sheet_index, current_cell, formula, None)
}

impl Workbook {
    /// Evaluate a single expression with transient FIELDVALUE bindings keyed by
    /// (sheet index, cell). No entity or result is installed in the workbook.
    pub fn evaluate_formula_with_entities(
        &self,
        sheet_index: usize,
        formula: &str,
        entities: &BTreeMap<(usize, CellAddr), EntityValue>,
        policy: EntityAccessPolicy,
    ) -> crate::Result<CellValue> {
        if self.sheet(sheet_index).is_none() {
            return Err(crate::Error::Invalid("unknown formula sheet".into()));
        }
        if formula
            .chars()
            .nth(crate::model::MAX_FORMULA_CHARS)
            .is_some()
        {
            return Err(crate::Error::LimitExceeded(
                "entity formula too long".into(),
            ));
        }
        evaluate_with_bindings(self, sheet_index, None, formula, Some((entities, policy)))
    }
}

fn evaluate_with_bindings(
    workbook: &Workbook,
    sheet_index: usize,
    current_cell: Option<CellAddr>,
    formula: &str,
    entities: Option<EntityBindings<'_>>,
) -> crate::Result<CellValue> {
    let expr = match parse_formula(formula) {
        Ok(expr) => expr,
        Err(_) => return Ok(CellValue::Error(ERR_VALUE.to_owned())),
    };
    let effective = fresh_eval_workbook(workbook)?;
    let wb = effective.as_ref();
    let defs: Vec<(Option<usize>, String, String)> =
        crate::names::parse_defined_names(wb.meta.defined_names.as_deref())?
            .into_iter()
            .map(|entry| (entry.local_sheet_id, entry.name, entry.formula))
            .collect();
    let names = parse_defined_name_expressions(&defs);
    let overlay = build_effective_overlay(wb);
    let mut budget = EvalBudget::with_limits(
        EVAL_WORK_BUDGET,
        MAX_EVAL_VALUE_ELEMENTS,
        MAX_NAME_CACHE_BYTES,
    );
    let mut ctx = EvalContext {
        entities,
        random: RandomStream::standalone(wb),
        lambdas: lambda::State::default(),
        workbook: wb,
        names: &names,
        overlay: &overlay,
        dynamic_depths: None,
        spill_ranges: &wb.calc.spill.ranges,
        blocked_spills: &wb.calc.spill.blocked,
        current_cell: current_cell.map(|addr| (sheet_index, addr)),
        boundary_overflow: None,
        name_stack: Vec::new(),
        name_cache: BTreeMap::new(),
        budget: &mut budget,
        truncated: false,
        cycle_hits: 0,
    };
    let value = evaluate_expr(&expr, sheet_index, &mut ctx, 0);
    if ctx.truncated {
        return Err(crate::error::Error::LimitExceeded(
            "validation/formatting formula exceeded evaluation budget".to_owned(),
        ));
    }
    Ok(finalize_value(value))
}

/// Resolve a data-validation list source expression (range, defined name or
/// structured table reference) to display strings.
pub(crate) fn evaluate_list_source(
    workbook: &Workbook,
    sheet_index: usize,
    current_cell: Option<CellAddr>,
    formula: &str,
) -> crate::error::Result<Vec<String>> {
    let expr = match parse_formula(formula) {
        Ok(expr) => expr,
        Err(_) => return Ok(Vec::new()),
    };
    let effective = fresh_eval_workbook(workbook)?;
    let wb = effective.as_ref();
    let defs: Vec<(Option<usize>, String, String)> =
        crate::names::parse_defined_names(wb.meta.defined_names.as_deref())?
            .into_iter()
            .map(|entry| (entry.local_sheet_id, entry.name, entry.formula))
            .collect();
    let names = parse_defined_name_expressions(&defs);
    let overlay = build_effective_overlay(wb);
    let mut budget = EvalBudget::with_limits(
        EVAL_WORK_BUDGET,
        MAX_EVAL_VALUE_ELEMENTS,
        MAX_NAME_CACHE_BYTES,
    );
    let mut ctx = EvalContext {
        entities: None,
        random: RandomStream::standalone(wb),
        lambdas: lambda::State::default(),
        workbook: wb,
        names: &names,
        overlay: &overlay,
        dynamic_depths: None,
        spill_ranges: &wb.calc.spill.ranges,
        blocked_spills: &wb.calc.spill.blocked,
        current_cell: current_cell.map(|addr| (sheet_index, addr)),
        boundary_overflow: None,
        name_stack: Vec::new(),
        name_cache: BTreeMap::new(),
        budget: &mut budget,
        truncated: false,
        cycle_hits: 0,
    };
    let value = evaluate_expr(&expr, sheet_index, &mut ctx, 0);
    if ctx.truncated {
        return Err(crate::error::Error::LimitExceeded(
            "data validation list source exceeded evaluation budget".to_owned(),
        ));
    }
    let mut items = Vec::new();
    let push_scalar = |v: Value, out: &mut Vec<String>| {
        if matches!(v, Value::Empty) {
            return;
        }
        match finalize_value(v) {
            CellValue::Empty => {}
            CellValue::Text(s) => out.push(s),
            CellValue::Number(n) => out.push(format_number(n)),
            CellValue::Date(d) => out.push(format_number(d.serial())),
            CellValue::Boolean(b) => out.push(if b { "TRUE" } else { "FALSE" }.to_owned()),
            CellValue::Error(e) => out.push(e),
        }
    };
    match value {
        Value::Range(values) | Value::RangeRef { items: values, .. } => {
            for item in values {
                push_scalar(item, &mut items);
            }
        }
        Value::Array { values, .. } => {
            for item in values {
                push_scalar(item, &mut items);
            }
        }
        Value::Reference(inner, ..) => push_scalar(*inner, &mut items),
        other => push_scalar(other, &mut items),
    }
    Ok(items)
}

/// Parse and evaluate a standalone formula text in the context of a sheet.
#[cfg(test)]
pub(crate) fn evaluate_formula_text_test(
    formula: &str,
    sheet_index: usize,
    workbook: &Workbook,
    definitions: &[(String, String)],
) -> CellValue {
    let scoped: Vec<(Option<usize>, String, String)> = definitions
        .iter()
        .map(|(n, f)| (None, n.clone(), f.clone()))
        .collect();
    let parsed = parse_formula(formula);
    let names = parse_defined_name_expressions(&scoped);
    let overlay = ResultOverlay::new();
    match parsed {
        Ok(expr) => evaluate_to_cell_value(&expr, sheet_index, workbook, &names, &overlay),
        Err(_) => CellValue::Error(ERR_VALUE.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Workbook;

    fn addr(text: &str) -> CellAddr {
        match CellAddr::from_a1(text) {
            Ok(address) => address,
            Err(error) => panic!("bad address {text}: {error}"),
        }
    }

    fn eval(workbook: &Workbook, sheet: usize, formula: &str) -> CellValue {
        let definitions = workbook
            .defined_names()
            .expect("defined names readable")
            .into_iter()
            .map(|name| (name.name, name.formula))
            .collect::<Vec<_>>();
        evaluate_formula_text_test(formula, sheet, workbook, &definitions)
    }

    #[test]
    fn fieldvalue_ltsc_and_scoped_entities() {
        use crate::entity_fields::{EntityField, EntitySourceKind::*};
        use EntityAccessPolicy::*;
        let book = workbook();
        for (formula, error) in [
            (r#"FIELDVALUE(42,"Name")"#, "#FIELD!"),
            (r#"_xlfn.FIELDVALUE(B1,"Name")"#, "#FIELD!"),
            ("FIELDVALUE()", ERR_VALUE),
            ("FIELDVALUE(42)", ERR_VALUE),
            ("FIELDVALUE(42,1)", ERR_VALUE),
            (r#"FIELDVALUE(42,"x",1)"#, ERR_VALUE),
            (r#"FIELDVALUE(1/0,"Name")"#, ERR_DIV0),
        ] {
            assert_eq!(
                eval(&book, 0, formula),
                CellValue::Error(error.into()),
                "{formula}"
            );
        }
        let make = |source| {
            EntityValue::new(
                source,
                vec![EntityField {
                    name: "Price".into(),
                    value: EntityFieldValue::Number(42.0),
                }],
            )
            .unwrap()
        };
        let bindings = BTreeMap::from([
            ((0, addr("B1")), make(SyntheticLocal)),
            ((0, addr("C1")), make(LinkedService)),
            (
                (0, addr("D1")),
                EntityValue::new(
                    SyntheticLocal,
                    vec![EntityField {
                        name: "Stock".into(),
                        value: EntityFieldValue::NestedEntity(make(SyntheticLocal)),
                    }],
                )
                .unwrap(),
            ),
        ]);
        let run = |formula, policy| {
            book.evaluate_formula_with_entities(0, formula, &bindings, policy)
                .unwrap()
        };
        assert_eq!(
            run(r#"_xlfn.fieldvalue(B1,"price")+1"#, Offline),
            CellValue::Number(43.0)
        );
        assert_eq!(
            run(r#"=FIELDVALUE(D1,"stock.PRICE")"#, Offline),
            CellValue::Number(42.0)
        );
        let linked = r#"FIELDVALUE(C1,"Price")"#;
        assert_eq!(run(linked, OnlineEntitled), CellValue::Number(42.0));
        for policy in [Offline, UnentitledLtsc, Revoked] {
            assert_eq!(run(linked, policy), CellValue::Error("#BLOCKED!".into()));
        }
        assert_eq!(eval(&book, 0, linked), CellValue::Error("#FIELD!".into()));
    }

    fn workbook() -> Workbook {
        let mut workbook = match Workbook::with_sheet_name("Sheet1") {
            Ok(workbook) => workbook,
            Err(error) => panic!("workbook: {error}"),
        };
        if let Err(error) = workbook.add_sheet("Quoted Sheet") {
            panic!("add sheet: {error}");
        }
        workbook
    }

    #[test]
    fn stored_spill_references_follow_anchor_edits() -> crate::Result<()> {
        let mut book = workbook();
        book.set_formula(1, addr("A1"), "=SEQUENCE(3)")?;
        book.set_formula(1, addr("C1"), "=SUM(_xlfn.ANCHORARRAY(A1))")?;
        book.set_formula(
            0,
            addr("B1"),
            "=SUM(_XLFN.AnchorArray('Quoted Sheet'!$A$1))",
        )?;
        book.recalculate()?;
        assert_eq!(
            book.effective_value(1, addr("C1")),
            Some(&CellValue::Number(6.0))
        );
        assert_eq!(
            book.effective_value(0, addr("B1")),
            Some(&CellValue::Number(6.0))
        );

        book.set_formula(1, addr("A1"), "=SEQUENCE(4)")?;
        book.recalculate_incremental()?;
        assert_eq!(
            book.effective_value(0, addr("B1")),
            Some(&CellValue::Number(10.0))
        );
        book.set_cell_value(1, addr("A1"), CellValue::Number(1.0))?;
        book.recalculate_incremental()?;
        assert_eq!(
            book.effective_value(1, addr("C1")),
            Some(&CellValue::Error(ERR_REF.into()))
        );
        Ok(())
    }

    #[test]
    fn deleting_spill_anchor_row_preserves_ref_error_in_both_spellings() -> crate::Result<()> {
        let mut book = workbook();
        book.set_formula(1, addr("A2"), "=SEQUENCE(2)")?;
        book.set_formula(0, addr("A1"), "=SUM('Quoted Sheet'!$A$2#)")?;
        book.set_formula(
            0,
            addr("B1"),
            "=SUM(_XLFN.AnchorArray('Quoted Sheet'!$A$2))",
        )?;
        book.recalculate()?;
        for cell in ["A1", "B1"] {
            assert_eq!(
                book.effective_value(0, addr(cell)),
                Some(&CellValue::Number(3.0))
            );
        }

        book.delete_rows(1, 2, 1)?;
        assert!(!book.recalculate_incremental()?.has_cycles());
        assert!(book.spill_range(1, addr("A2")).is_none());
        assert!(book.spilled_value(1, addr("A3")).is_none());
        for (cell, formula) in [
            ("A1", "SUM(#REF!)"),
            ("B1", "SUM(_XLFN.AnchorArray(#REF!))"),
        ] {
            assert_eq!(
                book.cell(0, addr(cell)).and_then(|c| c.formula.as_deref()),
                Some(formula)
            );
            let error = CellValue::Error(ERR_REF.into());
            assert_eq!(book.effective_value(0, addr(cell)), Some(&error));
            assert_eq!(book.evaluate_cell(0, addr(cell))?, error);
        }
        Ok(())
    }

    #[test]
    fn general_text_rounds_significant_digits_without_changing_arithmetic() {
        let book = workbook();
        for formula in [r#"(0.1+0.2)&"""#, r#"TEXT(0.1+0.2,"General")"#] {
            assert_eq!(eval(&book, 0, formula), CellValue::Text("0.3".into()));
        }
        assert_eq!(eval(&book, 0, "0.1+0.2"), CellValue::Number(0.1 + 0.2));
        assert_eq!(format_number(-0.0), "0");
        assert_eq!(format_number(1.0 / 3.0), "0.333333333333333");
        assert_eq!(
            format_number(-1.234567890123456e-8),
            "-0.0000000123456789012346"
        );
    }

    #[test]
    fn operator_precedence_matches_the_documented_excel_order() {
        let workbook = workbook();
        let cases = [
            ("1+2*3", CellValue::Number(7.0)),
            ("(1+2)*3", CellValue::Number(9.0)),
            ("-2^2", CellValue::Number(4.0)),
            ("-(2^2)", CellValue::Number(-4.0)),
            ("2^3^2", CellValue::Number(64.0)),
            ("50%", CellValue::Number(0.5)),
            ("-50%", CellValue::Number(-0.5)),
            ("200*10%", CellValue::Number(20.0)),
            ("50%%", CellValue::Number(0.005)),
            ("1&2", CellValue::Text("12".to_owned())),
            ("1+2&3", CellValue::Text("33".to_owned())),
            ("1&2=\"12\"", CellValue::Boolean(true)),
            ("1+2*3=7", CellValue::Boolean(true)),
            ("1<2", CellValue::Boolean(true)),
            ("2<=2", CellValue::Boolean(true)),
            ("2<>3", CellValue::Boolean(true)),
            ("3>2", CellValue::Boolean(true)),
            ("3>=4", CellValue::Boolean(false)),
            ("+5", CellValue::Number(5.0)),
            ("1/2", CellValue::Number(0.5)),
            ("10-3-2", CellValue::Number(5.0)),
            ("8/4/2", CellValue::Number(1.0)),
        ];
        for (formula, expected) in cases {
            assert_eq!(eval(&workbook, 0, formula), expected, "{formula}");
        }
    }

    #[test]
    fn references_ranges_and_defined_names_evaluate_from_literals() {
        let mut workbook = workbook();
        let set = |workbook: &mut Workbook, sheet: usize, address: &str, value: CellValue| {
            if let Err(error) = workbook.set_cell_value(sheet, addr(address), value) {
                panic!("set {address}: {error}");
            }
        };
        set(&mut workbook, 0, "A1", CellValue::Number(2.0));
        set(&mut workbook, 0, "A2", CellValue::Number(3.0));
        set(&mut workbook, 0, "B1", CellValue::Boolean(true));
        set(&mut workbook, 0, "C1", CellValue::Text("4".into()));
        set(&mut workbook, 1, "B2", CellValue::Number(10.0));
        set(&mut workbook, 1, "C3", CellValue::Number(20.0));
        if let Err(error) = workbook.set_defined_name("Rate", "'Quoted Sheet'!$B$2") {
            panic!("rate: {error}");
        }
        if let Err(error) = workbook.set_defined_name("Answer", "SUM($A$1:$A$2)") {
            panic!("answer: {error}");
        }
        let cases = [
            ("$A$1+$A2+A$1+A2", CellValue::Number(10.0)),
            ("SUM(A1:A2)", CellValue::Number(5.0)),
            ("SUM('Quoted Sheet'!B2:C3)", CellValue::Number(30.0)),
            ("SUM('Quoted Sheet'!$B$2:C4)", CellValue::Number(30.0)),
            ("Rate*2", CellValue::Number(20.0)),
            ("Answer+1", CellValue::Number(6.0)),
            ("B1+1", CellValue::Number(2.0)),
            ("C1+1", CellValue::Number(5.0)),
            ("\"2\"+3", CellValue::Number(5.0)),
            ("SUM(A1:A2,10)", CellValue::Number(15.0)),
            ("SUM(C1)", CellValue::Number(0.0)),
            ("SUM(\"4\")", CellValue::Number(4.0)),
            ("AVERAGE(A1:A2)", CellValue::Number(2.5)),
            ("AVERAGE(A1,A3)", CellValue::Number(2.0)),
            ("AVERAGE(A3)", CellValue::Error("#DIV/0!".to_owned())),
            ("MIN(A1:A2,-1)", CellValue::Number(-1.0)),
            ("MAX(A1:A2,10)", CellValue::Number(10.0)),
            ("COUNT(A1:A2,B1,C1)", CellValue::Number(2.0)),
            ("COUNTA(A1:A2)", CellValue::Number(2.0)),
            ("IF(A1>0,\"yes\",\"no\")", CellValue::Text("yes".to_owned())),
            ("IF(FALSE,1)", CellValue::Boolean(false)),
            ("IF(TRUE,1,1/0)", CellValue::Number(1.0)),
            ("IFERROR(1/0,42)", CellValue::Number(42.0)),
            ("ISERROR(1/0)", CellValue::Boolean(true)),
            ("LOG10(100)", CellValue::Number(2.0)),
            ("ABS(-2)", CellValue::Number(2.0)),
            ("ROUND(1.235,2)", CellValue::Number(1.24)),
            ("CONCAT(\"a\",1,B1)", CellValue::Text("a1TRUE".to_owned())),
            ("LEN(\"abc\")", CellValue::Number(3.0)),
            ("LEFT(\"abc\",2)", CellValue::Text("ab".to_owned())),
            ("RIGHT(\"abc\",2)", CellValue::Text("bc".to_owned())),
            ("MID(\"abcdef\",2,3)", CellValue::Text("bcd".to_owned())),
            ("UPPER(\"aBc\")", CellValue::Text("ABC".to_owned())),
            ("AND(TRUE,1)", CellValue::Boolean(true)),
            ("OR(FALSE,0)", CellValue::Boolean(false)),
            ("NOT(FALSE)", CellValue::Boolean(true)),
            ("MOD(7,3)", CellValue::Number(1.0)),
            ("POWER(2,3)", CellValue::Number(8.0)),
            ("SQRT(16)", CellValue::Number(4.0)),
            ("INT(1.9)", CellValue::Number(1.0)),
            ("PRODUCT(2,3,4)", CellValue::Number(24.0)),
            ("VALUE(\" 12.5 \")", CellValue::Number(12.5)),
            ("TRUE()", CellValue::Boolean(true)),
            ("FALSE()", CellValue::Boolean(false)),
            ("SUM(1:1)", CellValue::Number(2.0)),
            ("SUM(A:A)", CellValue::Number(5.0)),
        ];
        for (formula, expected) in cases {
            assert_eq!(eval(&workbook, 0, formula), expected, "{formula}");
        }
    }

    #[test]
    fn qualified_range_endpoints_use_unicode_sheet_name_comparison() -> crate::Result<()> {
        let mut book = workbook();
        let sheet = book.add_sheet("Été")?;
        book.set_cell_value(sheet, addr("A1"), CellValue::Number(2.0))?;
        book.set_cell_value(sheet, addr("A2"), CellValue::Number(3.0))?;
        assert_eq!(
            eval(&book, 0, "SUM('ÉTÉ'!A1:'été'!A2)"),
            CellValue::Number(5.0)
        );
        assert_eq!(
            eval(&book, 0, "SUM('ÉTÉ'!A1:Sheet1!A2)"),
            CellValue::Error(ERR_REF.into())
        );
        Ok(())
    }

    #[test]
    fn unary_plus_coerces_scalars_and_array_elements() {
        let book = workbook();
        assert_eq!(eval(&book, 0, "+TRUE"), CellValue::Number(1.0));
        assert_eq!(eval(&book, 0, r#"+"42""#), CellValue::Number(42.0));
        assert_eq!(
            eval(&book, 0, r#"+"text""#),
            CellValue::Error(ERR_VALUE.into())
        );

        let (result, _) = eval_spill(r#"+{FALSE,"2","text"}"#, "A1");
        assert_eq!(
            result,
            EvalOutput::Array {
                rows: 1,
                cols: 3,
                values: vec![
                    CellValue::Number(0.0),
                    CellValue::Number(2.0),
                    CellValue::Error(ERR_VALUE.into()),
                ],
            }
        );
    }

    #[test]
    fn coercion_error_propagation_and_type_ordering_are_strict() {
        let mut workbook = workbook();
        if let Err(error) = workbook.set_cell_value(0, addr("A1"), CellValue::Number(1.0)) {
            panic!("set: {error}");
        }
        if let Err(error) = workbook.set_cell_value(
            0,
            addr("A2"),
            CellValue::Date(match crate::ExcelDate::from_ymd(2026, 12, 23) {
                Ok(date) => date,
                Err(error) => panic!("date: {error}"),
            }),
        ) {
            panic!("set date: {error}");
        }
        if let Err(error) =
            workbook.set_cell_value(0, addr("D1"), CellValue::Error("#DIV/0!".to_owned()))
        {
            panic!("set error: {error}");
        }
        let cases = [
            ("1/0", CellValue::Error("#DIV/0!".to_owned())),
            ("0^-1", CellValue::Error("#DIV/0!".to_owned())),
            ("0^0", CellValue::Error(ERR_NUM.to_owned())),
            ("POWER(0,0)", CellValue::Error(ERR_NUM.to_owned())),
            ("IFERROR(0^0,42)", CellValue::Number(42.0)),
            ("(-1)^0.5", CellValue::Error("#NUM!".to_owned())),
            ("1/0+5", CellValue::Error("#DIV/0!".to_owned())),
            ("\"x\"+1", CellValue::Error("#VALUE!".to_owned())),
            ("UNKNOWN_NAME+1", CellValue::Error("#NAME?".to_owned())),
            ("NOSUCHFUNC(1)", CellValue::Error("#NAME?".to_owned())),
            ("#N/A", CellValue::Error("#N/A".to_owned())),
            ("#NULL!", CellValue::Error("#NULL!".to_owned())),
            ("#REF!*2", CellValue::Error("#REF!".to_owned())),
            ("SUM(#REF!)", CellValue::Error("#REF!".to_owned())),
            ("D1", CellValue::Error("#DIV/0!".to_owned())),
            ("D1+1", CellValue::Error("#DIV/0!".to_owned())),
            ("IFERROR(D1,5)", CellValue::Number(5.0)),
            ("ISERROR(D1)", CellValue::Boolean(true)),
            ("COUNT(D1)", CellValue::Number(0.0)),
            ("COUNT(D1:D2)", CellValue::Number(0.0)),
            ("SUM(D1)", CellValue::Error("#DIV/0!".to_owned())),
            ("AVERAGE(D1)", CellValue::Error("#DIV/0!".to_owned())),
            ("\"\"&1", CellValue::Text("1".to_owned())),
            ("TRUE&FALSE", CellValue::Text("TRUEFALSE".to_owned())),
            ("B1", CellValue::Number(0.0)),
            ("B1+1", CellValue::Number(1.0)),
            ("B1=\"\"", CellValue::Boolean(true)),
            ("B1=0", CellValue::Boolean(true)),
            ("\"A\"=\"a\"", CellValue::Boolean(true)),
            ("1<\"a\"", CellValue::Boolean(true)),
            ("\"a\"<TRUE", CellValue::Boolean(true)),
            ("FALSE<TRUE", CellValue::Boolean(true)),
            ("A2+1", CellValue::Number(46_380.0)),
            ("LOG10(0)", CellValue::Error("#NUM!".to_owned())),
            ("SQRT(-1)", CellValue::Error("#NUM!".to_owned())),
            ("MOD(1,0)", CellValue::Error("#DIV/0!".to_owned())),
            ("IF(\"text\",1,2)", CellValue::Error("#VALUE!".to_owned())),
        ];
        for (formula, expected) in cases {
            assert_eq!(eval(&workbook, 0, formula), expected, "{formula}");
        }
        // Parse failures evaluate deterministically to #VALUE!.
        for formula in ["1+", "(1", "\"unterminated", ""] {
            assert_eq!(
                eval(&workbook, 0, formula),
                CellValue::Error("#VALUE!".to_owned()),
                "{formula:?}"
            );
        }
    }

    #[test]
    fn defined_name_cycles_and_deep_formulas_return_errors_without_overflowing() {
        let mut workbook = workbook();
        if let Err(error) = workbook.set_defined_name("A", "B+1") {
            panic!("set A: {error}");
        }
        if let Err(error) = workbook.set_defined_name("B", "A+1") {
            panic!("set B: {error}");
        }
        assert_eq!(
            eval(&workbook, 0, "A"),
            CellValue::Error("#VALUE!".to_owned())
        );
        // Several hundred chained terms must parse/evaluate without stack
        // overflow; over the depth bound is rejected as #VALUE!.
        let long_chain = vec!["1"; 200].join("+");
        assert_eq!(eval(&workbook, 0, &long_chain), CellValue::Number(200.0));
        let too_long_chain = vec!["1"; 600].join("+");
        assert_eq!(
            eval(&workbook, 0, &too_long_chain),
            CellValue::Error("#VALUE!".to_owned())
        );
        let too_deep = format!("{}1{}", "(".repeat(300), ")".repeat(300));
        assert_eq!(
            eval(&workbook, 0, &too_deep),
            CellValue::Error("#VALUE!".to_owned())
        );
    }

    #[test]
    fn parse_accepts_and_rejects_shapes_deterministically() {
        assert!(parse_formula("SUM(A1:B2, 'Sheet 1'!$C$3, Answer)").is_ok());
        assert!(parse_formula("=1+2").is_ok());
        for bad in ["SUM(A1:B2", "1+", "SUM()extra", "1e999", "!!!", "SUM(A1,"] {
            assert!(parse_formula(bad).is_err(), "{bad:?} must be rejected");
        }
        // `parse_formula` accepts formulas with cross-sheet range endpoints but
        // marks them as #REF! rather than mistranslating them.
        let parsed = parse_formula("SUM(Sheet1!A1:Sheet2!B2)");
        assert!(parsed.is_ok());
        let parsed = parse_formula("A1:Sheet2!B2");
        assert!(parsed.is_ok());
        assert_eq!(
            eval(&workbook(), 0, "A1:Sheet2!B2"),
            CellValue::Error("#REF!".to_owned())
        );
    }

    #[test]
    fn deeply_chained_postfix_and_binary_formulas_are_rejected_without_overflow() {
        let postfix = format!("1{}", "%".repeat(20_000));
        assert!(parse_formula(&postfix).is_err());
        let binary = format!("1{}", "+1".repeat(5_000));
        assert!(parse_formula(&binary).is_err());

        let workbook = workbook();
        assert_eq!(
            eval(&workbook, 0, &postfix),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert_eq!(
            eval(&workbook, 0, &binary),
            CellValue::Error("#VALUE!".to_owned())
        );

        // Dropping an arbitrarily nested expression must be iterative.
        let mut nested = Expr::Number(1.0);
        for _ in 0..20_000 {
            nested = Expr::Binary {
                op: BinaryOp::Add,
                left: Box::new(nested),
                right: Box::new(Expr::Number(1.0)),
            };
        }
        drop(nested);
    }

    #[test]
    fn sparse_empty_column_range_scans_charge_the_work_budget() {
        let mut workbook = Workbook::with_sheet_name("SparseBudget").expect("workbook");
        for row in 1..=2000u32 {
            let address = CellAddr::new(row, 26).expect("Z address");
            workbook
                .set_cell_value(0, address, CellValue::Number(1.0))
                .expect("set sparse value");
        }
        let names = ParsedNames::new();
        let overlay = ResultOverlay::new();

        let sum_a = parse_formula("SUM(A:A)").expect("SUM(A:A) parse");
        let mut low_budget = EvalBudget::new(100);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &sum_a,
                0,
                &workbook,
                &names,
                &overlay,
                &mut low_budget,
            ),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert_eq!(
            low_budget.remaining, 0,
            "the row scan must consume the budget instead of evaluating for free"
        );

        let masked = parse_formula("IFERROR(SUM(A:A),42)").expect("IFERROR parse");
        let mut low_budget = EvalBudget::new(100);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &masked,
                0,
                &workbook,
                &names,
                &overlay,
                &mut low_budget,
            ),
            CellValue::Error("#VALUE!".to_owned()),
            "budget truncation must not be masked by IFERROR"
        );

        let mut enough_budget = EvalBudget::new(10_000);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &sum_a,
                0,
                &workbook,
                &names,
                &overlay,
                &mut enough_budget,
            ),
            CellValue::Number(0.0)
        );
    }

    #[test]
    fn string_literals_and_finalized_text_enforce_the_text_limit() {
        let at_limit = format!("\"{}\"", "x".repeat(MAX_TEXT_UNITS));
        assert!(parse_formula(&at_limit).is_ok());
        let over_limit = format!("\"{}\"", "x".repeat(MAX_TEXT_UNITS + 1));
        assert!(parse_formula(&over_limit).is_err());

        let text = "x".repeat(MAX_TEXT_UNITS + 1);
        assert_eq!(
            finalize_value(Value::Text(text)),
            CellValue::Error("#VALUE!".to_owned())
        );
        let allowed = "x".repeat(MAX_TEXT_UNITS);
        assert_eq!(
            finalize_value(Value::Text(allowed.clone())),
            CellValue::Text(allowed)
        );
    }

    #[test]
    fn defined_name_cycle_errors_propagate_past_error_handlers_consistently() {
        let definitions = vec![
            ("A".to_owned(), "B+1".to_owned()),
            ("B".to_owned(), "IFERROR(A,10)+5".to_owned()),
            ("Loop".to_owned(), "Loop+1".to_owned()),
        ];
        let workbook = workbook();
        for formula in [
            "A+B",
            "B+A",
            "IFERROR(A,10)",
            "ISERROR(A)",
            "ISNA(A)",
            "ISBLANK(A)",
            "COUNTA(A)",
            "IFERROR(Loop,42)",
        ] {
            assert_eq!(
                evaluate_formula_text_test(formula, 0, &workbook, &definitions),
                CellValue::Error("#VALUE!".to_owned()),
                "{formula}"
            );
        }
    }

    #[test]
    fn if_spills_selected_arrays_and_broadcasts_conditions() -> crate::Result<()> {
        use CellValue::{Error, Number};
        let mut book = workbook();
        book.set_formula(0, addr("A1"), "=IF(TRUE,SEQUENCE(3),0)")?;
        book.set_formula(0, addr("B1"), "=IF({TRUE;FALSE},10,20)")?;
        book.set_formula(0, addr("C1"), "=IF({TRUE;FALSE;#N/A},{1,2},9)")?;
        book.recalculate()?;
        for (cell, expected) in [
            ("A1", Number(1.0)),
            ("A2", Number(2.0)),
            ("A3", Number(3.0)),
            ("B1", Number(10.0)),
            ("B2", Number(20.0)),
            ("C1", Number(1.0)),
            ("D1", Number(2.0)),
            ("C2", Number(9.0)),
            ("D2", Number(9.0)),
            ("C3", Error(ERR_NA.into())),
            ("D3", Error(ERR_NA.into())),
        ] {
            assert_eq!(
                book.effective_value(0, addr(cell)),
                Some(&expected),
                "{cell}"
            );
        }
        Ok(())
    }

    #[test]
    fn error_handlers_replace_only_matching_array_elements() -> crate::Result<()> {
        use CellValue::{Error, Number, Text};
        let mut book = workbook();
        book.set_formula(0, addr("A1"), r#"=IFNA(TEXTSPLIT("a,b;c",",",";"),"")"#)?;
        book.set_formula(0, addr("C1"), r##"=_xlfn.IFNA({#N/A,"#N/A";#DIV/0!,4},7)"##)?;
        book.set_formula(0, addr("E1"), "=IFERROR(C1#,{10;20})")?;
        book.recalculate()?;
        for (cell, expected) in [
            ("A1", Text("a".into())),
            ("B1", Text("b".into())),
            ("A2", Text("c".into())),
            ("B2", Text(String::new())),
            ("C1", Number(7.0)),
            ("D1", Text(ERR_NA.into())),
            ("C2", Error(ERR_DIV0.into())),
            ("D2", Number(4.0)),
            ("E1", Number(7.0)),
            ("F1", Text(ERR_NA.into())),
            ("E2", Number(20.0)),
            ("F2", Number(4.0)),
        ] {
            assert_eq!(
                book.effective_value(0, addr(cell)),
                Some(&expected),
                "{cell}"
            );
        }
        Ok(())
    }

    fn eval_spill(formula: &str, anchor: &str) -> (EvalOutput, EvalBudget) {
        let mut budget = EvalBudget::new(EVAL_WORK_BUDGET);
        let result = evaluate_for_spill_with_budget(
            &parse_formula(formula).expect("parse"),
            CellLocation {
                sheet_index: 0,
                address: addr(anchor),
            },
            &workbook(),
            &ParsedNames::new(),
            &ResultOverlay::new(),
            None,
            &SpillState::default(),
            0,
            &mut budget,
        );
        (result, budget)
    }

    #[test]
    fn error_handlers_broadcast_both_inputs_to_the_selected_shape() {
        use CellValue::Number;
        for (formula, rows, values) in [
            ("IFERROR({#N/A}, {1, 2})", 1, vec![1.0, 2.0]),
            (
                "IFERROR({#N/A; 5}, {10, 20})",
                2,
                vec![10.0, 20.0, 5.0, 5.0],
            ),
            ("IFNA({#N/A,5},{10;20})", 2, vec![10.0, 5.0, 20.0, 5.0]),
        ] {
            let (result, budget) = eval_spill(formula, "A1");
            assert_eq!(budget.branch_shape, Some((rows, 2)), "{formula}");
            assert_eq!(
                result,
                EvalOutput::Array {
                    rows,
                    cols: 2,
                    values: values.into_iter().map(Number).collect(),
                },
                "{formula}"
            );
        }
    }

    #[test]
    fn iferror_limits_the_broadcast_before_allocating() {
        let formula = "IFERROR(SEQUENCE(257)/0,SEQUENCE(1,256))";
        let (result, budget) = eval_spill(&format!("IFERROR({formula},42)"), "A1");
        assert!(budget.is_truncated());
        assert_eq!(
            result,
            EvalOutput::Scalar(CellValue::Error(ERR_VALUE.into()))
        );

        let (result, budget) = eval_spill(formula, "A1048576");
        assert!(!budget.is_truncated());
        assert_eq!(
            result,
            EvalOutput::BoundaryOverflow {
                rows: 257,
                cols: 256
            }
        );
    }

    #[test]
    fn ifna_preserves_uncaught_array_boundary_overflow() {
        // Intersect the array so the spill evaluator sees its first error.
        for formula in [
            "@IFNA({SEQUENCE(1048576)},42)",
            "@IFNA({SEQUENCE(1048576),#N/A},42)",
        ] {
            assert_eq!(
                eval_spill(formula, "B2").0,
                EvalOutput::BoundaryOverflow {
                    rows: CellAddr::MAX_ROW,
                    cols: 1,
                },
                "{formula}"
            );
        }
        // A literal fallback error must not inherit the caught diagnostic.
        assert_eq!(
            eval_spill("@IFERROR({SEQUENCE(1048576)},#SPILL!)", "B2").0,
            EvalOutput::Scalar(CellValue::Error(ERR_SPILL.into()))
        );
    }

    #[test]
    fn array_conditionals_skip_unused_work_and_preserve_budget_failures() {
        let book = workbook();
        for formula in [
            "SUM(IF({TRUE;TRUE},2,SEQUENCE(65537)))",
            "SUM(IF({FALSE;FALSE},SEQUENCE(65537),2))",
            "SUM(IFNA({1;3},SEQUENCE(65537)))",
            "SUM(IFERROR({1;3},SEQUENCE(65537)))",
        ] {
            assert_eq!(eval(&book, 0, formula), CellValue::Number(4.0), "{formula}");
        }
        let expr = parse_formula("IFERROR(IF(SEQUENCE(257),SEQUENCE(1,256),0),42)").expect("parse");
        let mut budget = EvalBudget::new(EVAL_WORK_BUDGET);
        let result = evaluate_to_cell_value_with_budget(
            &expr,
            0,
            &book,
            &ParsedNames::new(),
            &ResultOverlay::new(),
            &mut budget,
        );
        assert!(budget.is_truncated());
        assert_eq!(result, CellValue::Error(ERR_VALUE.into()));
    }

    #[test]
    fn conditional_calls_do_not_spend_work_on_unselected_expressions() {
        // An eager evaluator that simply discards errors would still use up
        // the budget on this string, even if it returned the correct branch.
        let workbook = workbook();
        let costly = format!("LEN(\"{}\")", "x".repeat(100));
        for formula in [
            format!("IF(TRUE,7,{costly})"),
            format!("IF(FALSE,{costly},7)"),
            format!("IFS(FALSE,{costly},TRUE,7,{costly},0)"),
            format!("SWITCH(2,1,{costly},2,7,{costly},0,{costly})"),
            format!("IFERROR(7,{costly})"),
            format!("IFNA(7,{costly})"),
            costly.clone(),
        ] {
            let mut budget = EvalBudget::new(20);
            let result = evaluate_to_cell_value_with_budget(
                &parse_formula(&formula).expect("parse"),
                0,
                &workbook,
                &ParsedNames::new(),
                &ResultOverlay::new(),
                &mut budget,
            );
            assert_eq!(budget.is_truncated(), formula == costly, "{formula}");
            if formula != costly {
                assert_eq!(result, CellValue::Number(7.0), "{formula}");
            }
        }
    }

    #[test]
    fn logical_argument_limits_count_pairs_and_optional_default() {
        let workbook = workbook();
        for (function, argument, limit, expected) in [
            ("AND", "1", 255, CellValue::Boolean(true)),
            ("OR", "1", 255, CellValue::Boolean(true)),
            ("XOR", "1", 255, CellValue::Boolean(true)),
            ("IFS", "1,7", 127, CellValue::Number(7.0)),
            ("SWITCH", "0,7", 126, CellValue::Number(9.0)),
        ] {
            for count in [limit, limit + 1] {
                let args = vec![argument; count].join(",");
                let formula = if function == "SWITCH" {
                    format!("SWITCH(1,{args},9)")
                } else {
                    format!("{function}({args})")
                };
                let actual = eval(&workbook, 0, &formula);
                if count == limit {
                    assert_eq!(actual, expected, "{function}");
                } else {
                    assert_eq!(actual, CellValue::Error(ERR_VALUE.into()), "{function}");
                }
            }
        }
    }

    #[test]
    fn error_handlers_cover_every_supported_literal() {
        let workbook = workbook();
        for &literal in crate::value::ERROR_LITERALS {
            assert_eq!(
                eval(&workbook, 0, &format!("IFERROR({literal},7)")),
                CellValue::Number(7.0),
                "{literal}"
            );
            let expected = if literal == ERR_NA {
                CellValue::Number(7.0)
            } else {
                CellValue::Error(literal.to_owned())
            };
            assert_eq!(
                eval(&workbook, 0, &format!("IFNA({literal},7)")),
                expected,
                "{literal}"
            );
        }
    }

    #[test]
    fn x10_referenced_callback_errors_keep_their_literals() {
        let mut book = workbook();
        for literal in [ERR_DIV0, ERR_REF, ERR_NA, ERR_NAME] {
            let error = CellValue::Error(literal.into());
            book.set_cell_value(0, addr("A1"), error.clone()).unwrap();
            assert_eq!(eval(&book, 0, "BYROW({1,2},A1)"), error);
        }
    }

    #[test]
    fn x10_cycles_survive_unused_inputs_and_error_handlers() {
        // Evaluate without graph preemption. A1 has no computed overlay entry.
        let mut book = workbook();
        book.set_formula(0, addr("A1"), "A1+1").unwrap();
        book.set_defined_name("Cycle", "Cycle").unwrap();
        for expression in [
            "BYROW({1,2},A1)",
            "LET(x,Cycle,1)",
            "LAMBDA(x,1)(Cycle)",
            "REDUCE(Cycle,{1,2},LAMBDA(a,v,v))",
            "REDUCE(0,{1,2},LAMBDA(a,v,IF(v=1,Cycle,42)))",
            "SUM(SCAN(Cycle,{1,2},LAMBDA(a,v,v)))",
            "SUM(MAP(Cycle,LAMBDA(x,1)))",
            "SUM(BYROW(Cycle,LAMBDA(x,1)))",
            "SUM(BYCOL(Cycle,LAMBDA(x,1)))",
        ] {
            let formula = format!("IFERROR({expression},99)");
            assert_eq!(
                eval(&book, 0, &formula),
                CellValue::Error(ERR_VALUE.into()),
                "{formula}"
            );
        }
    }

    #[test]
    fn cycle_errors_are_not_masked_by_unknown_or_malformed_calls() {
        let definitions = vec![("Loop".to_owned(), "Loop".to_owned())];
        let workbook = workbook();
        for formula in [
            "IFERROR(UNKNOWN(Loop),10)",
            "IFERROR(ABS(Loop,1),10)",
            "IFERROR(SUM(1/0,Loop),10)",
            "IFERROR(CONCAT(Loop,\"x\"),10)",
            "IFERROR(ISERROR(Loop,1),10)",
            "IFERROR(IF(Loop),10)",
            "IFERROR(IFS(TRUE,1,Loop),10)",
            "IFERROR(SWITCH(Loop,1),10)",
            "IFERROR(IFERROR(Loop),10)",
            "IFERROR(IFNA(Loop),10)",
            "IFERROR(ISNA(Loop,1),10)",
            "IFERROR(ISBLANK(Loop,1),10)",
            "IFERROR(CUBEVALUE(1/0,Loop),10)",
            "IFERROR(CUBESETCOUNT(1,Loop),10)",
            "IFERROR(ERROR.TYPE(CUBEMEMBER(Loop,\"x\")),10)",
        ] {
            assert_eq!(
                evaluate_formula_text_test(formula, 0, &workbook, &definitions),
                CellValue::Error("#VALUE!".to_owned()),
                "{formula}"
            );
        }
    }

    #[test]
    fn range_cycle_errors_are_not_masked_as_boolean_false_or_iferror_fallbacks() {
        let mut workbook = workbook();
        if let Err(error) = workbook.set_formula(0, addr("B1"), "=B1+1") {
            panic!("B1: {error}");
        }
        let definitions = vec![
            ("Bad".to_owned(), "ISERROR(B1:B2)".to_owned()),
            ("Loop".to_owned(), "Loop".to_owned()),
        ];
        for formula in [
            "ISERROR(B1:B2)",
            "ISNA(B1:B2)",
            "IFERROR(ISERROR(B1:B2),42)",
            "IFERROR(ISNA(B1:B2),42)",
            "IFERROR(Bad,42)",
            "IFERROR(ISBLANK(B1:B2),42)",
            "IFERROR((B1:B2)+1,42)",
            "IFERROR(-(B1:B2),42)",
            "IFERROR(IF(TRUE,B1:B2,1),42)",
            "IFERROR((B1:B2)+(1/0),42)",
            "IFERROR(B1:B2,42)",
            "IFERROR(IFNA(B1:B2,0),42)",
            "IFERROR((1/0)+Loop,10)",
            "IFERROR((1/0)+B1,10)",
        ] {
            assert_eq!(
                evaluate_formula_text_test(formula, 0, &workbook, &definitions),
                CellValue::Error("#VALUE!".to_owned()),
                "{formula}"
            );
        }
    }

    #[test]
    fn multi_cell_range_arguments_keep_scalar_error_semantics() {
        let mut workbook = workbook();
        for (address, value) in [
            ("B1", CellValue::Error("#DIV/0!".to_owned())),
            ("B2", CellValue::Error("#N/A".to_owned())),
            ("C1", CellValue::Number(1.0)),
            ("C2", CellValue::Number(2.0)),
        ] {
            if let Err(error) = workbook.set_cell_value(0, addr(address), value) {
                panic!("set {address}: {error}");
            }
        }
        for formula in [
            "ISERROR(B1:B2)",
            "ISNA(B1:B2)",
            "ISERROR(C1:C2)",
            "ISNA(C1:C2)",
            "ISBLANK(B1:B2)",
        ] {
            assert_eq!(
                eval(&workbook, 0, formula),
                CellValue::Error("#VALUE!".to_owned()),
                "{formula}"
            );
        }
        for (formula, expected) in [
            ("ISERROR(B1)", CellValue::Boolean(true)),
            ("ISNA(B1)", CellValue::Boolean(false)),
            ("ISNA(B2)", CellValue::Boolean(true)),
            ("ISERROR(1/0)", CellValue::Boolean(true)),
        ] {
            assert_eq!(eval(&workbook, 0, formula), expected, "{formula}");
        }
    }

    #[test]
    fn non_cycle_binary_error_short_circuit_still_checks_the_right_operand() {
        let mut workbook = workbook();
        if let Err(error) = workbook.set_formula(0, addr("B1"), "=1+1") {
            panic!("B1: {error}");
        }
        let definitions = vec![
            ("A".to_owned(), "(1/0)+B".to_owned()),
            ("B".to_owned(), "IFERROR(A,10)".to_owned()),
            ("Loop".to_owned(), "Loop".to_owned()),
        ];
        for formula in [
            "IFERROR((1/0)+Loop,10)",
            "IFERROR((1/0)+B1,10)",
            "IFERROR((1/0)+(B1:B2),10)",
            "A",
            "B",
            "IFERROR(A,10)",
        ] {
            assert_eq!(
                evaluate_formula_text_test(formula, 0, &workbook, &definitions),
                CellValue::Error("#VALUE!".to_owned()),
                "{formula}"
            );
        }
        assert_eq!(
            evaluate_formula_text_test("IFERROR((1/0)+1,10)", 0, &workbook, &definitions),
            CellValue::Number(10.0)
        );
    }

    #[test]
    fn cyclic_sum_dag_short_circuits_without_exhausting_the_work_budget() {
        let mut definitions = vec![(None, "N_0".to_owned(), "N_0".to_owned())];
        for level in 1..=25 {
            let previous = format!("N_{}", level - 1);
            definitions.push((
                None,
                format!("N_{level}"),
                format!("SUM({previous},{previous})"),
            ));
        }
        let workbook = workbook();
        let names = parse_defined_name_expressions(&definitions);
        let overlay = ResultOverlay::new();
        let formula = parse_formula("N_25").expect("N_25 formula");
        let mut budget = EvalBudget::new(EVAL_WORK_BUDGET);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &formula,
                0,
                &workbook,
                &names,
                &overlay,
                &mut budget,
            ),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert!(
            budget.remaining > EVAL_WORK_BUDGET / 2,
            "cyclic SUM DAG must short-circuit instead of expanding exponentially; remaining {}",
            budget.remaining
        );
    }

    #[test]
    fn wide_ranges_respect_the_materialized_value_element_limit() {
        let mut workbook = Workbook::with_sheet_name("ValueLimit").expect("workbook");
        for row in 1..=4u32 {
            workbook
                .set_cell_value(0, addr(&format!("A{row}")), CellValue::Number(1.0))
                .expect("set cell");
        }
        let names = ParsedNames::new();
        let overlay = ResultOverlay::new();

        let wide = parse_formula("SUM(A1:A4,A1:A4,A1:A4)").expect("wide formula");
        let mut capped = EvalBudget::with_value_limit(100_000, 8);
        assert_eq!(
            evaluate_to_cell_value_with_budget(&wide, 0, &workbook, &names, &overlay, &mut capped,),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert_eq!(capped.value_elements_remaining, 0);

        let mut enough = EvalBudget::with_value_limit(100_000, 12);
        assert_eq!(
            evaluate_to_cell_value_with_budget(&wide, 0, &workbook, &names, &overlay, &mut enough,),
            CellValue::Number(12.0)
        );

        let name_definitions = vec![(None, "Big".to_owned(), "A1:A4".to_owned())];
        let named = parse_defined_name_expressions(&name_definitions);
        let formula = parse_formula("SUM(Big)").expect("named range formula");
        let mut exact = EvalBudget::with_value_limit(100_000, 8);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &formula, 0, &workbook, &named, &overlay, &mut exact,
            ),
            CellValue::Number(4.0)
        );
        let mut cache_capped = EvalBudget::with_value_limit(100_000, 4);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &formula,
                0,
                &workbook,
                &named,
                &overlay,
                &mut cache_capped,
            ),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert_eq!(cache_capped.value_elements_remaining, 0);
    }

    #[test]
    fn defined_name_cache_charges_text_bytes_and_bounds_alias_chains() {
        let mut workbook = Workbook::with_sheet_name("NameCacheBytes").expect("workbook");
        let text = "é".repeat(200);
        for row in 1..=2u32 {
            workbook
                .set_cell_value(0, addr(&format!("A{row}")), CellValue::Text(text.clone()))
                .expect("set text cell");
        }
        let mut definitions = vec![(None, "Base".to_owned(), "A1:A2".to_owned())];
        for level in 1..=6 {
            let previous = if level == 1 {
                "Base".to_owned()
            } else {
                format!("Alias{}", level - 1)
            };
            definitions.push((None, format!("Alias{level}"), previous));
        }
        let names = parse_defined_name_expressions(&definitions);
        let formula = parse_formula("SUM(Alias6)").expect("formula");
        let overlay = ResultOverlay::new();

        // One cached copy is roughly 2 * (Value overhead + 400 bytes); a cap of
        // 1000 bytes admits the base range but refuses every alias copy, so the
        // chain fails closed instead of cloning each text payload again.
        let mut capped = EvalBudget::with_limits(100_000, 1_000, 1_000);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &formula,
                0,
                &workbook,
                &names,
                &overlay,
                &mut capped,
            ),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert_eq!(capped.name_cache_bytes_remaining, 0);
        assert_eq!(capped.remaining_name_cache_bytes(), 0);
        assert!(capped.is_truncated());
        assert!(capped.exhausted());

        let mut enough = EvalBudget::with_limits(100_000, 1_000, 100_000);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &formula,
                0,
                &workbook,
                &names,
                &overlay,
                &mut enough,
            ),
            CellValue::Number(0.0)
        );
        assert!(!enough.exhausted());
    }

    #[test]
    fn combined_formula_and_name_depth_marks_budget_truncated() {
        let workbook = workbook();
        let definitions = vec![(
            None,
            "DepthName".to_owned(),
            format!("{}1", "-".repeat(150)),
        )];
        let names = parse_defined_name_expressions(&definitions);
        let overlay = ResultOverlay::new();
        let formula = parse_formula(&format!("={}DepthName", "-".repeat(150))).expect("formula");
        let mut budget = EvalBudget::new(EVAL_WORK_BUDGET);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &formula,
                0,
                &workbook,
                &names,
                &overlay,
                &mut budget,
            ),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert!(budget.is_truncated());
        assert!(budget.exhausted());
        assert!(budget.remaining() > 0);
        assert!(budget.remaining_value_elements() > 0);
        assert!(budget.remaining_name_cache_bytes() > 0);
    }

    #[test]
    fn formula_cache_fallback_is_rejected_without_overlay() {
        let mut workbook = workbook();
        if let Err(error) = workbook.set_cell_value(0, addr("A1"), CellValue::Number(1.0)) {
            panic!("A1: {error}");
        }
        if let Err(error) = workbook.set_formula(0, addr("B1"), "=A1+1") {
            panic!("B1: {error}");
        }
        // Simulate an imported `<v>` file cache on the formula cell.
        let row = workbook.sheets[0].rows.get_mut(&1).expect("row 1");
        let cell = row.cells.get_mut(&2).expect("B1 cell");
        cell.cached = Some(CellValue::Number(999.0));

        let names = ParsedNames::new();
        let overlay = ResultOverlay::new();
        let read_b1 = parse_formula("=B1*10").expect("formula");
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &read_b1,
                0,
                &workbook,
                &names,
                &overlay,
                &mut EvalBudget::new(EVAL_WORK_BUDGET),
            ),
            CellValue::Error("#VALUE!".to_owned()),
            "uncomputed formula cache must never be an evaluator input"
        );

        // A validated overlay result is still the only trusted formula input.
        let mut with_overlay = ResultOverlay::new();
        with_overlay.insert((0, addr("B1")), CellValue::Number(2.0));
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &read_b1,
                0,
                &workbook,
                &names,
                &with_overlay,
                &mut EvalBudget::new(EVAL_WORK_BUDGET),
            ),
            CellValue::Number(20.0)
        );
    }

    #[test]
    fn string_literals_and_transforms_charge_the_work_budget() {
        let mut workbook = Workbook::with_sheet_name("StringBudget").expect("workbook");
        let long_text = "x".repeat(4000);
        workbook
            .set_cell_value(0, addr("A1"), CellValue::Text(long_text.clone()))
            .expect("A1");
        let names = ParsedNames::new();
        let overlay = ResultOverlay::new();

        let literal = parse_formula(&format!("\"{}\"", "x".repeat(4000))).expect("literal");
        let mut literal_budget = EvalBudget::new(1000);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &literal,
                0,
                &workbook,
                &names,
                &overlay,
                &mut literal_budget,
            ),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert_eq!(literal_budget.remaining, 0);

        let nested_right = format!(
            "{}RIGHT(\"{}\",4000){}",
            "RIGHT(".repeat(8),
            "x".repeat(4000),
            ",4000)".repeat(8)
        );
        let nested_right = parse_formula(&nested_right).expect("nested RIGHT");
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &nested_right,
                0,
                &workbook,
                &names,
                &overlay,
                &mut EvalBudget::new(10_000),
            ),
            CellValue::Error("#VALUE!".to_owned())
        );
        let mut unconstrained = EvalBudget::new(EVAL_WORK_BUDGET);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &nested_right,
                0,
                &workbook,
                &names,
                &overlay,
                &mut unconstrained,
            ),
            CellValue::Text(long_text.clone())
        );

        let nested_upper = parse_formula("UPPER(UPPER(UPPER(A1)))").expect("nested UPPER");
        let mut upper_budget = EvalBudget::new(8000);
        assert_eq!(
            evaluate_to_cell_value_with_budget(
                &nested_upper,
                0,
                &workbook,
                &names,
                &overlay,
                &mut upper_budget,
            ),
            CellValue::Error("#VALUE!".to_owned())
        );
        assert_eq!(upper_budget.remaining, 0);

        for formula in [
            "LEN(A1)",
            "LEFT(A1,10)",
            "RIGHT(A1,10)",
            "MID(A1,2,10)",
            "TRIM(A1)",
            "LOWER(A1)",
            "A1&\"x\"",
            "CONCAT(A1)",
            "CONCATENATE(A1)",
        ] {
            let parsed = parse_formula(formula).expect("string formula");
            let mut budget = EvalBudget::new(6000);
            assert_eq!(
                evaluate_to_cell_value_with_budget(
                    &parsed,
                    0,
                    &workbook,
                    &names,
                    &overlay,
                    &mut budget,
                ),
                CellValue::Error("#VALUE!".to_owned()),
                "{formula}"
            );
            assert_eq!(budget.remaining, 0, "{formula}");
        }
    }

    #[test]
    fn parser_edge_cases_cover_quotes_exponents_whole_rows_cross_sheet_and_depth() {
        let mut workbook = workbook();
        workbook
            .set_cell_value(0, addr("A1"), CellValue::Number(4.0))
            .expect("A1");
        workbook
            .set_cell_value(0, addr("A2"), CellValue::Number(6.0))
            .expect("A2");
        workbook
            .set_cell_value(1, addr("B1"), CellValue::Number(9.0))
            .expect("B1");

        // Unquoted sheet qualifier, escaped quotes, signed scientific notation,
        // whole-row range, omitted IF argument, cross-sheet range (#REF!).
        assert_eq!(eval(&workbook, 1, "Sheet1!A1"), CellValue::Number(4.0));
        assert_eq!(
            eval(&workbook, 0, "\"a\"\"b\""),
            CellValue::Text("a\"b".to_owned())
        );
        assert_eq!(eval(&workbook, 0, "1e+2+5e-1"), CellValue::Number(100.5));
        assert_eq!(eval(&workbook, 0, "SUM(1:2)"), CellValue::Number(10.0));
        assert_eq!(eval(&workbook, 0, "IF(FALSE,1,)"), CellValue::Number(0.0));
        assert_eq!(
            eval(&workbook, 0, "SUM(Sheet1!A1:'Quoted Sheet'!B1)"),
            CellValue::Error(ERR_REF.to_owned())
        );

        // Unterminated string, exponent without digits, invalid range endpoint,
        // and formula nesting beyond MAX_FORMULA_DEPTH must fail to parse.
        assert!(parse_formula("\"unterminated").is_err());
        assert!(parse_formula("1e+").is_err());
        assert!(parse_formula("A1:123").is_err());
        let too_deep = format!(
            "{}1{}",
            "(".repeat(MAX_FORMULA_DEPTH + 4),
            ")".repeat(MAX_FORMULA_DEPTH + 4)
        );
        assert!(parse_formula(&too_deep).is_err());
    }

    #[test]
    fn value_coercion_comparison_type_rank_and_budget_accounting_edges() {
        assert!(matches!(
            Value::from_cell_value(&CellValue::Empty),
            Value::Empty
        ));
        assert_eq!(
            Value::Range(vec![Value::Number(1.0)]).scalar(),
            Err(ERR_VALUE.to_owned())
        );

        for value in [
            Value::Error(ERR_NA.to_owned()),
            Value::Range(vec![Value::Number(1.0)]),
        ] {
            assert!(value.clone().coerce_number().is_err());
            assert!(value.clone().coerce_text().is_err());
            assert!(value.coerce_bool().is_err());
        }
        let wrapped = Value::reference(Box::new(Value::Number(1.0)), 0, addr("A1"));
        assert_eq!(wrapped.clone().coerce_number(), Ok(1.0));
        assert_eq!(wrapped.clone().coerce_text(), Ok("1".to_owned()));
        assert_eq!(wrapped.coerce_bool(), Ok(true));
        assert_eq!(Value::Empty.coerce_text(), Ok(String::new()));
        assert_eq!(Value::Empty.coerce_bool(), Ok(false));
        assert_eq!(format_number(0.0), "0");
        assert_eq!(parse_number_text("   "), None);
        assert_eq!(parse_number_text("1e9999"), None);

        assert_eq!(
            compare_values(Value::Empty, Value::Empty),
            Ok(Ordering::Equal)
        );
        assert_eq!(
            compare_values(Value::Empty, Value::Bool(true)),
            Ok(Ordering::Less)
        );
        assert_eq!(
            compare_values(Value::Bool(true), Value::Number(1.0)),
            Ok(Ordering::Greater)
        );
        assert!(type_rank(&Value::Error(ERR_NA.to_owned())).is_err());
        assert!(type_rank(&Value::Range(vec![])).is_err());
        assert!(type_rank(&Value::reference(Box::new(Value::Empty), 0, addr("A1"))).is_err());

        assert!(value_work_units(&Value::Range(vec![Value::Number(1.0)])) >= 2);
        assert!(value_work_units(&Value::reference(Box::new(Value::Empty), 0, addr("A1"))) >= 2);
        assert!(value_cache_bytes(&Value::Error(ERR_NA.to_owned())) > 0);
        assert_eq!(
            finalize_value(Value::Number(f64::INFINITY)),
            CellValue::Error(ERR_NUM.to_owned())
        );
        // Nested range/reference rejection in aggregate collectors.
        let mut state = 0.0;
        let mut noop = |_state: &mut f64, _value: f64| Ok(());
        assert!(collect_reference_number(Value::Range(vec![]), &mut state, &mut noop).is_err());
        let mut numbers = Vec::new();
        assert!(collect_reference_plain_number(Value::Range(vec![]), &mut numbers, false).is_err());
        assert!(
            collect_plain_numbers(Value::Error(ERR_NA.to_owned()), &mut numbers, false).is_err()
        );
        let mut booleans = Vec::new();
        assert!(collect_reference_boolean(Value::Range(vec![]), &mut booleans).is_err());
        assert!(count_numbers(Value::Error(ERR_NA.to_owned())).is_err());
        assert_eq!(count_numbers(Value::Number(3.0)), Ok(1));
        assert_eq!(count_numbers(Value::Text("nope".to_owned())), Ok(0));
        assert_eq!(count_numbers(Value::Empty), Ok(0));
        assert_eq!(count_non_empty(Value::Empty), 0);
        assert_eq!(count_non_empty(Value::Number(1.0)), 1);
        assert!(flatten_text(Value::Error(ERR_NA.to_owned())).is_err());
        assert_eq!(
            flatten_text(Value::reference(
                Box::new(Value::Text("ok".to_owned())),
                0,
                addr("A1")
            )),
            Ok("ok".to_owned())
        );
    }

    #[test]
    fn operator_error_propagation_missing_sheet_and_unparseable_name_edges() {
        let mut workbook = workbook();
        workbook
            .set_cell_value(0, addr("A1"), CellValue::Number(1e308))
            .expect("A1");

        let cases = [
            ("+A1", CellValue::Number(1e308)),
            ("+#N/A", CellValue::Error(ERR_NA.to_owned())),
            ("#N/A+1", CellValue::Error(ERR_NA.to_owned())),
            ("1+#N/A", CellValue::Error(ERR_NA.to_owned())),
            ("A1*10", CellValue::Error(ERR_NUM.to_owned())),
            ("#N/A^2", CellValue::Error(ERR_NA.to_owned())),
            ("2^#N/A", CellValue::Error(ERR_NA.to_owned())),
            ("10^400", CellValue::Error(ERR_NUM.to_owned())),
            ("#N/A&\"x\"", CellValue::Error(ERR_NA.to_owned())),
            ("\"x\"&#N/A", CellValue::Error(ERR_NA.to_owned())),
            ("#N/A=1", CellValue::Error(ERR_NA.to_owned())),
            ("Missing!A1", CellValue::Error(ERR_REF.to_owned())),
        ];
        for (formula, expected) in cases {
            assert_eq!(eval(&workbook, 0, formula), expected, "{formula}");
        }

        // Unparseable defined name and out-of-bounds sheet index fail cleanly.
        let mut names = ParsedNames::new();
        names.insert((None, "broken".to_owned()), None);
        let overlay = ResultOverlay::new();
        let broken = parse_formula("broken").expect("parse name ref");
        assert_eq!(
            evaluate_to_cell_value(&broken, 0, &workbook, &names, &overlay),
            CellValue::Error(ERR_VALUE.to_owned())
        );
        let cell_ref = parse_formula("A1").expect("parse A1");
        assert_eq!(
            evaluate_to_cell_value(&cell_ref, 99, &workbook, &names, &overlay),
            CellValue::Error(ERR_REF.to_owned())
        );
    }

    #[test]
    fn conditional_info_aggregate_logical_math_and_text_function_error_and_range_edges() {
        let mut workbook = workbook();
        workbook
            .set_cell_value(0, addr("A1"), CellValue::Number(2.0))
            .expect("A1");
        workbook
            .set_cell_value(0, addr("A2"), CellValue::Boolean(true))
            .expect("A2");
        workbook
            .set_cell_value(0, addr("A3"), CellValue::Text("hello".to_owned()))
            .expect("A3");
        // A4 left empty.
        workbook
            .set_cell_value(0, addr("B1"), CellValue::Number(1e308))
            .expect("B1");
        workbook
            .set_cell_value(0, addr("B2"), CellValue::Number(1e308))
            .expect("B2");
        workbook
            .set_cell_value(0, addr("C1"), CellValue::Error(ERR_NA.to_owned()))
            .expect("C1");

        let cases = [
            // Conditional and info edge cases.
            ("IF()", CellValue::Error(ERR_VALUE.to_owned())),
            ("IF(FALSE,1,2)", CellValue::Number(2.0)),
            ("IFERROR()", CellValue::Error(ERR_VALUE.to_owned())),
            ("IFERROR(5,9)", CellValue::Number(5.0)),
            ("ISERROR()", CellValue::Error(ERR_VALUE.to_owned())),
            ("ISERROR(A1)", CellValue::Boolean(false)),
            ("ISBLANK()", CellValue::Error(ERR_VALUE.to_owned())),
            ("ISBLANK(A4)", CellValue::Boolean(true)),
            ("ISBLANK(A1)", CellValue::Boolean(false)),
            ("ISBLANK(A1:A2)", CellValue::Error(ERR_VALUE.to_owned())),
            // Aggregate edge cases.
            ("SUM(B1,B2)", CellValue::Error(ERR_NUM.to_owned())),
            ("PRODUCT()", CellValue::Number(0.0)),
            ("PRODUCT(C1)", CellValue::Error(ERR_NA.to_owned())),
            ("PRODUCT(B1,2)", CellValue::Error(ERR_NUM.to_owned())),
            ("AVERAGE(B1,B2)", CellValue::Error(ERR_NUM.to_owned())),
            ("AVERAGE(C1)", CellValue::Error(ERR_NA.to_owned())),
            ("COUNT(A1:A4)", CellValue::Number(1.0)),
            ("COUNT(1,\"2\",\"nope\",TRUE,)", CellValue::Number(3.0)),
            ("COUNT(C1)", CellValue::Number(0.0)),
            ("COUNT(#N/A)", CellValue::Error(ERR_NA.to_owned())),
            ("COUNTA(A1:A4,A1,A4,7)", CellValue::Number(5.0)),
            // Logical edge cases over scalars and ranges.
            ("AND()", CellValue::Error(ERR_VALUE.to_owned())),
            ("OR()", CellValue::Error(ERR_VALUE.to_owned())),
            ("AND(A1:A4)", CellValue::Boolean(true)),
            ("OR(A1:A4)", CellValue::Boolean(true)),
            ("AND(A3,A4)", CellValue::Error(ERR_VALUE.to_owned())),
            ("AND(C1)", CellValue::Error(ERR_NA.to_owned())),
            ("AND(A1:A2,C1)", CellValue::Error(ERR_NA.to_owned())),
            ("NOT()", CellValue::Error(ERR_VALUE.to_owned())),
            ("NOT(#N/A)", CellValue::Error(ERR_NA.to_owned())),
            // Math edge cases.
            ("LN(0)", CellValue::Error(ERR_NUM.to_owned())),
            ("LN(1)", CellValue::Number(0.0)),
            ("POWER(2)", CellValue::Error(ERR_VALUE.to_owned())),
            ("MOD(1)", CellValue::Error(ERR_VALUE.to_owned())),
            ("MOD(#N/A,2)", CellValue::Error(ERR_NA.to_owned())),
            ("MOD(2,#N/A)", CellValue::Error(ERR_NA.to_owned())),
            ("MOD(1,0)", CellValue::Error(ERR_DIV0.to_owned())),
            ("MOD(1e308,1e-308)", CellValue::Error(ERR_NUM.to_owned())),
            ("ROUND(1)", CellValue::Error(ERR_VALUE.to_owned())),
            ("ROUND(#N/A,1)", CellValue::Error(ERR_NA.to_owned())),
            ("ROUND(1,#N/A)", CellValue::Error(ERR_NA.to_owned())),
            ("ROUND(1,20)", CellValue::Error(ERR_NUM.to_owned())),
            ("ROUND(1e308,10)", CellValue::Error(ERR_NUM.to_owned())),
            // Text and arity edge cases.
            ("CONCAT(A1:A3)", CellValue::Text("2TRUEhello".to_owned())),
            ("CONCAT(A1:A2,C1)", CellValue::Error(ERR_NA.to_owned())),
            ("CONCAT(#N/A)", CellValue::Error(ERR_NA.to_owned())),
            ("LEN()", CellValue::Error(ERR_VALUE.to_owned())),
            ("LEN(#N/A)", CellValue::Error(ERR_NA.to_owned())),
            ("LOWER()", CellValue::Error(ERR_VALUE.to_owned())),
            ("LOWER(#N/A)", CellValue::Error(ERR_NA.to_owned())),
            ("TRIM(\"  a   b  \")", CellValue::Text("a b".to_owned())),
            ("LEFT(\"abc\")", CellValue::Text("a".to_owned())),
            ("LEFT(#N/A,1)", CellValue::Error(ERR_NA.to_owned())),
            ("LEFT(\"abc\",#N/A)", CellValue::Error(ERR_NA.to_owned())),
            ("LEFT(\"abc\",-1)", CellValue::Error(ERR_VALUE.to_owned())),
            ("MID(\"abc\",1)", CellValue::Error(ERR_VALUE.to_owned())),
            ("MID(#N/A,1,1)", CellValue::Error(ERR_NA.to_owned())),
            ("MID(\"abc\",#N/A,1)", CellValue::Error(ERR_NA.to_owned())),
            ("MID(\"abc\",1,#N/A)", CellValue::Error(ERR_NA.to_owned())),
            ("MID(\"abc\",0,1)", CellValue::Error(ERR_VALUE.to_owned())),
            ("MID(\"abc\",1,-1)", CellValue::Error(ERR_VALUE.to_owned())),
            ("VALUE()", CellValue::Error(ERR_VALUE.to_owned())),
            ("TRUE(1)", CellValue::Error(ERR_VALUE.to_owned())),
            ("ABS()", CellValue::Error(ERR_VALUE.to_owned())),
            ("ABS(#N/A)", CellValue::Error(ERR_NA.to_owned())),
        ];
        for (formula, expected) in cases {
            assert_eq!(eval(&workbook, 0, formula), expected, "{formula}");
        }
    }
}
