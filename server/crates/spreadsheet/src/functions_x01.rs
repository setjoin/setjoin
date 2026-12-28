//! X01 worksheet functions. Use the evaluator's checked values and budgets,
//! including for sparse whole columns and table references.

use super::{
    parse_formula, parse_number_text, CellAddr, EagerFunction, EvalContext, Expr, RangeOrigin,
    RefShape, Value, ERR_DIV0, ERR_NA, ERR_NUM, ERR_REF, ERR_VALUE,
};
use crate::table::wrap_auto_filter_inner;
use crate::xml::MAIN_NS;
use std::cmp::Ordering;

fn number(n: f64) -> Value {
    if n.is_finite() {
        Value::Number(n)
    } else {
        Value::error(ERR_NUM)
    }
}

// Represent the shortest round-tripping decimal as coefficient * 10^exponent.
// Each coefficient has at most 17 digits. Compare the integer remainder with
// half the step, avoiding e.g. 1.005 * 100 and 0.3 / 0.2 falling below a tie.
fn decimal(n: f64) -> Option<(u128, i32)> {
    let repr = format!("{:e}", n.abs());
    let (mantissa, exponent) = repr.split_once('e')?;
    let digits = mantissa.replace('.', "");
    Some((
        digits.parse().ok()?,
        exponent.parse::<i32>().ok()? - (digits.len() as i32 - 1),
    ))
}

fn round_multiple(value: f64, step: (u128, i32), mode: &str) -> Option<f64> {
    let (mut units, exponent) = decimal(value)?;
    let (mut divisor, step_exponent) = step;
    let common = exponent.min(step_exponent);
    let scale = |n: u128, power: i32| n.checked_mul(10u128.checked_pow(power as u32)?);
    if let Some(scaled) = scale(units, exponent - common) {
        units = scaled;
    } else {
        // The step is many orders of magnitude smaller than one f64 ULP.
        return Some(value);
    }
    if let Some(scaled) = scale(divisor, step_exponent - common) {
        divisor = scaled;
    } else {
        // The absolute amount is smaller than half a step.
        return if mode == "ROUNDUP" {
            Some(
                format!("{}e{step_exponent}", step.0)
                    .parse::<f64>()
                    .ok()?
                    .copysign(value),
            )
        } else {
            Some(0.0)
        };
    }
    let remainder = units % divisor;
    let up = match mode {
        "ROUNDDOWN" => false,
        "ROUNDUP" => remainder != 0,
        _ => remainder >= divisor - remainder,
    };
    let result = (units - remainder).checked_add(if up { divisor } else { 0 })?;
    Some(
        format!("{result}e{common}")
            .parse::<f64>()
            .ok()?
            .copysign(value),
    )
}

pub(super) fn round(name: &str, args: Vec<Value>) -> Value {
    let Ok([value, precision]) = <[_; 2]>::try_from(args) else {
        return Value::error(ERR_VALUE);
    };
    let value = match value.coerce_number() {
        Ok(n) => n,
        Err(e) => return Value::Error(e),
    };
    let precision = match precision.coerce_number() {
        Ok(n) => n,
        Err(e) => return Value::Error(e),
    };
    let step = if name == "MROUND" {
        if precision == 0.0 || value == 0.0 {
            return Value::Number(0.0);
        }
        if value.is_sign_negative() != precision.is_sign_negative() {
            return Value::error(ERR_NUM);
        }
        decimal(precision)
    } else {
        let digits = precision.trunc() as i32;
        if !(-15..=15).contains(&digits) || !(value * 10f64.powi(digits)).is_finite() {
            return Value::error(ERR_NUM);
        }
        Some((1, -digits))
    };
    step.and_then(|step| round_multiple(value, step, name))
        .map_or_else(|| Value::error(ERR_NUM), number)
}

// SUMIF uses just the top-left of sum_range and the dimensions of range.
// Normalize direct references in the parsed AST so graph collection and
// evaluation agree, without changing authored text or XML.
pub(super) fn align_sum_range(args: &mut [Expr]) {
    let [Expr::Reference(criteria), _, Expr::Reference(sum)] = args else {
        return;
    };
    let bounds = |shape| match shape {
        RefShape::Cells {
            start_row,
            end_row,
            start_column,
            end_column,
        } => (
            start_row.min(end_row),
            start_column.min(end_column),
            start_row.abs_diff(end_row),
            start_column.abs_diff(end_column),
        ),
        RefShape::WholeColumns { start, end } => (
            1,
            start.min(end),
            CellAddr::MAX_ROW - 1,
            start.abs_diff(end),
        ),
        RefShape::WholeRows { start, end } => (
            start.min(end),
            1,
            start.abs_diff(end),
            CellAddr::MAX_COLUMN - 1,
        ),
    };
    let (_, _, height, width) = bounds(criteria.shape);
    let (start_row, start_column, ..) = bounds(sum.shape);
    let end_row = start_row + height;
    let end_column = start_column + width;
    if end_row > CellAddr::MAX_ROW || end_column > CellAddr::MAX_COLUMN {
        args[2] = Expr::Error(ERR_REF.to_owned());
    } else {
        sum.shape = RefShape::Cells {
            start_row,
            start_column,
            end_row,
            end_column,
        };
    }
}

// A borrowed row-major view. Only authored cells and live spill values
// occupy space for range references. Array literals are already dense.
struct Grid<'a> {
    shape: (u32, u32),
    origin: Option<RangeOrigin>,
    addresses: &'a [CellAddr],
    items: &'a [Value],
}

impl<'a> Grid<'a> {
    fn new(value: &'a Value) -> Result<Self, Value> {
        let (shape, origin, addresses, items): (_, _, &[CellAddr], &[Value]) = match value {
            Value::RangeRef {
                origin,
                addresses,
                items,
            } => (
                (
                    origin.row_end - origin.row_start + 1,
                    origin.column_end - origin.column_start + 1,
                ),
                Some(*origin),
                addresses,
                items,
            ),
            Value::Reference(inner, None) => {
                ((1, 1), None, &[], std::slice::from_ref(inner.as_ref()))
            }
            Value::Reference(inner, Some((sheet, address))) => (
                (1, 1),
                Some(RangeOrigin {
                    sheet: *sheet,
                    row_start: address.row(),
                    row_end: address.row(),
                    column_start: address.column(),
                    column_end: address.column(),
                }),
                std::slice::from_ref(address),
                std::slice::from_ref(inner.as_ref()),
            ),
            Value::Array {
                rows,
                cols,
                values,
                origin,
            } if !values.is_empty() => ((*rows as u32, *cols as u32), *origin, &[], values),
            Value::Error(_) => return Err(value.clone()),
            Value::Range(_) | Value::Array { .. } => return Err(Value::error(ERR_VALUE)),
            other => ((1, 1), None, &[], std::slice::from_ref(other)),
        };
        Ok(Self {
            shape,
            origin,
            addresses,
            items,
        })
    }

    fn reference(value: &'a Value) -> Result<Self, Value> {
        let grid = Self::new(value)?;
        if grid.origin.is_none() {
            return Err(Value::error(ERR_VALUE));
        }
        Ok(grid)
    }

    fn offset(&self, index: usize) -> (u32, u32) {
        if let (Some(origin), Some(addr)) = (self.origin, self.addresses.get(index)) {
            (
                addr.row() - origin.row_start,
                addr.column() - origin.column_start,
            )
        } else {
            (index as u32 / self.shape.1, index as u32 % self.shape.1)
        }
    }

    fn at(&self, (row, col): (u32, u32)) -> &Value {
        // An empty sparse reference has no addresses, even for A:XFD.
        if self.items.is_empty() {
            return &Value::Empty;
        }
        let index = if let Some(origin) = self.origin.filter(|_| !self.addresses.is_empty()) {
            self.addresses
                .binary_search_by_key(&(row + origin.row_start, col + origin.column_start), |a| {
                    (a.row(), a.column())
                })
                .ok()
        } else {
            (row as usize)
                .checked_mul(self.shape.1 as usize)
                .and_then(|start| start.checked_add(col as usize))
        };
        index
            .and_then(|i| self.items.get(i))
            .unwrap_or(&Value::Empty)
    }
}

pub(super) fn sumproduct(args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    if !(1..=255).contains(&args.len()) {
        return Value::error(ERR_VALUE);
    }
    let mut grids = Vec::new();
    for arg in &args {
        let grid = match Grid::new(arg) {
            Ok(grid) => grid,
            Err(err) => return err,
        };
        if let Some(err) = grid.items.iter().find(|v| matches!(v, Value::Error(_))) {
            return err.clone();
        }
        grids.push(grid);
    }
    let first = &grids[0];
    if grids.iter().any(|g| g.shape != first.shape) {
        return Value::error(ERR_VALUE);
    }
    let mut total = 0.0;
    for (i, item) in first.items.iter().enumerate() {
        let Value::Number(mut product) = *item else {
            continue;
        };
        let offset = first.offset(i);
        if !ctx.charge(grids.len()) {
            return Value::error(ERR_VALUE);
        }
        for grid in &grids[1..] {
            let Value::Number(n) = grid.at(offset) else {
                product = 0.0;
                break;
            };
            product *= n;
        }
        total += product;
    }
    number(total)
}

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    fn accepts(self, order: Ordering) -> bool {
        match self {
            Self::Eq => order.is_eq(),
            Self::Ne => !order.is_eq(),
            Self::Lt => order.is_lt(),
            Self::Le => order.is_le(),
            Self::Gt => order.is_gt(),
            Self::Ge => order.is_ge(),
        }
    }
}

enum Token {
    Star,
    Any,
    Literal(char),
}

fn pattern(text: &str) -> Vec<Token> {
    let mut chars = text.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(c) = chars.next() {
        tokens.push(match c {
            '*' => Token::Star,
            '?' => Token::Any,
            '~' if matches!(chars.peek(), Some('*' | '?' | '~')) => {
                Token::Literal(chars.next().unwrap_or('~'))
            }
            c => Token::Literal(c),
        });
    }
    tokens
}

// Greedy wildcard matching with one restart point. Charge retries as well
// as successful advances, so long near-matches cannot evade the work cap.
fn wildcard(tokens: &[Token], text: &str, ctx: &mut EvalContext<'_>) -> bool {
    let chars: Vec<_> = text.chars().collect();
    let (mut i, mut j) = (0, 0);
    let mut restart = None;
    while j < chars.len() {
        if !ctx.charge(1) {
            return false;
        }
        match tokens.get(i) {
            Some(Token::Star) => {
                i += 1;
                restart = Some((i, j));
                continue;
            }
            Some(Token::Any) => {}
            Some(Token::Literal(c)) if *c == chars[j] => {}
            _ => {
                let Some((next, prev)) = restart else {
                    return false;
                };
                i = next;
                j = prev + 1;
                restart = Some((next, j));
                continue;
            }
        }
        i += 1;
        j += 1;
    }
    ctx.charge(tokens.len() - i) && tokens[i..].iter().all(|t| matches!(t, Token::Star))
}

struct Criterion {
    op: Op,
    target: Value,
    tokens: Option<Vec<Token>>,
}

impl Criterion {
    fn new(input: &Value) -> Result<Self, Value> {
        let mut op = Op::Eq;
        let mut tokens = None;
        let target = match input.clone().scalar().map_err(Value::Error)? {
            Value::Empty => Value::Number(0.0),
            Value::Text(text) => {
                let mut rest = text.as_str();
                for (prefix, operator) in [
                    ("<>", Op::Ne),
                    ("<=", Op::Le),
                    (">=", Op::Ge),
                    ("<", Op::Lt),
                    (">", Op::Gt),
                    ("=", Op::Eq),
                ] {
                    if let Some(tail) = text.strip_prefix(prefix) {
                        op = operator;
                        rest = tail;
                        break;
                    }
                }
                if let Some(n) = parse_number_text(rest) {
                    Value::Number(n)
                } else if rest.eq_ignore_ascii_case("TRUE") || rest.eq_ignore_ascii_case("FALSE") {
                    Value::Bool(rest.eq_ignore_ascii_case("TRUE"))
                } else if super::is_supported_error(&rest.to_ascii_uppercase()) {
                    Value::Error(rest.to_ascii_uppercase())
                } else {
                    let lower = rest.to_lowercase();
                    if matches!(op, Op::Eq | Op::Ne) && lower.contains(['*', '?', '~']) {
                        tokens = Some(pattern(&lower));
                    }
                    Value::Text(lower)
                }
            }
            other => other,
        };
        Ok(Self { op, target, tokens })
    }

    fn matches(&self, item: &Value, ctx: &mut EvalContext<'_>) -> bool {
        let order = match (&self.target, item) {
            (Value::Number(n), Value::Number(x)) => x.partial_cmp(n),
            (Value::Number(n), Value::Text(text)) if matches!(self.op, Op::Eq | Op::Ne) => {
                parse_number_text(text).and_then(|x| x.partial_cmp(n))
            }
            (Value::Bool(b), Value::Bool(x)) => Some(x.cmp(b)),
            (Value::Error(e), Value::Error(x)) => Some(x.cmp(e)),
            (Value::Text(t), Value::Empty) if t.is_empty() => Some(Ordering::Equal),
            (Value::Text(t), Value::Text(x)) => {
                if !ctx.charge_text(x) {
                    return false;
                }
                let x = x.to_lowercase();
                if let Some(tokens) = &self.tokens {
                    return wildcard(tokens, &x, ctx) == (self.op == Op::Eq);
                }
                Some(x.cmp(t))
            }
            _ => None,
        };
        order.map_or(self.op == Op::Ne, |o| self.op.accepts(o))
    }
}

pub(super) fn conditional_sum(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let (sum, pairs) = match (name, args.as_slice()) {
        ("SUMIF", [range, _]) => (range, args.as_slice()),
        ("SUMIF", [_, _, sum]) => (sum, &args[..2]),
        ("SUMIFS", [sum, pairs @ ..])
            if (2..=254).contains(&pairs.len()) && pairs.len().is_multiple_of(2) =>
        {
            (sum, pairs)
        }
        _ => return Value::error(ERR_VALUE),
    };
    let amounts = match Grid::reference(sum) {
        Ok(grid) => grid,
        Err(err) => return err,
    };
    let mut conditions = Vec::new();
    for pair in pairs.as_chunks::<2>().0 {
        let grid = match Grid::reference(&pair[0]) {
            Ok(grid) if grid.shape == amounts.shape => grid,
            Ok(_) => return Value::error(ERR_VALUE),
            Err(e) => return e,
        };
        match Criterion::new(&pair[1]) {
            Ok(criterion) => conditions.push((grid, criterion)),
            Err(e) => return e,
        }
    }
    let mut total = 0.0;
    for (i, value) in amounts.items.iter().enumerate() {
        if !ctx.charge(conditions.len()) {
            return Value::error(ERR_VALUE);
        }
        let offset = amounts.offset(i);
        if conditions
            .iter()
            .all(|(grid, criterion)| criterion.matches(grid.at(offset), ctx))
        {
            match value {
                Value::Number(n) => total += n,
                Value::Error(_) => return value.clone(),
                _ => {}
            }
        }
    }
    number(total)
}

// A calculated array loses row-filter semantics even if its shape happens
// to match the source range. Spill references themselves retain them.
pub(crate) fn calculated_array(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Unary { .. } | Expr::Binary { .. } | Expr::Percent(_)
    )
}

pub(crate) fn filter_arguments(name: &str, args: &[Expr]) -> std::ops::Range<usize> {
    // Only SUBTOTAL 1..11 needs filter-column values. A dynamic selector
    // can choose those codes, so keep its dependencies conservatively.
    if name.eq_ignore_ascii_case("SUBTOTAL")
        && !matches!(args.first(), Some(Expr::Number(n)) if *n >= 101.0)
    {
        1..args.len()
    } else {
        0..0
    }
}

fn hidden(tag: &str) -> bool {
    if !tag.contains("hidden") {
        return false;
    }
    let compact: String = tag.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    [
        "hidden=\"1\"",
        "hidden='1'",
        "hidden=\"true\"",
        "hidden='true'",
    ]
    .iter()
    .any(|s| compact.contains(s))
}

fn filter_columns<'a, 'input>(
    doc: &'a roxmltree::Document<'input>,
    start: CellAddr,
    end: CellAddr,
) -> Result<Vec<(u32, roxmltree::Node<'a, 'input>)>, Value> {
    doc.root_element()
        .children()
        .filter(|node| {
            node.has_tag_name((MAIN_NS, "filterColumn")) && node.children().any(|c| c.is_element())
        })
        .map(|col| {
            let offset = col
                .attribute("colId")
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&n| n <= end.column() - start.column())
                .ok_or_else(|| Value::error(ERR_VALUE))?;
            Ok((start.column() + offset, col))
        })
        .collect()
}

// The filter can refer to a different column from the aggregate. Include
// those hidden-row inputs in the dependency graph, including for table
// removal, without expanding an entire column into individual cells.
pub(crate) fn filter_inputs(
    workbook: &super::Workbook,
    sheet: usize,
    first: u32,
    last: u32,
    mut charge: impl FnMut(usize) -> crate::Result<()>,
    tables: &mut std::collections::BTreeSet<String>,
) -> crate::Result<Vec<CellAddr>> {
    let mut inputs = Vec::new();
    let Some(source) = workbook.sheet(sheet) else {
        return Ok(inputs);
    };
    for table in &workbook.tables {
        charge(1)?;
        let (Some((start, end)), Some(inner)) =
            (table.auto_filter_ref, &table.auto_filter_inner_xml)
        else {
            continue;
        };
        let lo = first.max(start.row() + 1);
        let hi = last.min(end.row());
        if table.sheet_index != sheet || lo > hi {
            continue;
        }
        charge(inner.len() + table.name.len())?;
        tables.insert(table.name.to_lowercase());
        let (xml, _) = wrap_auto_filter_inner(inner, &table.root_namespaces);
        charge(xml.len())?;
        let Ok(doc) = crate::xml::parse_xml(&xml, "table filter") else {
            continue;
        };
        let Ok(columns) = filter_columns(&doc, start, end) else {
            continue;
        };
        for (column, _) in columns {
            for (&r, row) in source.rows.range(lo..=hi) {
                charge(row.open.len())?;
                if hidden(&row.open) {
                    inputs.push(CellAddr::new(r, column)?);
                }
            }
        }
    }
    Ok(inputs)
}

// Excel writes the same hidden attribute for manual hiding and filtering.
// A hidden row rejected by an active table filter is filtered even for codes
// 1..11. Visible rows stay visible until the filter is reapplied in the UI.
fn filtered(sheet: usize, row: u32, ctx: &mut EvalContext<'_>) -> Result<bool, Value> {
    for table in &ctx.workbook.tables {
        if !ctx.charge(1) {
            return Err(Value::error(ERR_VALUE));
        }
        let (Some((start, end)), Some(inner)) =
            (table.auto_filter_ref, &table.auto_filter_inner_xml)
        else {
            continue;
        };
        if table.sheet_index != sheet || row <= start.row() || row > end.row() {
            continue;
        }
        if !ctx.charge_text(inner) {
            return Err(Value::error(ERR_VALUE));
        }
        let (xml, _) = wrap_auto_filter_inner(inner, &table.root_namespaces);
        if !ctx.charge_text(&xml) {
            return Err(Value::error(ERR_VALUE));
        }
        let doc =
            crate::xml::parse_xml(&xml, "table filter").map_err(|_| Value::error(ERR_VALUE))?;
        for (column, col) in filter_columns(&doc, start, end)? {
            let addr = CellAddr::new(row, column).map_err(|_| Value::error(ERR_REF))?;
            let value = super::read_cell_value(ctx.workbook, ctx.overlay, sheet, addr);
            if super::contains_cycle_error(&value) || !ctx.charge(super::value_work_units(&value)) {
                return Err(Value::error(ERR_VALUE));
            }
            for group in col.children().filter(|n| n.is_element()) {
                let custom = match (group.tag_name().namespace(), group.tag_name().name()) {
                    (Some(MAIN_NS), "customFilters") => true,
                    (Some(MAIN_NS), "filters") => false,
                    _ => return Err(Value::error(ERR_VALUE)),
                };
                let all = custom && matches!(group.attribute("and"), Some("1" | "true"));
                let mut ok = all
                    || (matches!(group.attribute("blank"), Some("1" | "true"))
                        && matches!(value, Value::Empty));
                for rule in group.children().filter(|n| n.is_element()) {
                    let rule_name = if custom { "customFilter" } else { "filter" };
                    if !rule.has_tag_name((MAIN_NS, rule_name)) {
                        return Err(Value::error(ERR_VALUE));
                    }
                    let text = rule
                        .attribute("val")
                        .ok_or_else(|| Value::error(ERR_VALUE))?;
                    let prefix = match rule.attribute("operator").unwrap_or("equal") {
                        "equal" => "=",
                        "notEqual" => "<>",
                        "lessThan" => "<",
                        "lessThanOrEqual" => "<=",
                        "greaterThan" => ">",
                        "greaterThanOrEqual" => ">=",
                        _ => return Err(Value::error(ERR_VALUE)),
                    };
                    let mut criterion = Criterion::new(&Value::Text(format!("{prefix}{text}")))?;
                    if !custom {
                        criterion.tokens = None
                    }
                    let matched = criterion.matches(&value, ctx);
                    if matched != all {
                        ok = matched;
                        break;
                    }
                }
                if !ok {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn nested(expr: &Expr) -> bool {
    match expr {
        Expr::Call { name, args } => {
            matches!(
                name.to_ascii_uppercase().as_str(),
                "SUBTOTAL" | "AGGREGATE" | "_XLFN.AGGREGATE"
            ) || args.iter().any(nested)
        }
        Expr::Unary { operand, .. } | Expr::ImplicitIntersect(operand) | Expr::Percent(operand) => {
            nested(operand)
        }
        Expr::Invoke { callee, args } => nested(callee) || args.iter().any(nested),
        Expr::Binary { left, right, .. } => nested(left) || nested(right),
        Expr::Array { values, .. } => values.iter().any(nested),
        _ => false,
    }
}

enum RowPolicy {
    All,
    SkipFiltered,
    SkipHidden,
}

struct Options {
    rows: RowPolicy,
    errors: bool,
    nested: bool,
}

impl Options {
    fn include(
        &self,
        sheet: usize,
        addr: CellAddr,
        ctx: &mut EvalContext<'_>,
    ) -> Result<bool, Value> {
        let Some(row) = ctx
            .workbook
            .sheet(sheet)
            .and_then(|s| s.rows.get(&addr.row()))
        else {
            return Ok(true);
        };
        if !matches!(self.rows, RowPolicy::All) {
            if !ctx.charge_text(&row.open) {
                return Err(Value::error(ERR_VALUE));
            }
            if hidden(&row.open)
                && (matches!(self.rows, RowPolicy::SkipHidden) || filtered(sheet, addr.row(), ctx)?)
            {
                return Ok(false);
            }
        }
        if self.nested {
            if let Some(text) = row
                .cells
                .get(&addr.column())
                .and_then(|c| c.formula.as_deref())
            {
                if !ctx.charge_text(text) {
                    return Err(Value::error(ERR_VALUE));
                }
                if parse_formula(text).is_ok_and(|expr| nested(&expr)) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

fn selector(value: Value) -> Result<u32, Value> {
    match value.coerce_number() {
        Ok(n) if n.fract() == 0.0 && (0.0..=111.0).contains(&n) => Ok(n as u32),
        Ok(_) => Err(Value::error(ERR_VALUE)),
        Err(err) => Err(Value::Error(err)),
    }
}

pub(super) fn aggregate(
    name: &str,
    args: Vec<Value>,
    sheet_index: usize,
    ctx: &mut EvalContext<'_>,
) -> Value {
    aggregate_result(name, args, sheet_index, ctx).unwrap_or_else(|err| err)
}

fn aggregate_result(
    name: &str,
    args: Vec<Value>,
    sheet_index: usize,
    ctx: &mut EvalContext<'_>,
) -> Result<Value, Value> {
    let invalid = || Value::error(ERR_VALUE);
    if args.len() > 255 {
        return Err(invalid());
    }
    let mut args = args.into_iter();
    let code = selector(args.next().ok_or_else(invalid)?)?;
    let subtotal = name == "SUBTOTAL";
    let (code, option) = if subtotal {
        match code {
            1..=11 => (code, 0),
            101..=111 => (code - 100, 1),
            _ => return Err(invalid()),
        }
    } else {
        let option = selector(args.next().ok_or_else(invalid)?)?;
        if !(1..=19).contains(&code) || option > 7 {
            return Err(invalid());
        }
        (code, option)
    };
    let options = Options {
        rows: if option & 1 != 0 {
            RowPolicy::SkipHidden
        } else if subtotal {
            RowPolicy::SkipFiltered
        } else {
            RowPolicy::All
        },
        errors: option & 2 != 0,
        nested: option < 4,
    };
    let k = if code >= 14 {
        if args.len() != 2 {
            return Err(invalid());
        }
        args.next_back()
            .ok_or_else(invalid)?
            .coerce_number()
            .map_err(Value::Error)?
    } else {
        0.0
    };
    if args.as_slice().is_empty() {
        return Err(invalid());
    }
    let mut kept = Vec::new();
    for arg in args {
        if matches!(arg, Value::Text(_) | Value::Bool(_) | Value::Empty) {
            return Err(invalid());
        }
        let grid = if subtotal {
            Grid::reference(&arg)?
        } else {
            Grid::new(&arg)?
        };
        for (i, item) in grid.items.iter().enumerate() {
            if options.errors && matches!(item, Value::Error(_)) {
                continue;
            }
            if let Some(origin) = grid.origin {
                let (r, c) = grid.offset(i);
                let addr = CellAddr::new(origin.row_start + r, origin.column_start + c)
                    .map_err(|_| Value::error(ERR_REF))?;
                if !options.include(origin.sheet, addr, ctx)? {
                    continue;
                }
            }
            if !ctx.charge(super::value_work_units(item)) || !ctx.charge_range_elements(1) {
                return Err(invalid());
            }
            kept.push(item.clone());
        }
    }
    let base = match code {
        1 => Some("AVERAGE"),
        2 => Some("COUNT"),
        3 => Some("COUNTA"),
        4 => Some("MAX"),
        5 => Some("MIN"),
        6 => Some("PRODUCT"),
        9 => Some("SUM"),
        _ => None,
    };
    if let Some(func) = base {
        return Ok(EagerFunction::lookup(func).ok_or_else(invalid)?.evaluate(
            func,
            vec![Value::Range(kept)],
            sheet_index,
            ctx,
        ));
    }
    let mut numbers = Vec::new();
    super::collect_plain_numbers(Value::Range(kept), &mut numbers, false)?;
    if matches!(code, 7 | 8 | 10 | 11) {
        let sample = matches!(code, 7 | 10);
        if numbers.len() <= usize::from(sample) {
            return Err(Value::error(ERR_DIV0));
        }
        let mut mean = 0.0;
        let mut squares = 0.0;
        for (i, x) in numbers.iter().enumerate() {
            let delta = x - mean;
            mean += delta / (i + 1) as f64;
            squares += delta * (x - mean);
        }
        let variance = squares / (numbers.len() - usize::from(sample)) as f64;
        return Ok(number(if code <= 8 { variance.sqrt() } else { variance }));
    }
    numbers.sort_unstable_by(f64::total_cmp);
    Ok(order_statistic(code, k, &numbers))
}

fn order_statistic(code: u32, k: f64, values: &[f64]) -> Value {
    let n = values.len();
    if n == 0 {
        return Value::error(if code == 13 { ERR_NA } else { ERR_NUM });
    }
    if code == 13 {
        let mut best = Value::error(ERR_NA);
        let mut count = 1;
        for group in values.chunk_by(|a, b| a == b) {
            if group.len() > count {
                best = Value::Number(group[0]);
                count = group.len();
            }
        }
        return best;
    }
    if matches!(code, 14 | 15) {
        let rank = k.trunc() as usize;
        if !(1..=n).contains(&rank) {
            return Value::error(ERR_NUM);
        }
        return Value::Number(values[if code == 14 { n - rank } else { rank - 1 }]);
    }
    let fraction = match code {
        12 => 0.5,
        17 | 19 => k.trunc() / 4.0,
        _ => k,
    };
    if !(0.0..=1.0).contains(&fraction) {
        return Value::error(ERR_NUM);
    }
    let pos = if code >= 18 {
        fraction * (n + 1) as f64 - 1.0
    } else {
        fraction * (n - 1) as f64
    };
    if !(0.0..=(n - 1) as f64).contains(&pos) {
        return Value::error(ERR_NUM);
    }
    let f = pos.fract();
    number(values[pos.floor() as usize] * (1.0 - f) + values[pos.ceil() as usize] * f)
}
