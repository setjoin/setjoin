//! Database functions. Sparse RangeRef items omit absent cells, so use
//! coordinates for record reads and preserve the rectangular criteria grid.

use std::collections::{BTreeSet, HashMap};

use super::{
    materialize_origin_dense, parse_number_text, read_cell_value, value_work_units, CellAddr,
    EvalContext, RangeOrigin, Value, ERR_DIV0, ERR_NUM, ERR_VALUE, MAX_SPILL_CELLS,
};

fn invalid() -> Value {
    Value::error(ERR_VALUE)
}

fn range(value: Value) -> Result<RangeOrigin, Value> {
    match value {
        Value::RangeRef { origin, .. } if origin.row_start < origin.row_end => Ok(origin),
        Value::Error(_) => Err(value),
        _ => Err(invalid()),
    }
}

fn read(ctx: &mut EvalContext<'_>, sheet: usize, row: u32, col: u32) -> Result<Value, Value> {
    let address = CellAddr::new(row, col).map_err(|_| invalid())?;
    let value = read_cell_value(ctx.workbook, ctx.overlay, sheet, address);
    if !ctx.charge(value_work_units(&value)) {
        return Err(invalid());
    }
    Ok(value)
}

// Stream authored rows in order. Only spills need a separate index, since
// several anchors can contribute cells to the same otherwise absent row.
fn record_rows<'a>(
    db: RangeOrigin,
    ctx: &mut EvalContext<'a>,
) -> Result<impl Iterator<Item = u32> + 'a, Value> {
    let first = db.row_start + 1;
    let sheet = ctx.workbook.sheet(db.sheet).ok_or_else(invalid)?;
    let mut authored = sheet
        .rows
        .range(first..=db.row_end)
        .map(|(&r, _)| r)
        .peekable();
    let mut spilled = BTreeSet::new();
    let start = CellAddr::new(1, 1).map_err(|_| invalid())?;
    let end = CellAddr::new(db.row_end, CellAddr::MAX_COLUMN).map_err(|_| invalid())?;
    for (_, spill) in ctx.spill_ranges.range((db.sheet, start)..=(db.sheet, end)) {
        if !ctx.charge(1) {
            return Err(invalid());
        }
        if spill.end.row() < first
            || spill.end.column() < db.column_start
            || spill.anchor.column() > db.column_end
        {
            continue;
        }
        let lo = first.max(spill.anchor.row());
        let hi = db.row_end.min(spill.end.row());
        if !ctx.charge((hi - lo + 1) as usize) {
            return Err(invalid());
        }
        spilled.extend(lo..=hi);
    }
    let mut spilled = spilled.into_iter().peekable();
    Ok(std::iter::from_fn(move || {
        match (authored.peek(), spilled.peek()) {
            (Some(a), Some(s)) if a == s => {
                spilled.next();
                authored.next()
            }
            (Some(a), Some(s)) if s < a => spilled.next(),
            (Some(_), _) => authored.next(),
            (None, _) => spilled.next(),
        }
    }))
}

pub(super) fn evaluate(
    name: &str,
    args: Vec<Value>,
    ctx: &mut EvalContext<'_>,
) -> Result<Value, Value> {
    let [db, field, criteria]: [Value; 3] = args.try_into().map_err(|_| invalid())?;
    let db = range(db)?;
    let mut headers = HashMap::new();
    for col in db.column_start..=db.column_end {
        match read(ctx, db.sheet, db.row_start, col)? {
            Value::Text(label) if !label.is_empty() => {
                headers.entry(label.to_lowercase()).or_insert(col);
            }
            err @ Value::Error(_) => return Err(err),
            _ => return Err(invalid()),
        }
    }
    let target = match field.dereference() {
        Value::Text(label) => *headers.get(&label.to_lowercase()).ok_or_else(invalid)?,
        Value::Number(n)
            if n.fract() == 0.0
                && n >= 1.0
                && n <= f64::from(db.column_end - db.column_start + 1) =>
        {
            db.column_start + n as u32 - 1
        }
        err @ Value::Error(_) => return Err(err),
        _ => return Err(invalid()),
    };
    let filter = compile(range(criteria)?, &headers, ctx)?;
    let mut found = None;
    let mut count = 0;
    let mut numbers = Vec::new();
    let mut absent_rows = db.row_end - db.row_start;
    for row in record_rows(db, ctx)? {
        absent_rows -= 1;
        if !matches_record(&filter, db.sheet, Some(row), ctx)? {
            continue;
        }
        let value = read(ctx, db.sheet, row, target)?;
        match name {
            "DGET" => {
                if found.is_some() {
                    return Err(Value::error(ERR_NUM));
                }
                found = Some(value);
            }
            "DCOUNT" => count += usize::from(matches!(value, Value::Number(_))),
            "DCOUNTA" => count += usize::from(!matches!(value, Value::Empty)),
            _ => match value {
                Value::Number(n) => numbers.push(n),
                Value::Error(_) => return Err(value),
                _ => {}
            },
        }
    }
    // Only DGET counts matches with empty targets. All absent records have
    // the same filter result, regardless of the gaps between stored rows.
    if name == "DGET" && absent_rows > 0 && matches_record(&filter, db.sheet, None, ctx)? {
        if absent_rows > 1 || found.is_some() {
            return Err(Value::error(ERR_NUM));
        }
        found = Some(Value::Empty);
    }
    match name {
        "DGET" => found.ok_or_else(invalid),
        "DCOUNT" | "DCOUNTA" => Ok(Value::Number(count as f64)),
        _ => aggregate(name, &numbers),
    }
}

fn aggregate(name: &str, numbers: &[f64]) -> Result<Value, Value> {
    let n = numbers.len() as f64;
    let Some(&first) = numbers.first() else {
        return match name {
            "DSUM" | "DPRODUCT" | "DMAX" | "DMIN" => Ok(Value::Number(0.0)),
            _ => Err(Value::error(ERR_DIV0)),
        };
    };
    let result = match name {
        "DSUM" => numbers.iter().sum(),
        "DPRODUCT" => numbers.iter().product(),
        "DMAX" => numbers.iter().copied().fold(first, f64::max),
        "DMIN" => numbers.iter().copied().fold(first, f64::min),
        "DAVERAGE" => numbers.iter().sum::<f64>() / n,
        _ => {
            let divisor = if matches!(name, "DVAR" | "DSTDEV") {
                n - 1.0
            } else {
                n
            };
            if divisor == 0.0 {
                return Err(Value::error(ERR_DIV0));
            }
            // Center before averaging to retain small differences at large offsets.
            let mean = numbers.iter().map(|x| x - first).sum::<f64>() / n;
            let variance = numbers
                .iter()
                .map(|x| ((x - first) - mean).powi(2))
                .sum::<f64>()
                / divisor;
            if matches!(name, "DSTDEV" | "DSTDEVP") {
                variance.sqrt()
            } else {
                variance
            }
        }
    };
    if result.is_finite() {
        Ok(Value::Number(result))
    } else {
        Err(Value::error(ERR_NUM))
    }
}

type Clause = Vec<(u32, Criterion)>;

fn compile(
    origin: RangeOrigin,
    headers: &HashMap<String, u32>,
    ctx: &mut EvalContext<'_>,
) -> Result<Vec<Clause>, Value> {
    // Don't let oversized criteria trigger a spill at a scalar caller.
    let rows = origin.row_end - origin.row_start + 1;
    let cols = origin.column_end - origin.column_start + 1;
    if rows.saturating_mul(cols) as usize > MAX_SPILL_CELLS {
        return Err(invalid());
    }
    let (_, width, values) = materialize_origin_dense(origin, ctx)?;
    let mut grid = values.chunks_exact(width);
    let mut columns = Vec::with_capacity(width);
    for label in grid.next().ok_or_else(invalid)? {
        columns.push(match label {
            Value::Empty => None,
            Value::Text(s) if s.is_empty() => None,
            Value::Text(s) => Some(*headers.get(&s.to_lowercase()).ok_or_else(invalid)?),
            Value::Error(_) => return Err(label.clone()),
            _ => return Err(invalid()),
        });
    }
    let mut clauses = Vec::new();
    for row in grid {
        let mut clause = Vec::new();
        for (&column, cell) in columns.iter().zip(row) {
            if let Some(test) = Criterion::parse(cell)? {
                // A formula under a blank label needs per-record rebinding.
                clause.push((column.ok_or_else(invalid)?, test));
            }
        }
        clauses.push(clause);
    }
    Ok(clauses)
}

fn matches_record(
    filter: &[Clause],
    sheet: usize,
    row: Option<u32>,
    ctx: &mut EvalContext<'_>,
) -> Result<bool, Value> {
    if !ctx.charge(1) {
        return Err(invalid());
    }
    'alternatives: for clause in filter {
        for (col, test) in clause {
            let cell = match row {
                Some(row) => read(ctx, sheet, row, *col)?,
                None if ctx.charge(1) => Value::Empty,
                None => return Err(invalid()),
            };
            if !test.matches(&cell, ctx)? {
                continue 'alternatives;
            }
        }
        // Includes a completely blank row.
        return Ok(true);
    }
    Ok(false)
}

enum Criterion {
    Blank(bool),
    Number(&'static str, f64),
    Boolean(&'static str, bool),
    Text(&'static str, String),
    Pattern(bool, Vec<Token>),
}

impl Criterion {
    fn parse(cell: &Value) -> Result<Option<Self>, Value> {
        let text = match cell {
            Value::Empty => return Ok(None),
            Value::Number(n) => return Ok(Some(Self::Number("=", *n))),
            Value::Bool(b) => return Ok(Some(Self::Boolean("=", *b))),
            Value::Text(s) if s.is_empty() => return Ok(None),
            Value::Text(s) => s,
            Value::Error(_) => return Err(cell.clone()),
            _ => return Err(invalid()),
        };
        let (op, rhs) = ["<>", "<=", ">=", "=", "<", ">"]
            .into_iter()
            .find_map(|op| text.strip_prefix(op).map(|rhs| (op, rhs)))
            .unwrap_or(("", text.as_str()));
        let test = if rhs.is_empty() && matches!(op, "=" | "<>") {
            Self::Blank(op == "=")
        } else if !op.is_empty() && rhs.trim().eq_ignore_ascii_case("true") {
            Self::Boolean(op, true)
        } else if !op.is_empty() && rhs.trim().eq_ignore_ascii_case("false") {
            Self::Boolean(op, false)
        } else if let Some(number) = parse_number_text(rhs) {
            Self::Number(op, number)
        } else if matches!(op, "" | "=" | "<>") && rhs.contains(['*', '?', '~']) {
            Self::Pattern(op == "<>", pattern(&rhs.to_lowercase()))
        } else {
            Self::Text(op, rhs.to_lowercase())
        };
        Ok(Some(test))
    }

    fn matches(&self, cell: &Value, ctx: &mut EvalContext<'_>) -> Result<bool, Value> {
        Ok(match (self, cell) {
            (Self::Blank(want_blank), _) => {
                let blank =
                    matches!(cell, Value::Empty) || matches!(cell, Value::Text(s) if s.is_empty());
                *want_blank == blank
            }
            (_, Value::Error(_)) => false,
            (Self::Number(op, n), Value::Number(x)) => compare(op, x, n),
            (Self::Boolean(op, b), Value::Bool(x)) => compare(op, x, b),
            (Self::Text("", prefix), Value::Text(s)) => s.to_lowercase().starts_with(prefix),
            (Self::Text(op, rhs), Value::Text(s)) => compare(op, &s.to_lowercase(), rhs),
            (Self::Pattern(negate, tokens), Value::Text(s)) => {
                wildcard(tokens, &s.to_lowercase(), ctx)? != *negate
            }
            // Never coerce an absent cell to zero for a numeric comparison.
            (
                Self::Number("<>", _)
                | Self::Boolean("<>", _)
                | Self::Text("<>", _)
                | Self::Pattern(true, _),
                _,
            ) => true,
            _ => false,
        })
    }
}

fn compare<T: PartialOrd>(op: &str, left: &T, right: &T) -> bool {
    match op {
        "<>" => left != right,
        "<" => left < right,
        "<=" => left <= right,
        ">" => left > right,
        ">=" => left >= right,
        _ => left == right,
    }
}

enum Token {
    Literal(char),
    One,
    Many,
}

fn pattern(text: &str) -> Vec<Token> {
    let mut chars = text.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(ch) = chars.next() {
        match ch {
            '*' if matches!(tokens.last(), Some(Token::Many)) => continue,
            '*' => tokens.push(Token::Many),
            '?' => tokens.push(Token::One),
            '~' => tokens.push(Token::Literal(
                chars
                    .next_if(|c| matches!(c, '*' | '?' | '~'))
                    .unwrap_or('~'),
            )),
            _ => tokens.push(Token::Literal(ch)),
        }
    }
    tokens
}

// Iterative glob matching. A retry expands only the most recent star.
// Charge each step, including retries over long, nearly matching suffixes.
fn wildcard(tokens: &[Token], text: &str, ctx: &mut EvalContext<'_>) -> Result<bool, Value> {
    let mut input = text.chars();
    let mut rest = tokens;
    let mut retry = None;
    loop {
        if !ctx.charge(1) {
            return Err(invalid());
        }
        if let [Token::Many, tail @ ..] = rest {
            rest = tail;
            retry = Some((rest, input.clone()));
            continue;
        }
        match (rest.split_first(), input.next()) {
            (None, None) => return Ok(true),
            (Some((Token::Literal(c), tail)), Some(x)) if *c == x => rest = tail,
            (Some((Token::One, tail)), Some(_)) => rest = tail,
            _ => {
                let Some((tail, start)) = &mut retry else {
                    return Ok(false);
                };
                if start.next().is_none() {
                    return Ok(false);
                }
                input = start.clone();
                rest = tail;
            }
        }
    }
}
