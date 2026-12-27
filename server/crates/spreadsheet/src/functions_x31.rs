//! Microsoft 365 increment (#1140), separate from the LTSC worksheet profile.
use super::filter_sort::{Grid, Key};
use super::*;
use regex::{Captures, RegexBuilder};

type Eval<T> = Result<T, Value>;
type Args = std::vec::IntoIter<Value>;

/// Exact requests that a caller may answer in a single, offline evaluation.
/// Omitted languages are distinct from every explicit language code.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LanguageRequest {
    Detect(String),
    Translate {
        text: String,
        source: Option<String>,
        target: Option<String>,
    },
}

fn arity(name: &str) -> Option<std::ops::RangeInclusive<usize>> {
    Some(match name {
        "TRIMRANGE" | "TRANSLATE" => 1..=3,
        "PERCENTOF" => 2..=2,
        "FORMATNUMBER" => 2..=3,
        "GROUPBY" => 3..=7,
        "PIVOTBY" => 4..=10,
        "REGEXTEST" => 2..=3,
        "REGEXEXTRACT" => 2..=4,
        "REGEXREPLACE" => 3..=5,
        "DETECTLANGUAGE" => 1..=1,
        _ => return None,
    })
}

pub(super) fn is_function(name: &str) -> bool {
    arity(name).is_some()
}

fn invalid() -> Value {
    Value::error(ERR_VALUE)
}

fn next(args: &mut Args) -> Eval<Value> {
    args.next().ok_or_else(invalid)
}

fn integer(arg: Option<Value>, default: i32, domain: std::ops::RangeInclusive<i32>) -> Eval<i32> {
    let Some(value) = arg.filter(|v| !matches!(v, Value::Empty)) else {
        return Ok(default);
    };
    let n = value.coerce_number().map_err(Value::Error)?;
    if n.fract() != 0.0 || n < f64::from(*domain.start()) || n > f64::from(*domain.end()) {
        return Err(invalid());
    }
    Ok(n as i32)
}

pub(super) fn evaluate(
    name: &str,
    args: Vec<Value>,
    sheet: usize,
    ctx: &mut EvalContext<'_>,
    depth: usize,
) -> Eval<Value> {
    if !arity(name).is_some_and(|range| range.contains(&args.len())) {
        return Err(invalid());
    }
    if name != "PERCENTOF" {
        if let Some(error) = args.iter().find_map(Value::error_literal) {
            return Err(Value::error(error));
        }
    }
    let mut args = args.into_iter();
    let result = match name {
        "TRIMRANGE" => trim(args, ctx)?,
        "PERCENTOF" => {
            let mut sum = |value| EagerFunction::Sum.evaluate("SUM", vec![value], sheet, ctx);
            let subset = sum(next(&mut args)?);
            let all = sum(next(&mut args)?);
            evaluate_binary(BinaryOp::Div, subset, all, ctx)
        }
        "GROUPBY" | "PIVOTBY" => grouped(name == "PIVOTBY", args, sheet, ctx, depth)?,
        "REGEXTEST" | "REGEXEXTRACT" | "REGEXREPLACE" => regex_call(name, args, ctx)?,
        "FORMATNUMBER" => format_number_mask(args, ctx)?,
        "DETECTLANGUAGE" | "TRANSLATE" => language(name, args, ctx)?,
        _ => return Err(Value::error(ERR_NAME)),
    };
    if let Value::Text(s) = &result {
        if !ctx.charge_text(s) || crate::value::validate_text(s).is_err() {
            return Err(invalid());
        }
    }
    Ok(result)
}

fn language(name: &str, mut args: Args, ctx: &EvalContext<'_>) -> Eval<Value> {
    let Value::Text(text) = next(&mut args)?.dereference() else {
        return Err(invalid());
    };
    if text.trim().is_empty() {
        return Err(invalid());
    }
    let mut code = || match args.next().map(Value::dereference) {
        None | Some(Value::Empty) => Ok(None),
        Some(Value::Text(s)) if !s.trim().is_empty() => Ok(Some(s)),
        _ => Err(invalid()),
    };
    let request = if name == "DETECTLANGUAGE" {
        LanguageRequest::Detect(text)
    } else {
        LanguageRequest::Translate {
            text,
            source: code()?,
            target: code()?,
        }
    };
    let answer = ctx
        .workbook
        .calc
        .language_stub
        .get(&request)
        .ok_or_else(|| Value::error("#BLOCKED!"))?;
    if answer.is_empty() || answer.len() > 3 * MAX_TEXT_UNITS {
        return Err(invalid());
    }
    Ok(Value::Text(answer.clone()))
}

// Accept only invariant decimal masks, with optional grouping, dollars or percent.
// X12 owns decimal rounding; never treat workbook text as a host format string.
fn format_number_mask(mut args: Args, ctx: &mut EvalContext<'_>) -> Eval<Value> {
    let n = next(&mut args)?.coerce_number().map_err(Value::Error)?;
    let Value::Text(pattern) = next(&mut args)?.dereference() else {
        return Err(invalid());
    };
    if pattern.len() > 64 {
        return Err(invalid());
    }
    match args.next().map(Value::dereference) {
        None | Some(Value::Empty) => {}
        Some(Value::Text(locale)) if locale.eq_ignore_ascii_case("en-US") => {}
        _ => return Err(invalid()),
    }
    if !pattern.eq_ignore_ascii_case("general") {
        let mask = pattern
            .strip_prefix('$')
            .or_else(|| pattern.strip_suffix('%'))
            .unwrap_or(&pattern);
        let (whole, fraction) = mask.split_once('.').unwrap_or((mask, ""));
        if !(whole == "#,##0"
            || (whole.ends_with('0') && whole.trim_start_matches('#').bytes().all(|b| b == b'0')))
            || mask.ends_with('.')
            || !fraction.trim_start_matches('0').bytes().all(|b| b == b'#')
        {
            return Err(invalid());
        }
    }
    Ok(functions_x12::evaluate(
        "TEXT",
        vec![Value::Number(n), Value::Text(pattern)],
        ctx,
    ))
}

fn trim(mut args: Args, ctx: &mut EvalContext<'_>) -> Eval<Value> {
    let input = next(&mut args)?;
    let rows = integer(args.next(), 3, 0..=3)?;
    let cols = integer(args.next(), 3, 0..=3)?;
    if matches!(input, Value::Empty) {
        return Err(invalid());
    }
    // Find the occupied rectangle before materializing even a whole-column reference.
    let mut top = usize::MAX;
    let mut left = usize::MAX;
    let mut bottom = 0;
    let mut right = 0;
    let mut visit = |r: usize, c: usize, v: &Value| {
        if !matches!(v, Value::Empty) {
            top = top.min(r);
            left = left.min(c);
            bottom = bottom.max(r + 1);
            right = right.max(c + 1);
        }
    };
    let (height, width, cells, origin) = match input {
        Value::RangeRef {
            origin,
            addresses,
            items,
        } => {
            for (a, v) in addresses.iter().zip(&items) {
                visit(
                    (a.row() - origin.row_start) as usize,
                    (a.column() - origin.column_start) as usize,
                    v,
                );
            }
            (
                (origin.row_end - origin.row_start + 1) as usize,
                (origin.column_end - origin.column_start + 1) as usize,
                Vec::new(),
                Some(origin),
            )
        }
        other => {
            let (h, w, cells, _) = materialize_value_to_array(other, ctx)?;
            for (i, v) in cells.iter().enumerate() {
                visit(i / w, i % w, v);
            }
            (h, w, cells, None)
        }
    };
    if top == usize::MAX && (rows != 0 || cols != 0) {
        return Err(Value::error(ERR_CALC));
    }
    if rows & 1 == 0 {
        top = 0;
    }
    if rows & 2 == 0 {
        bottom = height;
    }
    if cols & 1 == 0 {
        left = 0;
    }
    if cols & 2 == 0 {
        right = width;
    }
    let rows = bottom - top;
    let cols = right - left;
    if rows == 0 || cols == 0 || rows.saturating_mul(cols) > MAX_SPILL_CELLS {
        return Err(Value::error(ERR_CALC));
    }
    let values = if let Some(mut area) = origin {
        area.row_end = area.row_start + bottom as u32 - 1;
        area.column_end = area.column_start + right as u32 - 1;
        area.row_start += top as u32;
        area.column_start += left as u32;
        materialize_origin_dense(area, ctx)?.2
    } else {
        let mut values = lambda::reserve(rows, cols, ctx)?;
        values.extend(cells.into_iter().enumerate().filter_map(|(i, v)| {
            ((top..bottom).contains(&(i / width)) && (left..right).contains(&(i % width)))
                .then_some(v)
        }));
        values
    };
    Ok(Value::Array {
        rows,
        cols,
        values,
        origin: None,
    })
}

const MAX_MATCHES: usize = 1024;
const MAX_SEARCH_BYTES: usize = 2 * 1024 * 1024;

fn regex_call(name: &str, mut args: Args, ctx: &mut EvalContext<'_>) -> Eval<Value> {
    let input = next(&mut args)?.coerce_text().map_err(Value::Error)?;
    let pattern = next(&mut args)?.coerce_text().map_err(Value::Error)?;
    let replacement = if name == "REGEXREPLACE" {
        Some(next(&mut args)?.coerce_text().map_err(Value::Error)?)
    } else {
        None
    };
    let mode = match name {
        "REGEXEXTRACT" => integer(args.next(), 0, 0..=2)?,
        "REGEXREPLACE" => integer(args.next(), 0, i32::MIN..=i32::MAX)?,
        _ => 0,
    };
    let insensitive = integer(args.next(), 0, 0..=1)? == 1;
    if input.len() > MAX_TEXT_UNITS
        || pattern.len() > 512
        || !ctx.charge(1024 + 32 * pattern.len() + input.len())
    {
        return Err(invalid());
    }
    let re = RegexBuilder::new(&pattern)
        .case_insensitive(insensitive)
        .nest_limit(32)
        .size_limit(128 * 1024)
        .dfa_size_limit(256 * 1024)
        .build()
        .map_err(|_| invalid())?;
    if re.captures_len() > 33 {
        return Err(invalid());
    }
    if name == "REGEXTEST" {
        return Ok(Value::Bool(re.is_match(&input)));
    }
    if let Some(template) = replacement {
        let matches = bounded_matches(&re, &input, ctx)?;
        return replace_matches(&input, &template, mode, &matches, ctx);
    }
    let missing = || Value::error(ERR_NA);
    if mode == 0 {
        let m = re.find(&input).ok_or_else(missing)?;
        return Ok(Value::Text(m.as_str().into()));
    }
    let mut pieces = Vec::new();
    if mode == 1 {
        for captures in bounded_matches(&re, &input, ctx)? {
            pieces.push(captures.get(0).ok_or_else(invalid)?.as_str());
        }
    } else {
        let captures = re.captures(&input).ok_or_else(missing)?;
        pieces.extend(
            captures
                .iter()
                .skip(1)
                .map(|m| m.map_or("", |m| m.as_str())),
        );
    }
    if pieces.is_empty() {
        return Err(missing());
    }
    let mut values = lambda::reserve(1, pieces.len(), ctx)?;
    for piece in pieces {
        if !ctx.charge_text(piece) {
            return Err(invalid());
        }
        values.push(Value::Text(piece.into()));
    }
    Ok(Value::Array {
        rows: 1,
        cols: values.len(),
        values,
        origin: None,
    })
}

// One regex search is linear for a fixed compiled program. Iteration can
// rescan a suffix on every match, so bound the sum of those suffixes too.
fn bounded_matches<'a>(
    re: &regex::Regex,
    input: &'a str,
    ctx: &mut EvalContext<'_>,
) -> Eval<Vec<Captures<'a>>> {
    let mut matches = Vec::new();
    let mut remaining = MAX_SEARCH_BYTES;
    let mut suffix = input.len();
    let mut iter = re.captures_iter(input);
    loop {
        remaining = remaining.checked_sub(suffix).ok_or_else(invalid)?;
        if !ctx.charge(suffix + re.captures_len()) {
            return Err(invalid());
        }
        let Some(caps) = iter.next() else {
            return Ok(matches);
        };
        if matches.len() >= MAX_MATCHES {
            return Err(invalid());
        }
        suffix = input.len() - caps.get(0).ok_or_else(invalid)?.end();
        matches.push(caps);
    }
}

fn replace_matches(
    input: &str,
    template: &str,
    occurrence: i32,
    matches: &[Captures<'_>],
    ctx: &mut EvalContext<'_>,
) -> Eval<Value> {
    let selected = if occurrence < 0 {
        matches
            .len()
            .checked_sub(occurrence.unsigned_abs() as usize)
    } else {
        (occurrence as usize).checked_sub(1)
    };
    let mut output = String::new();
    let mut units = 0;
    let mut push = |s: &str| {
        if append_within_text_limit(&mut output, &mut units, s) {
            Ok(())
        } else {
            Err(invalid())
        }
    };
    let mut start = 0;
    for (i, captures) in matches.iter().enumerate() {
        if occurrence != 0 && selected != Some(i) {
            continue;
        }
        if !ctx.charge_text(template) {
            return Err(invalid());
        }
        let m = captures.get(0).ok_or_else(invalid)?;
        push(&input[start..m.start()])?;
        let mut rest = template;
        while let Some((literal, tail)) = rest.split_once('$') {
            push(literal)?;
            if let Some(after) = tail.strip_prefix('$') {
                push("$")?;
                rest = after;
            } else {
                let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
                let index = tail[..digits].parse::<usize>().map_err(|_| invalid())?;
                if index >= captures.len() {
                    return Err(invalid());
                }
                if let Some(group) = captures.get(index) {
                    push(group.as_str())?;
                }
                rest = &tail[digits..];
            }
        }
        push(rest)?;
        start = m.end();
    }
    push(&input[start..])?;
    Ok(Value::Text(output))
}

fn supported_aggregate(name: &str) -> bool {
    matches!(
        name,
        "SUM" | "AVERAGE" | "COUNT" | "COUNTA" | "MIN" | "MAX" | "MEDIAN" | "PRODUCT"
    )
}

// Excel permits a bare aggregate in the callback slot. Bind only this
// position, leaving other names, lexical callbacks and worksheet text intact.
pub(super) fn bind_aggregate(name: &str, args: &mut [Expr]) {
    if args.len() < 3 {
        return;
    }
    let upper = name.to_ascii_uppercase();
    let index = match functions_x06::canonical(&upper) {
        "GROUPBY" => 2,
        "PIVOTBY" => 3,
        _ => return,
    };
    if let Some(Expr::Name(id)) = args.get(index) {
        let id = id.to_ascii_uppercase();
        if supported_aggregate(&id) {
            args[index] = Expr::Text(id);
        }
    }
}

struct Aggregation {
    values: Grid,
    function: Value,
    sheet: usize,
    depth: usize,
}

impl Aggregation {
    fn calculate(&self, members: &[usize], col: usize, ctx: &mut EvalContext<'_>) -> Eval<Value> {
        if members.is_empty() {
            return Ok(Value::Text(String::new()));
        }
        let mut values = lambda::reserve(members.len(), 1, ctx)?;
        for &row in members {
            let v = &self.values.cells[row * self.values.cols + col];
            if !ctx.charge(value_work_units(v)) {
                return Err(invalid());
            }
            values.push(v.clone());
        }
        let array = Value::Array {
            rows: members.len(),
            cols: 1,
            values,
            origin: None,
        };
        match &self.function {
            Value::Text(name) => {
                let function = EagerFunction::lookup(name).ok_or_else(invalid)?;
                Ok(function.evaluate(name, vec![array], self.sheet, ctx))
            }
            Value::Lambda(_) => {
                lambda::aggregate(self.function.clone(), array, self.sheet, ctx, self.depth)
            }
            _ => Err(invalid()),
        }
    }
}

struct Group {
    members: Vec<usize>,
    // Number of fields retained before the "Total" label, or all for detail.
    fields: usize,
    // A volatile LAMBDA must display the very value used to order this group.
    sort_value: Option<(usize, Value)>,
}

impl Group {
    fn measure(&mut self, col: usize, agg: &Aggregation, ctx: &mut EvalContext<'_>) -> Eval<Value> {
        if let Some((_, value)) = self.sort_value.take_if(|(index, _)| *index == col) {
            return Ok(value);
        }
        agg.calculate(&self.members, col, ctx)
    }

    fn labels(&self, grid: &Grid) -> Vec<Value> {
        let start = self.members[0] * grid.cols;
        let mut labels = grid.cells[start..start + self.fields].to_vec();
        if self.fields < grid.cols {
            labels.push(Value::Text("Total".into()));
            labels.resize(grid.cols, Value::Text(String::new()));
        }
        labels
    }
}

fn groups(
    grid: &Grid,
    selected: &[usize],
    totals: i32,
    order: i32,
    agg: &Aggregation,
    ctx: &mut EvalContext<'_>,
) -> Eval<Vec<Group>> {
    let field = order.unsigned_abs() as usize;
    if field == 0
        || field > grid.cols + agg.values.cols
        || (totals.abs() == 2 && (grid.cols < 2 || field != 1))
    {
        return Err(invalid());
    }
    let passes = 1 + selected.len().ilog2() as usize;
    let mut records = Vec::with_capacity(selected.len());
    for &row in selected {
        let mut keys = Vec::with_capacity(grid.cols);
        let start = row * grid.cols;
        for v in &grid.cells[start..start + grid.cols] {
            if let Value::Error(_) = v {
                return Err(v.clone());
            }
            keys.push(Key::new(v, ctx, passes)?);
        }
        records.push((keys, row));
    }
    records.sort_by(|(a, _), (b, _)| {
        let primary = if field <= grid.cols {
            a[field - 1].compare(&b[field - 1], order < 0)
        } else {
            Ordering::Equal
        };
        primary.then_with(|| {
            a.iter()
                .zip(b)
                .map(|(x, y)| x.compare(y, false))
                .find(|cmp| !cmp.is_eq())
                .unwrap_or(Ordering::Equal)
        })
    });
    let mut result = Vec::new();
    for section in records.chunk_by(|a, b| a.0[0] == b.0[0]) {
        let subtotal = || Group {
            members: section.iter().map(|(_, row)| *row).collect(),
            fields: 1,
            sort_value: None,
        };
        if totals == -2 {
            result.push(subtotal());
        }
        for group in section.chunk_by(|a, b| a.0 == b.0) {
            result.push(Group {
                members: group.iter().map(|(_, row)| *row).collect(),
                fields: grid.cols,
                sort_value: None,
            });
        }
        if totals == 2 {
            result.push(subtotal());
        }
    }
    if field > grid.cols {
        let mut keyed = Vec::with_capacity(result.len());
        let col = field - grid.cols - 1;
        for mut group in result {
            let metric = agg.calculate(&group.members, col, ctx)?;
            let key = Key::new(&metric, ctx, passes)?;
            group.sort_value = Some((col, metric));
            keyed.push((key, group));
        }
        keyed.sort_by(|a, b| a.0.compare(&b.0, order < 0));
        result = keyed.into_iter().map(|(_, group)| group).collect();
    }
    if totals != 0 {
        let position = if totals < 0 { 0 } else { result.len() };
        result.insert(
            position,
            Group {
                members: selected.to_vec(),
                fields: 0,
                sort_value: None,
            },
        );
    }
    Ok(result)
}

fn headers(grid: &Grid, mode: i32, prefix: &str) -> Vec<Value> {
    match mode {
        3 => grid.cells[..grid.cols].to_vec(),
        2 => (1..=grid.cols)
            .map(|i| Value::Text(format!("{prefix}{i}")))
            .collect(),
        _ => vec![Value::Text(String::new()); grid.cols],
    }
}

fn grouped(
    pivot: bool,
    mut args: Args,
    sheet: usize,
    ctx: &mut EvalContext<'_>,
    depth: usize,
) -> Eval<Value> {
    let fields = Grid::read(args.next(), ctx)?;
    let columns = if pivot {
        Some(Grid::read(args.next(), ctx)?)
    } else {
        None
    };
    let values = Grid::read(args.next(), ctx)?;
    if fields.rows != values.rows
        || columns
            .as_ref()
            .is_some_and(|g| g.rows != fields.rows || g.cols != 1 || values.cols != 1)
    {
        return Err(invalid());
    }
    let function = match next(&mut args)?.dereference() {
        Value::Text(s) if supported_aggregate(&s.to_ascii_uppercase()) => {
            Value::Text(s.to_ascii_uppercase())
        }
        v @ Value::Lambda(_) => v,
        _ => return Err(invalid()),
    };
    let auto = if matches!(values.cells.first(), Some(Value::Text(_)))
        && matches!(values.cells.get(values.cols), Some(Value::Number(_)))
    {
        3
    } else {
        0
    };
    let mode = integer(args.next(), auto, 0..=3)?;
    let start = usize::from(mode == 1 || mode == 3);
    let row_total = integer(args.next(), 1, -2..=2)?;
    let row_sort = integer(args.next(), 1, i32::MIN..=i32::MAX)?;
    let col_total = if pivot {
        integer(args.next(), 1, -1..=1)?
    } else {
        0
    };
    let col_sort = if pivot {
        integer(args.next(), 1, -2..=2)?
    } else {
        1
    };
    let filter = match args.next() {
        None | Some(Value::Empty) => None,
        v => {
            let mask = Grid::read(v, ctx)?;
            if mask.cols != 1 || mask.rows != fields.rows {
                return Err(invalid());
            }
            Some(mask.cells)
        }
    };
    let mut selected = Vec::new();
    for row in start..fields.rows {
        if let Some(mask) = &filter {
            if !mask[row].clone().coerce_bool().map_err(Value::Error)? {
                continue;
            }
        }
        selected.push(row);
    }
    if selected.is_empty() {
        return Err(Value::error(ERR_CALC));
    }
    let agg = Aggregation {
        values,
        function,
        sheet,
        depth,
    };
    let row_groups = groups(&fields, &selected, row_total, row_sort, &agg, ctx)?;
    let col_groups = columns
        .as_ref()
        .map(|g| groups(g, &selected, col_total, col_sort, &agg, ctx))
        .transpose()?;
    let show_headers = pivot || mode >= 2;
    let rows = row_groups.len() + usize::from(show_headers);
    let cols = fields.cols + col_groups.as_ref().map_or(agg.values.cols, Vec::len);
    if rows.saturating_mul(cols) > MAX_SPILL_CELLS {
        return Err(Value::error(ERR_CALC));
    }
    let mut output = lambda::reserve(rows, cols, ctx)?;
    if show_headers {
        output.extend(headers(&fields, mode, "Field"));
    }
    if let (Some(columns), Some(mut groups)) = (columns, col_groups) {
        // Index source rows once. Never rescan the input for every intersection.
        let mut index = vec![0; fields.rows];
        for (i, group) in groups.iter().enumerate() {
            output.extend(group.labels(&columns));
            if group.fields > 0 {
                for &r in &group.members {
                    index[r] = i;
                }
            }
        }
        for mut group in row_groups {
            output.extend(group.labels(&fields));
            let mut buckets = vec![Vec::new(); groups.len()];
            for &r in &group.members {
                buckets[index[r]].push(r);
            }
            for (column, bucket) in groups.iter_mut().zip(&buckets) {
                let value = if column.fields == 0 {
                    group.measure(0, &agg, ctx)?
                } else if group.fields == 0 {
                    column.measure(0, &agg, ctx)?
                } else {
                    agg.calculate(bucket, 0, ctx)?
                };
                output.push(value);
            }
        }
    } else {
        if show_headers {
            output.extend(headers(&agg.values, mode, "Value"));
        }
        for mut group in row_groups {
            output.extend(group.labels(&fields));
            for c in 0..agg.values.cols {
                output.push(group.measure(c, &agg, ctx)?);
            }
        }
    }
    Ok(Value::Array {
        rows,
        cols,
        values: output,
        origin: None,
    })
}
