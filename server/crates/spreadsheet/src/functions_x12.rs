//! X12 worksheet functions, private to the evaluator.
use super::{
    append_within_text_limit, apply_elementwise_unary, flatten_text, format_number,
    materialize_value_to_array, EvalContext, Value, ERR_CALC, ERR_NA, ERR_NAME, ERR_VALUE,
    MAX_SPILL_CELLS, MAX_TEXT_UNITS,
};
use crate::{date::parse_iso_date, ExcelDate};

type Eval<T> = Result<T, Value>;
type Args = std::vec::IntoIter<Value>;

fn invalid() -> Value {
    Value::error(ERR_VALUE)
}

fn next(args: &mut Args) -> Eval<Value> {
    args.next().ok_or_else(invalid)
}

fn optional(args: &mut Args, default: Value) -> Value {
    match args.next() {
        None | Some(Value::Empty) => default,
        Some(v) => v,
    }
}

fn text(value: Value) -> Eval<String> {
    value.coerce_text().map_err(Value::Error)
}

fn number(value: Value) -> Eval<f64> {
    value.coerce_number().map_err(Value::Error)
}

fn flag(value: Value) -> Eval<bool> {
    match number(value)? {
        0.0 => Ok(false),
        1.0 => Ok(true),
        _ => Err(invalid()),
    }
}

fn boolean(value: Value) -> Eval<bool> {
    value.coerce_bool().map_err(Value::Error)
}

#[derive(Default)]
struct Output {
    data: String,
    units: usize,
}

impl Output {
    fn push(&mut self, s: &str) -> Eval<()> {
        if !append_within_text_limit(&mut self.data, &mut self.units, s) {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(super) fn evaluate(name: &str, args: Vec<Value>, ctx: &mut EvalContext<'_>) -> Value {
    let name = name.strip_prefix("_XLFN.").unwrap_or(name);
    match dispatch(name, args.into_iter(), ctx) {
        Ok(Value::Text(s)) => {
            if s.encode_utf16().count() > MAX_TEXT_UNITS || !ctx.charge_text(&s) {
                return invalid();
            }
            Value::Text(s)
        }
        Ok(value) | Err(value) => value,
    }
}

fn dispatch(name: &str, mut args: Args, ctx: &mut EvalContext<'_>) -> Eval<Value> {
    let allowed = match name {
        "T" | "BAHTTEXT" | "VALUE" => 1..=1,
        "ARRAYTOTEXT" | "VALUETOTEXT" | "DOLLAR" => 1..=2,
        "FIXED" | "NUMBERVALUE" => 1..=3,
        "CONCAT" => 1..=253,
        "CONCATENATE" => 1..=255,
        "TEXTJOIN" => 3..=254,
        "TEXTAFTER" | "TEXTBEFORE" | "TEXTSPLIT" => 2..=6,
        "REPLACE" | "REPLACEB" => 4..=4,
        "SUBSTITUTE" => 3..=4,
        "REPT" | "TEXT" => 2..=2,
        _ => return Err(Value::error(ERR_NAME)),
    };
    if !allowed.contains(&args.len()) {
        return Err(invalid());
    }
    let first = next(&mut args)?;
    let result = match name {
        "CONCAT" | "CONCATENATE" => {
            let mut output = Output::default();
            for item in std::iter::once(first).chain(args) {
                let piece = if name == "CONCAT" {
                    flatten_text(item)?
                } else {
                    text(item)?
                };
                output.push(&piece)?;
            }
            output.data
        }
        "TEXTJOIN" => join(first, args, ctx)?,
        "TEXTAFTER" | "TEXTBEFORE" => return extract(text(first)?, args, name == "TEXTAFTER", ctx),
        "TEXTSPLIT" => return split(text(first)?, args, ctx),
        "REPLACE" | "REPLACEB" => replace(text(first)?, args, name == "REPLACEB")?,
        "REPT" => {
            let source = text(first)?;
            let count = number(next(&mut args)?)?;
            if count < 0.0 {
                return Err(invalid());
            }
            let times = count.trunc() as usize;
            if source.is_empty() {
                return Ok(Value::Text(source));
            }
            if source.encode_utf16().count().saturating_mul(times) > MAX_TEXT_UNITS {
                return Err(invalid());
            }
            source.repeat(times)
        }
        "SUBSTITUTE" => substitute(text(first)?, args)?,
        "T" => {
            return Ok(apply_elementwise_unary(first, ctx, |v| {
                match v.dereference() {
                    v @ (Value::Text(_) | Value::Error(_)) => v,
                    _ => Value::Text(String::new()),
                }
            }))
        }
        "ARRAYTOTEXT" | "VALUETOTEXT" => {
            let strict = flag(optional(&mut args, Value::Number(0.0)))?;
            if name == "VALUETOTEXT" {
                return value_text(first, strict, ctx);
            }
            array_text(first, strict, ctx)?
        }
        "NUMBERVALUE" => {
            let source = text(first)?;
            let decimal = separator(args.next())?;
            let group = separator(args.next())?.or(decimal.is_none().then_some(','));
            return parse_decimal(&source, decimal.unwrap_or('.'), group, true).map(Value::Number);
        }
        "VALUE" => return parse_value(first, ctx.workbook.date_1904()).map(Value::Number),
        "BAHTTEXT" => baht(number(first)?)?,
        "FIXED" | "DOLLAR" => {
            let n = number(first)?;
            let places = number(optional(&mut args, Value::Number(2.0)))?.trunc();
            let grouped = !boolean(optional(&mut args, Value::Bool(false)))?;
            let digits = fixed(n.abs(), places, grouped, 1, 0)?;
            match (name, n < 0.0) {
                ("DOLLAR", true) => format!("(${digits})"),
                ("DOLLAR", false) => format!("${digits}"),
                (_, true) => format!("-{digits}"),
                _ => digits,
            }
        }
        "TEXT" => format_text(
            first.scalar().map_err(Value::Error)?,
            &text(next(&mut args)?)?,
            ctx.workbook.date_1904(),
        )?,
        _ => return Err(invalid()),
    };
    Ok(Value::Text(result))
}

// Preserve absent cells without treating an oversized argument as a spill.
fn dense(value: Value, ctx: &mut EvalContext<'_>) -> Eval<(usize, Vec<Value>)> {
    if let Value::RangeRef { origin, .. } = &value {
        let rows = origin.row_end - origin.row_start + 1;
        let cols = origin.column_end - origin.column_start + 1;
        if u64::from(rows) * u64::from(cols) > MAX_SPILL_CELLS as u64 {
            return Err(invalid());
        }
    }
    let (_, cols, values, _) = materialize_value_to_array(value, ctx)?;
    Ok((cols, values))
}

fn write_value(out: &mut Output, value: Value, strict: bool) -> Eval<()> {
    match value.dereference() {
        Value::Error(error) => out.push(&error),
        Value::Text(s) if strict => {
            out.push("\"")?;
            for part in s.split_inclusive('"') {
                out.push(part)?;
                if part.ends_with('"') {
                    out.push("\"")?;
                }
            }
            out.push("\"")
        }
        value => out.push(&text(value)?),
    }
}

fn value_text(value: Value, strict: bool, ctx: &mut EvalContext<'_>) -> Eval<Value> {
    if !super::is_array_like(&value) {
        let mut out = Output::default();
        write_value(&mut out, value, strict)?;
        return Ok(Value::Text(out.data));
    }
    // Strict quoting can double every field on each nested call. Reuse the
    // array and charge each output before retaining it alongside its peers.
    let (rows, cols, mut values, origin) = materialize_value_to_array(value, ctx)?;
    for slot in &mut values {
        let item = std::mem::replace(slot, Value::Empty);
        let mut out = Output::default();
        *slot = match write_value(&mut out, item, strict) {
            Ok(()) if ctx.charge_text(&out.data) => Value::Text(out.data),
            Ok(()) => return Err(invalid()),
            Err(error) => error,
        };
    }
    Ok(Value::Array {
        rows,
        cols,
        values,
        origin,
    })
}

fn array_text(value: Value, strict: bool, ctx: &mut EvalContext<'_>) -> Eval<String> {
    let (cols, values) = dense(value, ctx)?;
    if cols == 0 {
        return Err(Value::error(ERR_CALC));
    }
    let mut out = Output::default();
    if strict {
        out.push("{")?;
    }
    for (i, value) in values.into_iter().enumerate() {
        if i != 0 {
            out.push(if !strict {
                ", "
            } else if i % cols == 0 {
                ";"
            } else {
                ","
            })?;
        }
        write_value(&mut out, value, strict)?;
    }
    if strict {
        out.push("}")?;
    }
    Ok(out.data)
}

fn strings(value: Value, ctx: &mut EvalContext<'_>) -> Eval<Vec<String>> {
    let (_, entries) = dense(value, ctx)?;
    if entries.is_empty() {
        return Err(invalid());
    }
    entries
        .into_iter()
        .map(|entry| {
            let delimiter = text(entry)?;
            if !ctx.charge_text(&delimiter) {
                return Err(invalid());
            }
            Ok(delimiter)
        })
        .collect()
}

fn join(delimiter: Value, mut args: Args, ctx: &mut EvalContext<'_>) -> Eval<String> {
    let delimiters = strings(delimiter, ctx)?;
    let ignore = boolean(next(&mut args)?)?;
    let mut separators = delimiters.iter().cycle();
    let mut seen = false;
    let mut out = Output::default();
    for arg in args {
        let values = match arg {
            Value::RangeRef { items, .. } if ignore => items,
            other => dense(other, ctx)?.1,
        };
        for item in values {
            let piece = text(item)?;
            if ignore && piece.is_empty() {
                continue;
            }
            if seen {
                out.push(separators.next().ok_or_else(invalid)?)?;
            }
            out.push(&piece)?;
            seen = true;
        }
    }
    Ok(out.data)
}

// Match on original scalar boundaries so case conversion cannot shift offsets.
// Charge failed partial matches too, including adversarial delimiter lists.
fn match_size(
    source: &str,
    delimiters: &[String],
    insensitive: bool,
    reverse: bool,
    ctx: &mut EvalContext<'_>,
) -> Eval<Option<usize>> {
    'candidate: for delimiter in delimiters {
        let mut input = source.chars();
        let mut pattern = delimiter.chars();
        let mut bytes = 0;
        while let Some(want) = if reverse {
            pattern.next_back()
        } else {
            pattern.next()
        } {
            if !ctx.charge(1) {
                return Err(invalid());
            }
            let Some(got) = (if reverse {
                input.next_back()
            } else {
                input.next()
            }) else {
                continue 'candidate;
            };
            if got != want && !(insensitive && got.to_uppercase().eq(want.to_uppercase())) {
                continue 'candidate;
            }
            bytes += got.len_utf8();
        }
        return Ok(Some(bytes));
    }
    Ok(None)
}

fn extract(source: String, mut args: Args, after: bool, ctx: &mut EvalContext<'_>) -> Eval<Value> {
    let delimiters = strings(next(&mut args)?, ctx)?;
    let instance = number(optional(&mut args, Value::Number(1.0)))?.trunc();
    let insensitive = flag(optional(&mut args, Value::Number(0.0)))?;
    let match_end = flag(optional(&mut args, Value::Number(0.0)))?;
    let reverse = instance < 0.0;
    let mut remaining = instance.abs() as usize;
    if remaining == 0 || remaining > source.chars().count().max(1) {
        return Err(invalid());
    }
    let mut cursor = if reverse { source.len() } else { 0 };
    loop {
        let rest = if reverse {
            &source[..cursor]
        } else {
            &source[cursor..]
        };
        if let Some(size) = match_size(rest, &delimiters, insensitive, reverse, ctx)? {
            let (start, end) = if reverse {
                (cursor - size, cursor)
            } else {
                (cursor, cursor + size)
            };
            remaining -= 1;
            if remaining == 0 || size == 0 {
                return Ok(Value::Text(
                    if after {
                        &source[end..]
                    } else {
                        &source[..start]
                    }
                    .into(),
                ));
            }
            cursor = if reverse { start } else { end };
        } else if rest.is_empty() {
            if match_end && remaining == 1 {
                return Ok(Value::Text(if after == reverse {
                    source
                } else {
                    String::new()
                }));
            }
            return Ok(optional(&mut args, Value::error(ERR_NA)));
        } else if reverse {
            cursor -= rest.chars().next_back().ok_or_else(invalid)?.len_utf8();
        } else {
            cursor += rest.chars().next().ok_or_else(invalid)?.len_utf8();
        }
    }
}

fn split_delimiters(value: Value, ctx: &mut EvalContext<'_>) -> Eval<Vec<String>> {
    if matches!(value, Value::Empty) {
        return Ok(Vec::new());
    }
    let list = strings(value, ctx)?;
    if list.iter().any(String::is_empty) {
        return Err(invalid());
    }
    Ok(list)
}

fn split(source: String, mut args: Args, ctx: &mut EvalContext<'_>) -> Eval<Value> {
    let columns = split_delimiters(next(&mut args)?, ctx)?;
    let rows = split_delimiters(optional(&mut args, Value::Empty), ctx)?;
    if columns.is_empty() && rows.is_empty() {
        return Err(invalid());
    }
    let ignore = boolean(optional(&mut args, Value::Bool(false)))?;
    let insensitive = flag(optional(&mut args, Value::Number(0.0)))?;
    let pad = optional(&mut args, Value::error(ERR_NA)).dereference();
    if matches!(
        pad,
        Value::Range(_) | Value::RangeRef { .. } | Value::Array { .. }
    ) {
        return Err(invalid());
    }

    // Each nonempty delimiter consumes at least one source unit. Borrow at
    // most MAX_TEXT_UNITS + 1 slices until we know the full padded shape.
    let mut fields = Vec::new();
    let mut widths = Vec::new();
    let mut start = 0;
    let mut cursor = 0;
    let mut width = 0usize;
    while cursor < source.len() {
        let rest = &source[cursor..];
        let found = match match_size(rest, &rows, insensitive, false, ctx)? {
            Some(size) => Some((size, true)),
            None => match_size(rest, &columns, insensitive, false, ctx)?.map(|size| (size, false)),
        };
        if let Some((size, row)) = found {
            if !ignore || start < cursor {
                fields.push(&source[start..cursor]);
                width += 1;
            }
            if row && width > 0 {
                widths.push(width);
                width = 0;
            }
            cursor += size;
            start = cursor;
        } else {
            cursor += rest.chars().next().ok_or_else(invalid)?.len_utf8();
        }
    }
    if !ignore || start < source.len() {
        fields.push(&source[start..]);
        width += 1;
    }
    if width > 0 {
        widths.push(width);
    }
    let cols = widths
        .iter()
        .copied()
        .max()
        .ok_or_else(|| Value::error(ERR_CALC))?;
    let rows = widths.len();
    let cells = rows.saturating_mul(cols);
    let pad_bytes = match &pad {
        Value::Text(s) | Value::Error(s) => s.len(),
        _ => 0,
    };
    let bytes = cells.saturating_sub(fields.len()).saturating_mul(pad_bytes);
    if cells > MAX_SPILL_CELLS
        || bytes > 1_048_576
        || !ctx.charge(cells + bytes + source.len())
        || !ctx.charge_range_elements(cells)
    {
        return Err(invalid());
    }
    let mut values = Vec::with_capacity(cells);
    let mut fields = fields.into_iter();
    for width in widths {
        values.extend(fields.by_ref().take(width).map(|s| Value::Text(s.into())));
        if width < cols {
            values.resize_with(values.len() + (cols - width), || pad.clone());
        }
    }
    Ok(Value::Array {
        rows,
        cols,
        values,
        origin: None,
    })
}

fn replace(source: String, mut args: Args, dbcs: bool) -> Eval<String> {
    let start = number(next(&mut args)?)?.trunc();
    let count = number(next(&mut args)?)?;
    let new = text(next(&mut args)?)?;
    if start < 1.0 || count < 0.0 {
        return Err(invalid());
    }
    let start = start as usize - 1;
    let end = start.saturating_add(count as usize);
    let mut pos = 0;
    let mut inserted = false;
    let mut out = Output::default();
    for (i, c) in source.char_indices() {
        let wide = dbcs && !c.is_ascii() && !matches!(c, '\u{ff61}'..='\u{ff9f}');
        let limit = pos + if wide { 2 } else { 1 };
        if limit <= start {
            out.push(&source[i..i + c.len_utf8()])?;
        } else {
            if !inserted {
                // A surviving half of a double-byte character becomes a space.
                if pos < start {
                    out.push(" ")?;
                }
                out.push(&new)?;
                inserted = true;
            }
            if pos >= end {
                out.push(&source[i..i + c.len_utf8()])?;
            } else if end < limit {
                out.push(" ")?;
            }
        }
        pos = limit;
    }
    if !inserted {
        out.push(&new)?;
    }
    Ok(out.data)
}

fn substitute(source: String, mut args: Args) -> Eval<String> {
    let old = text(next(&mut args)?)?;
    let new = text(next(&mut args)?)?;
    let instance = match args.next() {
        Some(v) if v != Value::Empty => {
            let n = number(v)?.trunc();
            if n < 1.0 {
                return Err(invalid());
            }
            Some(n as usize)
        }
        _ => None,
    };
    if old.is_empty() {
        return Ok(source);
    }
    let mut start = 0;
    let mut out = Output::default();
    for (index, (offset, _)) in source.match_indices(&old).enumerate() {
        if instance.is_none_or(|n| n == index + 1) {
            out.push(&source[start..offset])?;
            out.push(&new)?;
            start = offset + old.len();
            if instance.is_some() {
                break;
            }
        }
    }
    out.push(&source[start..])?;
    Ok(out.data)
}

fn separator(arg: Option<Value>) -> Eval<Option<char>> {
    let value = match arg {
        None | Some(Value::Empty) => return Ok(None),
        Some(value) => value,
    };
    text(value)?
        .chars()
        .next()
        .filter(|c| !c.is_ascii_digit() && !matches!(c, '+' | '-' | '%' | 'E' | 'e'))
        .map(Some)
        .ok_or_else(invalid)
}

fn parse_decimal(source: &str, decimal: char, group: Option<char>, localized: bool) -> Eval<f64> {
    if Some(decimal) == group {
        return Err(invalid());
    }
    let ignored_space = |c: char| c.is_whitespace() && c != decimal && Some(c) != group;
    let source = source.trim_matches(ignored_space);
    if source.is_empty() && localized {
        return Ok(0.0);
    }
    let mut normalized = String::new();
    let mut point = false;
    let mut exponent = false;
    let mut percent = 0;
    for c in source.chars() {
        if localized && ignored_space(c) {
            continue;
        }
        if c == '%' && (localized || percent == 0) {
            percent += 1;
        } else if percent > 0 {
            return Err(invalid());
        } else if c == decimal && !point && !exponent {
            normalized.push('.');
            point = true;
        } else if Some(c) == group && !point && !exponent {
            continue;
        } else if matches!(c, 'e' | 'E' | '+' | '-' | '0'..='9') {
            exponent |= matches!(c, 'e' | 'E');
            normalized.push(c);
        } else {
            return Err(invalid());
        }
    }
    let mut n = normalized.parse::<f64>().map_err(|_| invalid())?;
    if !n.is_finite() {
        return Err(invalid());
    }
    for _ in 0..percent {
        n /= 100.0;
    }
    Ok(n)
}

fn parse_value(value: Value, date1904: bool) -> Eval<f64> {
    match value.scalar().map_err(Value::Error)? {
        Value::Text(s) => parse_value_text(&s, date1904),
        Value::Bool(_) => Err(invalid()),
        other => number(other),
    }
}

fn date_component<T: std::str::FromStr>(field: &str) -> Option<T> {
    if !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse().ok()
}

fn parse_value_text(source: &str, date1904: bool) -> Eval<f64> {
    let s = source.trim();
    if s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        if !date1904 && s == "1900-02-29" {
            return Ok(60.0);
        }
        if s.len() != 10 {
            return Err(invalid());
        }
        return parse_iso_date(s)
            .map(|date| date.in_system(date1904).serial())
            .filter(|&serial| serial >= 0.0)
            .ok_or_else(invalid);
    }
    if s.contains(':') {
        let mut parts = s.split(':');
        let mut field = |default: Option<&str>| -> Eval<u32> {
            parts
                .next()
                .or(default)
                .and_then(date_component)
                .ok_or_else(invalid)
        };
        let h = field(None)?;
        let m = field(None)?;
        let sec = field(Some("0"))?;
        if h > 23 || m > 59 || sec > 59 || parts.next().is_some() {
            return Err(invalid());
        }
        return Ok(f64::from(h * 3600 + m * 60 + sec) / 86400.0);
    }
    let negative = s.strip_prefix('(').and_then(|p| p.strip_suffix(')'));
    let s = negative.unwrap_or(s).trim();
    let sign = s.strip_prefix('-');
    let s = sign.unwrap_or(s);
    let s = s.strip_prefix('$').unwrap_or(s).trim();
    if (sign.is_some() || negative.is_some()) && s.starts_with(['+', '-'])
        || sign.is_some() && negative.is_some()
    {
        return Err(invalid());
    }
    if s.contains(',') {
        let whole = s.split(['.', 'e', 'E', '%']).next().ok_or_else(invalid)?;
        for (i, group) in whole.trim_start_matches(['+', '-']).split(',').enumerate() {
            if !group.bytes().all(|b| b.is_ascii_digit())
                || !(if i == 0 { 1..=3 } else { 3..=3 }).contains(&group.len())
            {
                return Err(invalid());
            }
        }
    }
    let n = parse_decimal(s, '.', Some(','), false)?;
    Ok(if negative.is_some() || sign.is_some() {
        -n
    } else {
        n
    })
}

// Round the shortest decimal magnitude, avoiding binary half-cent artifacts.
// Shift decimal digits for percentages and scaling commas without f64 arithmetic.
fn fixed(n: f64, places: f64, grouped: bool, minimum: usize, scale: i32) -> Eval<String> {
    if !(-308.0..=308.0).contains(&places) {
        return Err(invalid());
    }
    let places = places as i32;
    let raw = n.to_string();
    let point = raw.find('.').unwrap_or(raw.len()) as i32 + scale;
    let keep = point + places;
    let mut digits: Vec<u8> = raw.bytes().filter(u8::is_ascii_digit).collect();
    let length = keep.max(0) as usize;
    let round_up = keep >= 0 && digits.get(length).is_some_and(|&b| b >= b'5');
    digits.resize(length, b'0');
    if round_up {
        let mut carry = true;
        for b in digits.iter_mut().rev() {
            if *b < b'9' {
                *b += 1;
                carry = false;
                break;
            }
            *b = b'0';
        }
        if carry {
            digits.insert(0, b'1');
        }
    }
    let decimals = places.max(0) as usize;
    if places < 0 {
        digits.resize(digits.len() + (-places) as usize, b'0');
    }
    let split = digits.len().saturating_sub(decimals);
    let (whole, fraction) = digits.split_at(split);
    let first = whole.iter().position(|b| *b != b'0').unwrap_or(whole.len());
    let whole = &whole[first..];
    let width = minimum.max(whole.len());
    let mut result = String::new();
    for (i, b) in std::iter::repeat_n(b'0', width - whole.len())
        .chain(whole.iter().copied())
        .enumerate()
    {
        if grouped && i > 0 && (width - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(char::from(b));
    }
    if decimals > 0 {
        result.push('.');
        result.extend(std::iter::repeat_n('0', decimals - fraction.len()));
        result.extend(fraction.iter().copied().map(char::from));
    }
    Ok(result)
}

fn baht(n: f64) -> Eval<String> {
    if n.abs() >= 1_000_000_000_000.0 {
        return Err(invalid());
    }
    let cents = fixed(n.abs(), 2.0, false, 1, 0)?
        .replace('.', "")
        .parse::<u64>()
        .map_err(|_| invalid())?;
    if cents >= 100_000_000_000_000 {
        return Err(invalid());
    }
    let mut out = String::new();
    if n < 0.0 && cents != 0 {
        out.push_str("ลบ");
    }
    if cents == 0 {
        out.push_str("ศูนย์");
    }
    if cents >= 100 || cents == 0 {
        let whole = cents / 100;
        if whole >= 1_000_000 {
            thai_group(&mut out, whole / 1_000_000, false);
            out.push_str("ล้าน");
        }
        thai_group(&mut out, whole % 1_000_000, whole >= 1_000_000);
        out.push_str("บาท");
    }
    if cents.is_multiple_of(100) {
        out.push_str("ถ้วน");
    } else {
        thai_group(&mut out, cents % 100, false);
        out.push_str("สตางค์");
    }
    Ok(out)
}

fn thai_group(out: &mut String, n: u64, millions: bool) {
    const DIGITS: [&str; 10] = [
        "",
        "หนึ่ง",
        "สอง",
        "สาม",
        "สี่",
        "ห้า",
        "หก",
        "เจ็ด",
        "แปด",
        "เก้า",
    ];
    for (place, unit) in [
        (100_000, "แสน"),
        (10_000, "หมื่น"),
        (1000, "พัน"),
        (100, "ร้อย"),
        (10, "สิบ"),
        (1, ""),
    ] {
        let digit = (n / place % 10) as usize;
        if digit != 0 {
            out.push_str(match (place, digit) {
                (10, 1) => "",
                (10, 2) => "ยี่",
                (1, 1) if n > 1 || millions => "เอ็ด",
                _ => DIGITS[digit],
            });
            out.push_str(unit);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Token {
    Literal(char),
    Code(char),
}

fn sections(pattern: &str) -> Eval<Vec<Vec<Token>>> {
    if pattern.encode_utf16().count() > 255 {
        return Err(invalid());
    }
    let mut sections = Vec::new();
    let mut current = Vec::new();
    let mut quoted = false;
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            _ if quoted => current.push(Token::Literal(c)),
            '\\' => current.push(Token::Literal(chars.next().ok_or_else(invalid)?)),
            ';' => sections.push(std::mem::take(&mut current)),
            '[' | ']' => return Err(invalid()),
            _ if sections.len() == 3 => current.push(Token::Code(c)),
            _ => current.push(Token::Code(c.to_ascii_lowercase())),
        }
    }
    if quoted || sections.len() > 3 {
        return Err(invalid());
    }
    sections.push(current);
    Ok(sections)
}

fn format_text(value: Value, pattern: &str, date1904: bool) -> Eval<String> {
    if pattern.eq_ignore_ascii_case("general") {
        return text(value);
    }
    let parts = sections(pattern)?;
    let n = match value {
        Value::Text(s) => {
            if let Ok(n) = parse_value_text(&s, date1904) {
                n
            } else {
                let tokens = parts.get(3).or_else(|| parts.first()).ok_or_else(invalid)?;
                if parts.len() < 4 && !tokens.contains(&Token::Code('@')) {
                    return Ok(s);
                }
                let mut out = Output::default();
                for &token in tokens {
                    match token {
                        Token::Code('@') => out.push(&s)?,
                        Token::Code(c) | Token::Literal(c) => {
                            out.push(c.encode_utf8(&mut [0; 4]))?
                        }
                    }
                }
                return Ok(out.data);
            }
        }
        Value::Bool(b) => return text(Value::Bool(b)),
        other => number(other)?,
    };
    let index = if n < 0.0 && parts.len() >= 2 {
        1
    } else if n == 0.0 && parts.len() >= 3 {
        2
    } else {
        0
    };
    let tokens = parts.get(index).ok_or_else(invalid)?;
    if tokens
        .iter()
        .any(|t| matches!(t, Token::Code('y' | 'm' | 'd' | 'h' | 's')))
    {
        return date_text(n, tokens, date1904);
    }
    let mut result = Output::default();
    let mut mask = String::new();
    let mut position = None;
    let mut scale = 0;
    for &token in tokens {
        match token {
            Token::Code(c @ ('0' | '#' | '.' | ',')) => {
                if *position.get_or_insert(result.data.len()) != result.data.len() {
                    return Err(invalid());
                }
                mask.push(c);
            }
            Token::Code('%') => {
                scale += 2;
                result.push("%")?;
            }
            Token::Code('@') => result.push(&format_number(n))?,
            Token::Code(c) if c.is_ascii_alphabetic() || "*?_".contains(c) => return Err(invalid()),
            Token::Code(c) | Token::Literal(c) => result.push(c.encode_utf8(&mut [0; 4]))?,
        }
    }
    if let Some(at) = position {
        let (whole, fraction) = mask.split_once('.').unwrap_or((&mask, ""));
        // A comma after the last digit placeholder scales by 1,000. Commas
        // between integer placeholders still request thousands grouping.
        let whole = whole.trim_end_matches(',');
        let fraction = fraction.trim_end_matches(',');
        let commas = mask.matches(',').count() - whole.matches(',').count();
        scale -= 3 * commas as i32;
        if fraction.contains(['.', ',']) || !mask.contains(['#', '0']) {
            return Err(invalid());
        }
        let minimum = whole.matches('0').count();
        let mut digits = fixed(
            n.abs(),
            fraction.len() as f64,
            whole.contains(','),
            minimum,
            scale,
        )?;
        for _ in fraction.chars().rev().take_while(|&c| c == '#') {
            if !digits.ends_with('0') {
                break;
            }
            digits.pop();
        }
        if digits.ends_with('.') && !fraction.is_empty() {
            digits.pop();
        }
        result.data.insert_str(at, &digits);
        if n < 0.0 && index == 0 {
            result.data.insert(0, '-');
        }
    }
    Ok(result.data)
}

fn date_text(n: f64, mut tokens: &[Token], date1904: bool) -> Eval<String> {
    use Token::Code;
    const MERIDIEM: [Token; 5] = [Code('a'), Code('m'), Code('/'), Code('p'), Code('m')];
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    const DAYS: [&str; 7] = [
        "Saturday",
        "Sunday",
        "Monday",
        "Tuesday",
        "Wednesday",
        "Thursday",
        "Friday",
    ];
    if !(0.0..2_958_466.0).contains(&n) {
        return Err(invalid());
    }
    let rounded = (n.fract() * 86_400.0).round() as u32;
    // Round in the workbook epoch, then use the 1900 sequence for weekdays
    // and the two day numbers that have no Gregorian representation.
    let day = n.floor() + f64::from(rounded / 86_400);
    let date = ExcelDate::from_workbook_serial(day, date1904)
        .map_err(|_| invalid())?
        .in_system(false);
    let serial = date.serial() as usize;
    let (year, month, day) = match serial {
        0 => (1900, 1, 0),
        60 => (1900, 2, 29),
        _ => date.to_ymd().ok_or_else(invalid)?,
    };
    let seconds = rounded % 86_400;
    let hour = seconds / 3600;
    let twelve = tokens.windows(5).any(|w| w == MERIDIEM);
    let mut result = String::new();
    let mut last = None;
    while let Some(&token) = tokens.first() {
        if let Some(rest) = tokens.strip_prefix(&MERIDIEM) {
            result.push_str(if hour < 12 { "AM" } else { "PM" });
            tokens = rest;
            continue;
        }
        let c = match token {
            Token::Literal(c) => {
                result.push(c);
                tokens = &tokens[1..];
                continue;
            }
            Code(c) => c,
        };
        let width = tokens.iter().take_while(|&&t| t == token).count();
        tokens = &tokens[width..];
        let minutes = last == Some('h')
            || tokens
                .iter()
                .find(|t| matches!(t,Code(k) if k.is_ascii_alphabetic()))
                == Some(&Code('s'));
        let field = match (c, width) {
            ('y', 1 | 2) => format!("{:02}", year % 100),
            ('y', 3 | 4) => format!("{year:04}"),
            ('m', 1 | 2) if minutes => format!("{:0width$}", seconds / 60 % 60),
            ('m', 1 | 2) => format!("{month:0width$}"),
            ('d', 1 | 2) => format!("{day:0width$}"),
            ('d' | 'm', 3 | 4) => {
                let name = if c == 'm' {
                    MONTHS[month as usize - 1]
                } else {
                    DAYS[serial % 7]
                };
                if width == 3 {
                    name[..3].to_owned()
                } else {
                    name.to_owned()
                }
            }
            ('h', 1 | 2) => {
                let h = if twelve { (hour + 11) % 12 + 1 } else { hour };
                format!("{h:0width$}")
            }
            ('s', 1 | 2) => format!("{:0width$}", seconds % 60),
            _ if !c.is_ascii_alphanumeric() && !"*?#_".contains(c) => {
                result.extend(std::iter::repeat_n(c, width));
                continue;
            }
            _ => return Err(invalid()),
        };
        last = Some(c);
        result.push_str(&field);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use crate::CellValue::{Error, Number, Text};
    use crate::{CellAddr, CellValue, DateSystem, Result, Workbook};

    fn check(system: DateSystem, cases: &[(&str, CellValue)]) -> Result<()> {
        let mut book = Workbook::with_date_system(system);
        let addr = CellAddr::from_a1("A1")?;
        for (formula, expected) in cases {
            book.set_formula(0, addr, formula)?;
            assert_eq!(
                &book.evaluate_cell(0, addr)?,
                expected,
                "{system:?} {formula}"
            );
        }
        Ok(())
    }

    #[test]
    fn text_uses_the_workbook_calendar_after_rounding() -> Result<()> {
        check(
            DateSystem::Excel1900,
            &[
                (r#"TEXT(0,"yyyy-mm-dd")"#, Text("1900-01-00".into())),
                (r#"TEXT(60,"yyyy-mm-dd")"#, Text("1900-02-29".into())),
            ],
        )?;
        check(
            DateSystem::Excel1904,
            &[
                (r#"TEXT(0,"ddd yyyy-mm-dd")"#, Text("Fri 1904-01-01".into())),
                (r#"TEXT(59,"yyyy-mm-dd")"#, Text("1904-02-29".into())),
                (r#"TEXT(60,"yyyy-mm-dd")"#, Text("1904-03-01".into())),
                (
                    r#"TEXT(59.999999,"dddd yyyy-mm-dd hh:mm:ss")"#,
                    Text("Tuesday 1904-03-01 00:00:00".into()),
                ),
                (r#"TEXT(2957003,"yyyy-mm-dd")"#, Text("9999-12-31".into())),
                (r#"TEXT(2957003.999999,"yyyy")"#, Error("#VALUE!".into())),
            ],
        )
    }

    #[test]
    fn value_and_text_coerce_iso_dates_in_the_workbook_epoch() -> Result<()> {
        check(
            DateSystem::Excel1900,
            &[
                (r#"VALUE("1900-02-29")"#, Number(60.0)),
                (r#"VALUE("1904-01-01")"#, Number(1462.0)),
            ],
        )?;
        check(
            DateSystem::Excel1904,
            &[
                (r#"VALUE("1904-01-01")"#, Number(0.0)),
                (r#"DATEVALUE("1904-01-01")"#, Number(0.0)),
                (r#"VALUE("1904-02-29")"#, Number(59.0)),
                (r#"TEXT("1904-03-01","0")"#, Text("60".into())),
                (r#"VALUE("1900-02-29")"#, Error("#VALUE!".into())),
                (r#"VALUE("1903-12-31")"#, Error("#VALUE!".into())),
                (r#"VALUE("12:00")"#, Number(0.5)),
            ],
        )
    }
}
