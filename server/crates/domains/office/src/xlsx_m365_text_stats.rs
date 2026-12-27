//! X31 Stage A (#1140). In-memory reference results for decoded worksheet arguments.
//! Text and spill cells borrow the fixture. No workbook, formula parser or host locale.
#![forbid(unsafe_code)]

use std::str::Chars;

pub const MAX_TEXT_UNITS: usize = 32_767;
pub const MAX_COLUMNS: usize = 16_384;
pub const MAX_CELLS: usize = 65_536;
const MAX_PAD_BYTES: usize = 1 << 20;
const MAX_COMPARISONS: usize = 1 << 20;

const VALUE: &str = "#VALUE!";
const DIV_ZERO: &str = "#DIV/0!";
const NA: &str = "#N/A";
const CALC: &str = "#CALC!";

/// Function failures are Excel literals. An error *inside* an array remains a cell.
pub type Eval<T> = Result<T, &'static str>;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Value<'a> {
    Blank,
    Text(&'a str),
    Number(f64),
    Boolean(bool),
    Error(&'static str),
}

fn units(text: &str) -> Eval<usize> {
    let count = text.encode_utf16().take(MAX_TEXT_UNITS + 1).count();
    if count > MAX_TEXT_UNITS {
        return Err(VALUE);
    }
    Ok(count)
}

fn checked_bytes(value: Value<'_>) -> Eval<usize> {
    match value {
        Value::Text(s) => units(s).map(|_| s.len()),
        Value::Error(code) => units(code).map(|_| code.len()),
        Value::Number(n) if !n.is_finite() => Err(VALUE),
        _ => Ok(0),
    }
}

fn flag(mode: i32) -> Eval<bool> {
    match mode {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(VALUE),
    }
}

/// Keep offsets in the original UTF-8 source, including when uppercase changes
/// byte length. The comparison budget also covers unsuccessful partial matches.
struct Scanner<'a> {
    rest: Chars<'a>,
    len: usize,
    columns: &'a [&'a str],
    rows: &'a [&'a str],
    reverse: bool,
    insensitive: bool,
    budget: usize,
}

struct Hit {
    start: usize,
    end: usize,
    row: bool,
}

fn step(chars: &mut Chars<'_>, reverse: bool) -> Option<char> {
    if reverse {
        chars.next_back()
    } else {
        chars.next()
    }
}

impl<'a> Scanner<'a> {
    fn new(
        text: &'a str,
        columns: &'a [&'a str],
        rows: &'a [&'a str],
        mode: i32,
        reverse: bool,
        allow_empty: bool,
    ) -> Eval<Self> {
        units(text)?;
        if columns.is_empty() && rows.is_empty() {
            return Err(VALUE);
        }
        let mut remaining = MAX_TEXT_UNITS;
        for delimiter in rows.iter().chain(columns) {
            if !allow_empty && delimiter.is_empty() {
                return Err(VALUE);
            }
            remaining = remaining
                .checked_sub(units(delimiter)?.max(1))
                .ok_or(VALUE)?;
        }
        Ok(Self {
            rest: text.chars(),
            len: text.len(),
            columns,
            rows,
            reverse,
            insensitive: flag(mode)?,
            budget: MAX_COMPARISONS,
        })
    }

    fn position(&self) -> usize {
        if self.reverse {
            self.rest.as_str().len()
        } else {
            self.len - self.rest.as_str().len()
        }
    }

    fn find(&mut self) -> Eval<Option<Hit>> {
        loop {
            // The first matching row delimiter wins over any column delimiter.
            for (row, patterns) in [(true, self.rows), (false, self.columns)] {
                'candidate: for pattern in patterns {
                    let mut input = self.rest.clone();
                    let mut wanted = pattern.chars();
                    while let Some(want) = step(&mut wanted, self.reverse) {
                        self.budget = self.budget.checked_sub(1).ok_or(VALUE)?;
                        let Some(got) = step(&mut input, self.reverse) else {
                            continue 'candidate;
                        };
                        if got != want
                            && !(self.insensitive && got.to_uppercase().eq(want.to_uppercase()))
                        {
                            continue 'candidate;
                        }
                    }
                    let from = self.position();
                    self.rest = input;
                    let to = self.position();
                    return Ok(Some(Hit {
                        start: from.min(to),
                        end: from.max(to),
                        row,
                    }));
                }
            }
            if step(&mut self.rest, self.reverse).is_none() {
                return Ok(None);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SplitOptions<'a> {
    pub ignore_empty: bool,
    /// 0 for literal matching, 1 for case-insensitive matching.
    pub match_mode: i32,
    /// Omission pads short rows with an error cell, #N/A.
    pub pad_with: Option<Value<'a>>,
}

/// TEXTSPLIT. An empty delimiter list omits that axis. The source limit
/// bounds the unpadded fields to 32,768, even for one-character separators.
pub fn textsplit<'a>(
    text: &'a str,
    columns: &[&str],
    rows: &[&str],
    options: SplitOptions<'a>,
) -> Eval<Vec<Vec<Value<'a>>>> {
    let mut scanner = Scanner::new(text, columns, rows, options.match_mode, false, false)?;
    let pad = options.pad_with.unwrap_or(Value::Error(NA));
    let pad_bytes = checked_bytes(pad)?;
    let mut result = Vec::new();
    let mut row = Vec::new();
    let mut start = 0;
    let mut fields = 0;
    let mut width = 0;
    loop {
        let hit = scanner.find()?;
        let end = hit.as_ref().map_or(text.len(), |h| h.start);
        let field = text.get(start..end).ok_or(VALUE)?;
        if !options.ignore_empty || !field.is_empty() {
            if row.len() >= MAX_COLUMNS {
                return Err(VALUE);
            }
            row.push(Value::Text(field));
            fields += 1;
        }
        if hit.as_ref().is_none_or(|h| h.row) && !row.is_empty() {
            width = width.max(row.len());
            if (result.len() + 1) * width > MAX_CELLS {
                return Err(VALUE);
            }
            result.push(std::mem::take(&mut row));
        }
        let Some(hit) = hit else { break };
        start = hit.end;
    }
    if result.is_empty() {
        return Err(CALC);
    }
    let padding = result.len() * width - fields;
    if padding.saturating_mul(pad_bytes) > MAX_PAD_BYTES {
        return Err(VALUE);
    }
    for row in &mut result {
        row.resize(width, pad);
    }
    Ok(result)
}

#[derive(Clone, Copy, Debug)]
pub struct ExtractOptions<'a> {
    /// One-based occurrence. Negative values count from the right.
    pub instance: i32,
    pub match_mode: i32,
    pub match_end: bool,
    pub if_not_found: Option<Value<'a>>,
}

impl Default for ExtractOptions<'_> {
    fn default() -> Self {
        Self {
            instance: 1,
            match_mode: 0,
            match_end: false,
            if_not_found: None,
        }
    }
}

pub fn textbefore<'a>(
    text: &'a str,
    delimiters: &[&str],
    options: ExtractOptions<'a>,
) -> Eval<Value<'a>> {
    extract(text, delimiters, options, false)
}

pub fn textafter<'a>(
    text: &'a str,
    delimiters: &[&str],
    options: ExtractOptions<'a>,
) -> Eval<Value<'a>> {
    extract(text, delimiters, options, true)
}

fn extract<'a>(
    text: &'a str,
    delimiters: &[&str],
    options: ExtractOptions<'a>,
    after: bool,
) -> Eval<Value<'a>> {
    let reverse = options.instance < 0;
    let mut scanner = Scanner::new(text, delimiters, &[], options.match_mode, reverse, true)?;
    let count = options.instance.unsigned_abs() as usize;
    if count == 0 || count > text.chars().count().max(1) {
        return Err(VALUE);
    }
    for occurrence in 1..=count {
        let Some(hit) = scanner.find()? else {
            if options.match_end && occurrence == count {
                return Ok(Value::Text(if after == reverse { text } else { "" }));
            }
            let fallback = options.if_not_found.ok_or(NA)?;
            checked_bytes(fallback)?;
            return match fallback {
                Value::Error(code) => Err(code),
                _ => Ok(fallback),
            };
        };
        if occurrence == count || hit.start == hit.end {
            let part = if after {
                text.get(hit.end..)
            } else {
                text.get(..hit.start)
            };
            return part.map(Value::Text).ok_or(VALUE);
        }
    }
    Err(NA)
}

/// One cell's UTF-16 budget, shared across separators, quotes and data.
#[derive(Default)]
struct Output {
    text: String,
    units: usize,
}

impl Output {
    fn push(&mut self, s: &str) -> Eval<()> {
        self.units += units(s)?;
        if self.units > MAX_TEXT_UNITS {
            return Err(VALUE);
        }
        self.text.push_str(s);
        Ok(())
    }

    fn write(&mut self, value: Value<'_>, strict: bool) -> Eval<()> {
        match value {
            Value::Blank => Ok(()),
            Value::Boolean(b) => self.push(if b { "TRUE" } else { "FALSE" }),
            Value::Number(n) if !n.is_finite() => Err(VALUE),
            Value::Number(0.0) => self.push("0"),
            Value::Number(n) => self.push(&n.to_string()),
            Value::Error(code) => self.push(code),
            Value::Text(s) if strict => {
                // Bound the search for the first quote even on an oversized fixture.
                units(s)?;
                self.push("\"")?;
                for part in s.split_inclusive('"') {
                    self.push(part)?;
                    if part.ends_with('"') {
                        self.push("\"")?;
                    }
                }
                self.push("\"")
            }
            Value::Text(s) => self.push(s),
        }
    }
}

/// VALUETOTEXT for one element. Format 0 is concise and 1 is strict.
pub fn valuetotext(value: Value<'_>, format: i32) -> Eval<String> {
    let mut out = Output::default();
    out.write(value, flag(format)?)?;
    Ok(out.text)
}

/// ARRAYTOTEXT takes a rectangular range, including a TEXTSPLIT result.
pub fn arraytotext(rows: &[Vec<Value<'_>>], format: i32) -> Eval<String> {
    let strict = flag(format)?;
    let width = rows.first().ok_or(CALC)?.len();
    if width > MAX_COLUMNS
        || rows.len().saturating_mul(width.max(1)) > MAX_CELLS
        || rows.iter().any(|row| row.len() != width)
    {
        return Err(VALUE);
    }
    if width == 0 {
        return Err(CALC);
    }
    let mut out = Output::default();
    if strict {
        out.push("{")?;
    }
    for (i, row) in rows.iter().enumerate() {
        if i != 0 {
            out.push(if strict { ";" } else { ", " })?;
        }
        for (j, &value) in row.iter().enumerate() {
            if j != 0 {
                out.push(if strict { "," } else { ", " })?;
            }
            out.write(value, strict)?;
        }
    }
    if strict {
        out.push("}")?;
    }
    Ok(out.text)
}

/// STDEV.S over numeric observations, with the sample divisor n - 1.
pub fn stdev_s(values: &[f64]) -> Eval<f64> {
    deviation(values, true)
}

/// STDEV.P over numeric observations, with the population divisor n.
pub fn stdev_p(values: &[f64]) -> Eval<f64> {
    deviation(values, false)
}

fn deviation(values: &[f64], sample: bool) -> Eval<f64> {
    let mut min = f64::INFINITY;
    let mut max = f64::NEG_INFINITY;
    for &x in values {
        if !x.is_finite() {
            return Err(VALUE);
        }
        min = min.min(x);
        max = max.max(x);
    }
    if values.len() <= usize::from(sample) {
        return Err(DIV_ZERO);
    }
    if min == max {
        return Ok(0.0);
    }
    // Center before scaling to preserve small differences at large offsets.
    // Welford on [-1, 1] avoids squaring a very large or tiny raw difference.
    let center = min.midpoint(max);
    let scale = (max - center).max(center - min);
    let mut mean = 0.0;
    let mut m2 = 0.0;
    for (i, &x) in values.iter().enumerate() {
        let normalized = (x - center) / scale;
        let delta = normalized - mean;
        mean += delta / (i + 1) as f64;
        m2 += delta * (normalized - mean);
    }
    let divisor = values.len() - usize::from(sample);
    let result = (m2 / divisor as f64).sqrt() * scale;
    if result.is_finite() {
        Ok(result)
    } else {
        Err(VALUE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Value::{Blank, Boolean, Error, Number, Text};

    #[test]
    fn split_distinguishes_missing_cells_from_empty_text_and_literal_errors() {
        let grid = textsplit("a,,b;#N/A;", &[","], &[";"], SplitOptions::default());
        assert_eq!(
            grid,
            Ok(vec![
                vec![Text("a"), Text(""), Text("b")],
                vec![Text("#N/A"), Error("#N/A"), Error("#N/A")],
                vec![Text(""), Error("#N/A"), Error("#N/A")],
            ])
        );
        assert_eq!(
            grid.and_then(|rows| arraytotext(&rows, 1)).as_deref(),
            Ok(r##"{"a","","b";"#N/A",#N/A,#N/A;"",#N/A,#N/A}"##)
        );
    }

    #[test]
    fn split_matches_lists_in_order_and_rows_first() {
        let opts = SplitOptions {
            match_mode: 1,
            ignore_empty: true,
            pad_with: Some(Number(99.0)),
        };
        assert_eq!(
            textsplit("aXxβ;;z,", &["x", ","], &[";"], opts),
            Ok(vec![
                vec![Text("a"), Text("β")],
                vec![Text("z"), Number(99.0)]
            ])
        );
        assert_eq!(
            textsplit("a::b:c", &[":", "::"], &["::"], opts),
            Ok(vec![
                vec![Text("a"), Number(99.0)],
                vec![Text("b"), Text("c")]
            ])
        );
        assert_eq!(
            textsplit("a||b||||c", &[], &["||"], opts),
            Ok(vec![vec![Text("a")], vec![Text("b")], vec![Text("c")]])
        );
        assert_eq!(
            textsplit("a::b", &[":", "::"], &[], SplitOptions::default()),
            Ok(vec![vec![Text("a"), Text(""), Text("b")]])
        );
        assert_eq!(textsplit(",,", &[","], &[], opts), Err("#CALC!"));
    }

    #[test]
    fn split_rejects_invalid_arguments_and_oversized_rectangles() {
        let opts = SplitOptions::default();
        assert_eq!(textsplit("", &[","], &[], opts), Ok(vec![vec![Text("")]]));
        assert_eq!(textsplit("a", &[], &[], opts), Err("#VALUE!"));
        assert_eq!(textsplit("a", &[",", ""], &[], opts), Err("#VALUE!"));
        assert_eq!(textsplit("a", &[","], &[""], opts), Err("#VALUE!"));
        let bad = SplitOptions {
            match_mode: 2,
            ..opts
        };
        assert_eq!(textsplit("a", &[","], &[], bad), Err("#VALUE!"));
        let wide = ",".repeat(MAX_COLUMNS);
        assert_eq!(textsplit(&wide, &[","], &[], opts), Err("#VALUE!"));
        let rectangle = format!("{}{}", ",".repeat(255), ";".repeat(255));
        let grid = textsplit(&rectangle, &[","], &[";"], opts);
        assert_eq!(
            grid.map(|rows| rows.iter().map(Vec::len).sum::<usize>()),
            Ok(MAX_CELLS)
        );
        assert_eq!(
            textsplit(&(rectangle + ";"), &[","], &[";"], opts),
            Err("#VALUE!")
        );
        let pad = "x".repeat(MAX_TEXT_UNITS);
        let opts = SplitOptions {
            pad_with: Some(Text(&pad)),
            ..opts
        };
        let padded = format!("{};a", ",".repeat(40));
        assert_eq!(textsplit(&padded, &[","], &[";"], opts), Err("#VALUE!"));
    }

    #[test]
    fn extract_counts_non_overlapping_matches_from_either_side() {
        let opts = ExtractOptions {
            instance: 2,
            ..Default::default()
        };
        assert_eq!(textbefore("a::b::c", &["::"], opts), Ok(Text("a::b")));
        assert_eq!(textafter("a::b::c", &["::"], opts), Ok(Text("c")));
        let backwards = ExtractOptions {
            instance: -2,
            ..opts
        };
        assert_eq!(textbefore("a/b.c", &["/", "."], backwards), Ok(Text("a")));
        assert_eq!(textafter("a/b.c", &["/", "."], backwards), Ok(Text("b.c")));
        assert_eq!(textafter("aaa", &["aa"], opts), Err("#N/A"));
        let last = ExtractOptions {
            instance: -1,
            ..opts
        };
        assert_eq!(textbefore("aaa", &["aa"], last), Ok(Text("a")));
        assert_eq!(textafter("abc", &[""], last), Ok(Text("")));
        assert_eq!(textbefore("abc", &[""], last), Ok(Text("abc")));
        assert_eq!(textafter("abc", &[""], Default::default()), Ok(Text("abc")));
        assert_eq!(textbefore("abc", &[""], Default::default()), Ok(Text("")));
    }

    #[test]
    fn unicode_matching_keeps_original_boundaries() {
        // Long s uppercases to ASCII S, which is one byte shorter.
        let opts = ExtractOptions {
            match_mode: 1,
            ..Default::default()
        };
        assert_eq!(textbefore("前ſ后", &["S"], opts), Ok(Text("前")));
        assert_eq!(textafter("前ſ后", &["S"], opts), Ok(Text("后")));
        let last = ExtractOptions {
            instance: -1,
            ..opts
        };
        assert_eq!(textbefore("前ſ后", &["S"], last), Ok(Text("前")));
        assert_eq!(textafter("前ſ后", &["S"], last), Ok(Text("后")));
        assert_eq!(textbefore("前ſ后", &["S"], Default::default()), Err("#N/A"));
    }

    #[test]
    fn boundary_is_one_extra_match_and_fallback_is_lazy() {
        let opts = ExtractOptions {
            match_end: true,
            instance: 2,
            ..Default::default()
        };
        assert_eq!(textbefore("a-b", &["-"], opts), Ok(Text("a-b")));
        assert_eq!(textafter("a-b", &["-"], opts), Ok(Text("")));
        assert_eq!(textafter("abc", &["-"], opts), Err("#N/A"));
        let reverse = ExtractOptions {
            instance: -2,
            ..opts
        };
        assert_eq!(textafter("a-b", &["-"], reverse), Ok(Text("a-b")));
        assert_eq!(textbefore("a-b", &["-"], reverse), Ok(Text("")));
        let fallback = ExtractOptions {
            if_not_found: Some(Number(42.0)),
            ..Default::default()
        };
        assert_eq!(textbefore("", &["-"], fallback), Ok(Number(42.0)));
        let failure = ExtractOptions {
            if_not_found: Some(Error("#REF!")),
            ..fallback
        };
        assert_eq!(textafter("a-b", &["-"], failure), Ok(Text("b")));
        assert_eq!(textafter("ab", &["-"], failure), Err("#REF!"));
        assert_eq!(textafter("", &["-"], Default::default()), Err("#N/A"));
    }

    #[test]
    fn invalid_instances_modes_and_excessive_match_work_fail_closed() {
        for instance in [0, 3, -3, i32::MIN, i32::MAX] {
            let opts = ExtractOptions {
                instance,
                ..Default::default()
            };
            assert_eq!(textafter("🙂a", &["a"], opts), Err("#VALUE!"));
        }
        let opts = ExtractOptions {
            match_mode: -1,
            ..Default::default()
        };
        assert_eq!(textbefore("abc", &["a"], opts), Err("#VALUE!"));
        assert_eq!(textbefore("abc", &[], Default::default()), Err("#VALUE!"));
        let input = "a".repeat(2048);
        let pattern = "a".repeat(1024) + "b";
        assert_eq!(
            textbefore(&input, &[&pattern], Default::default()),
            Err("#VALUE!")
        );
    }

    #[test]
    fn formats_preserve_types_and_escape_only_text() {
        let rows = vec![
            vec![Number(-0.0), Text("a\"b"), Boolean(true)],
            vec![Blank, Text(""), Error("#DIV/0!")],
        ];
        assert_eq!(
            arraytotext(&rows, 0).as_deref(),
            Ok("0, a\"b, TRUE, , , #DIV/0!")
        );
        assert_eq!(
            arraytotext(&rows, 1).as_deref(),
            Ok(r#"{0,"a""b",TRUE;,"",#DIV/0!}"#)
        );
        assert_eq!(valuetotext(Text("\""), 1).as_deref(), Ok("\"\"\"\""));
        assert_eq!(valuetotext(Text("123"), 1).as_deref(), Ok("\"123\""));
        assert_eq!(valuetotext(Number(12.5), 1).as_deref(), Ok("12.5"));
        assert_eq!(valuetotext(Boolean(false), 0).as_deref(), Ok("FALSE"));
        assert_eq!(valuetotext(Error("#N/A"), 1).as_deref(), Ok("#N/A"));
        assert_eq!(valuetotext(Blank, -1), Err("#VALUE!"));
        assert_eq!(arraytotext(&rows, 2), Err("#VALUE!"));
        assert_eq!(arraytotext(&[vec![Blank], vec![]], 0), Err("#VALUE!"));
        assert_eq!(arraytotext(&[], 1), Err("#CALC!"));
    }

    #[test]
    fn utf16_limit_includes_braces_quotes_and_separators() {
        let s = "🙂".repeat(16_382) + "x";
        assert!(valuetotext(Text(&s), 1).is_ok());
        assert_eq!(arraytotext(&[vec![Text(&s)]], 1), Err("#VALUE!"));
        assert!(arraytotext(&[vec![Text(&s), Blank]], 0).is_ok());
        let longer = s + "x";
        assert_eq!(valuetotext(Text(&longer), 1), Err("#VALUE!"));
        assert_eq!(
            arraytotext(&[vec![Text(&longer), Blank]], 0),
            Err("#VALUE!")
        );
        assert_eq!(
            textsplit(&(longer + "🙂"), &[","], &[], Default::default()),
            Err("#VALUE!")
        );
    }

    #[test]
    fn standard_deviations_use_distinct_divisors_and_minimum_counts() {
        assert_eq!(stdev_s(&[]), Err("#DIV/0!"));
        assert_eq!(stdev_p(&[]), Err("#DIV/0!"));
        assert_eq!(stdev_s(&[5.0]), Err("#DIV/0!"));
        assert_eq!(stdev_p(&[5.0]), Ok(0.0));
        assert_eq!(stdev_s(&[f64::MAX; 3]), Ok(0.0));
        let data = [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0];
        assert!(stdev_p(&data).is_ok_and(|x| (x - 2.0).abs() < 1e-14));
        assert!(stdev_s(&data).is_ok_and(|x| (x - (32.0_f64 / 7.0).sqrt()).abs() < 1e-14));
    }

    #[test]
    fn centered_welford_handles_offsets_and_extreme_scales() {
        let x = 1e15;
        assert_eq!(stdev_s(&[x + 1.0, x + 2.0, x + 3.0]), Ok(1.0));
        assert_eq!(stdev_p(&[-1e-250, 1e-250]), Ok(1e-250));
        assert_eq!(stdev_p(&[-f64::MAX, f64::MAX]), Ok(f64::MAX));
        assert_eq!(stdev_s(&[-f64::MAX, f64::MAX]), Err("#VALUE!"));
    }

    #[test]
    fn non_finite_numbers_are_never_results_or_rendered_text() {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(stdev_s(&[x]), Err("#VALUE!"));
            assert_eq!(stdev_p(&[1.0, x]), Err("#VALUE!"));
            assert_eq!(valuetotext(Number(x), 0), Err("#VALUE!"));
            assert_eq!(arraytotext(&[vec![Number(x)]], 1), Err("#VALUE!"));
            let split = SplitOptions {
                pad_with: Some(Number(x)),
                ..Default::default()
            };
            assert_eq!(textsplit("a,b;c", &[","], &[";"], split), Err("#VALUE!"));
            let extract = ExtractOptions {
                if_not_found: Some(Number(x)),
                ..Default::default()
            };
            assert_eq!(textafter("a", &["-"], extract), Err("#VALUE!"));
        }
    }
}
