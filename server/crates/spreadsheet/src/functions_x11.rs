//! X11 text functions. See DOX.md for the fixed compatibility profile.
//! Offsets are UTF-16 units or DBCS positions, never UTF-8 byte indices.

use crate::eval::{EvalContext, Value, ERR_NA, ERR_NAME, ERR_VALUE};
use crate::MAX_TEXT_UNITS;

fn invalid() -> String {
    ERR_VALUE.to_owned()
}

fn arguments<const N: usize>(args: Vec<Value>) -> Result<[Value; N], String> {
    args.try_into().map_err(|_| invalid())
}

fn text(value: Value, ctx: &mut EvalContext<'_>) -> Result<String, String> {
    let s = value.coerce_text()?;
    if !ctx.charge_text(&s) {
        return Err(invalid());
    }
    Ok(s)
}

fn count(value: Value) -> Result<usize, String> {
    let n = value.coerce_number()?;
    if n < 0.0 || !n.is_finite() {
        return Err(invalid());
    }
    // Saturating conversion. A requested count never determines allocation size.
    Ok(n as usize)
}

fn offset(value: Value) -> Result<usize, String> {
    count(value)?.checked_sub(1).ok_or_else(invalid)
}

pub(crate) fn evaluate(
    name: &str,
    mut args: Vec<Value>,
    ctx: &mut EvalContext<'_>,
) -> Result<Value, String> {
    let name = match name {
        "_XLFN.UNICHAR" => "UNICHAR",
        "_XLFN.UNICODE" => "UNICODE",
        "_XLFN.DBCS" => "DBCS",
        other => other,
    };
    let output = match name {
        "CHAR" | "UNICHAR" => {
            let [code] = arguments(args)?;
            let code = count(code)?;
            let c = if name == "CHAR" {
                decode_byte(u8::try_from(code).map_err(|_| invalid())?)
            } else {
                char::from_u32(u32::try_from(code).map_err(|_| invalid())?).ok_or_else(invalid)?
            };
            if matches!(c, '\0' | '\u{fffe}' | '\u{ffff}') {
                return Err(invalid());
            }
            c.to_string()
        }
        "CODE" | "UNICODE" => {
            let [value] = arguments(args)?;
            let c = text(value, ctx)?.chars().next().ok_or_else(invalid)?;
            let code = if name == "CODE" {
                u32::from(encode_byte(c).ok_or_else(invalid)?)
            } else {
                u32::from(c)
            };
            return Ok(Value::Number(f64::from(code)));
        }
        "PHONETIC" => {
            let [value] = arguments(args)?;
            // This workbook profile cannot retain phonetic runs. Never guess a reading.
            let reference = matches!(value, Value::Reference(..));
            let s = text(value, ctx)?;
            if !reference {
                return Err(invalid());
            }
            if !s.is_empty() {
                return Err(ERR_NA.to_owned());
            }
            s
        }
        "EXACT" => {
            let [left, right] = arguments(args)?;
            return Ok(Value::Bool(text(left, ctx)? == text(right, ctx)?));
        }
        "LEN" | "LENB" => {
            let [mut value] = arguments(args)?;
            let units = Units::for_name(name);
            let length = |s: String| Value::Number(units.length(&s) as f64);
            // Map computed arrays in place. Direct ranges retain scalar coercion.
            if let ("LEN", Value::Array { values, .. }) = (name, &mut value) {
                for slot in values {
                    if !ctx.charge(1) {
                        return Err(invalid());
                    }
                    let item = std::mem::replace(slot, Value::Empty);
                    *slot = text(item, ctx).map(length).unwrap_or_else(Value::Error);
                }
                return Ok(value);
            }
            return text(value, ctx).map(length);
        }
        "LEFT" | "LEFTB" | "RIGHT" | "RIGHTB" => {
            if args.len() == 1 {
                args.push(Value::Number(1.0));
            }
            let [value, n] = arguments(args)?;
            let s = text(value, ctx)?;
            let n = count(n)?;
            let units = Units::for_name(name);
            let start = if name.starts_with("RIGHT") {
                units.length(&s).saturating_sub(n)
            } else {
                0
            };
            units.slice(&s, start, n)?
        }
        "MID" | "MIDB" => {
            let [value, start, n] = arguments(args)?;
            Units::for_name(name).slice(&text(value, ctx)?, offset(start)?, count(n)?)?
        }
        "FIND" | "FINDB" | "SEARCH" | "SEARCHB" => {
            if args.len() == 2 {
                args.push(Value::Number(1.0));
            }
            let [needle, source, start] = arguments(args)?;
            let needle = text(needle, ctx)?;
            let source = text(source, ctx)?;
            let start = offset(start)?;
            let units = Units::for_name(name);
            let pos = if name.starts_with("SEARCH") {
                search(&needle, &source, start, units, ctx)
            } else {
                units.find(&needle, &source, start)
            };
            return Ok(Value::Number((pos.ok_or_else(invalid)? + 1) as f64));
        }
        "ASC" | "DBCS" | "JIS" | "CLEAN" | "LOWER" | "UPPER" | "TRIM" | "PROPER" => {
            let [value] = arguments(args)?;
            let mut s = text(value, ctx)?;
            match name {
                "ASC" => narrow(&s),
                "DBCS" | "JIS" => widen(&s),
                "CLEAN" => {
                    s.retain(|c| c > '\u{1f}');
                    s
                }
                "LOWER" => s.to_lowercase(),
                "UPPER" => s.to_uppercase(),
                "PROPER" => proper(&s),
                _ => trim_spaces(s),
            }
        }
        _ => return Err(ERR_NAME.to_owned()),
    };
    // Even expanding transforms (case and voiced kana) have constant fan-out
    // on cell-sized inputs. Check before returning to any enclosing formula.
    if !ctx.charge_text(&output) || output.encode_utf16().count() > MAX_TEXT_UNITS {
        return Err(invalid());
    }
    Ok(Value::Text(output))
}

fn trim_spaces(mut s: String) -> String {
    let mut space = true;
    s.retain(|c| {
        let keep = c != ' ' || !space;
        space = c == ' ';
        keep
    });
    if s.ends_with(' ') {
        s.pop();
    }
    s
}

fn proper(s: &str) -> String {
    let mut out = String::new();
    let mut initial = true;
    for c in s.chars() {
        if initial {
            out.extend(c.to_uppercase());
        } else {
            out.extend(c.to_lowercase());
        }
        initial = !c.is_alphabetic();
    }
    out
}

// Windows-1252 differs from Latin-1 in this interval. Preserve the five
// unassigned bytes as their C1 controls for reversible Windows byte mapping.
const CP1252: [char; 32] = [
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];

fn decode_byte(byte: u8) -> char {
    match byte {
        0x80..=0x9f => CP1252[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}

fn encode_byte(c: char) -> Option<u8> {
    match c {
        '\u{1}'..='\u{7f}' | '\u{a0}'..='ÿ' => Some(c as u8),
        _ => CP1252.iter().position(|&v| v == c).map(|i| i as u8 + 0x80),
    }
}

#[derive(Clone, Copy)]
enum Units {
    Utf16,
    Dbcs,
}

impl Units {
    fn for_name(name: &str) -> Self {
        if name.ends_with('B') {
            Self::Dbcs
        } else {
            Self::Utf16
        }
    }

    fn width(self, c: char) -> usize {
        match self {
            Self::Utf16 => c.len_utf16(),
            Self::Dbcs if c.is_ascii() || ('｡'..='ﾟ').contains(&c) => 1,
            Self::Dbcs => 2,
        }
    }

    fn length(self, s: &str) -> usize {
        s.chars().map(|c| self.width(c)).sum()
    }

    fn slice(self, s: &str, start: usize, count: usize) -> Result<String, String> {
        let end = start.saturating_add(count);
        let mut out = String::new();
        let mut pos = 0;
        for c in s.chars() {
            if pos >= end || count == 0 {
                break;
            }
            let next = pos + self.width(c);
            if next > start {
                if pos >= start && next <= end {
                    out.push(c);
                } else {
                    // A DBCS partial byte occupies a space. An unpaired UTF-16
                    // surrogate cannot be represented in a worksheet string.
                    match self {
                        Self::Dbcs => out.push(' '),
                        Self::Utf16 => return Err(invalid()),
                    }
                }
            }
            pos = next;
        }
        Ok(out)
    }

    fn find(self, needle: &str, s: &str, start: usize) -> Option<usize> {
        if needle.is_empty() {
            return (start <= self.length(s)).then_some(start);
        }
        let mut pos = 0;
        for (index, c) in s.char_indices() {
            if pos >= start {
                let tail = &s[index..];
                return Some(pos + self.length(&tail[..tail.find(needle)?]));
            }
            pos += self.width(c);
        }
        None
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Token {
    Literal(u32),
    One,
    Star,
}

// Keep positions in the original string even when Unicode case conversion
// would expand a character. SEARCHB consumes a whole character for '?'.
fn folded(c: char, units: Units) -> impl Iterator<Item = u32> {
    let lower = c.to_lowercase().next().unwrap_or(c);
    let mut pair = [0; 2];
    let n = match units {
        Units::Utf16 => {
            let mut buf = [0; 2];
            let encoded = lower.encode_utf16(&mut buf);
            for (slot, &unit) in pair.iter_mut().zip(encoded.iter()) {
                *slot = u32::from(unit);
            }
            encoded.len()
        }
        Units::Dbcs => {
            pair[0] = u32::from(lower);
            1
        }
    };
    pair.into_iter().take(n)
}

fn search(
    needle: &str,
    s: &str,
    start: usize,
    units: Units,
    ctx: &mut EvalContext<'_>,
) -> Option<usize> {
    // Use the standard linear substring search for plain ASCII. Folding these
    // characters cannot change their positions in either coordinate system.
    if s.is_ascii() && needle.is_ascii() && !needle.contains(['*', '?', '~']) {
        let tail = s.get(start..)?;
        return Some(
            start
                + tail
                    .to_ascii_lowercase()
                    .find(&needle.to_ascii_lowercase())?,
        );
    }
    let mut pattern = Vec::new();
    let mut chars = needle.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => pattern.push(Token::Star),
            '?' => pattern.push(Token::One),
            '~' if matches!(chars.peek(), Some('*' | '?' | '~')) => {
                pattern.push(Token::Literal(u32::from(chars.next()?)));
            }
            _ => pattern.extend(folded(c, units).map(Token::Literal)),
        }
    }

    let mut source = Vec::new();
    let mut pos = 0;
    for c in s.chars() {
        for (i, unit) in folded(c, units).enumerate() {
            if pos + i >= start {
                source.push((pos + i, unit));
            }
        }
        pos += units.width(c);
    }
    if start > pos {
        return None;
    }

    // Between stars the pattern is fixed width. Taking each earliest match
    // leaves the longest suffix for the next segment, with no backtracking.
    // Charge comparisons as we go so repeated near-matches stay bounded.
    let mut first = matches!(pattern.first(), None | Some(Token::Star)).then_some(start);
    let mut remaining = source.as_slice();
    for segment in pattern
        .split(|t| *t == Token::Star)
        .filter(|s| !s.is_empty())
    {
        let mut found = None;
        'candidate: for (index, window) in remaining.windows(segment.len()).enumerate() {
            for (token, &(_, unit)) in segment.iter().zip(window) {
                if !ctx.charge(1) {
                    return None;
                }
                if *token != Token::One && *token != Token::Literal(unit) {
                    continue 'candidate;
                }
            }
            found = Some(index);
            break;
        }
        let index = found?;
        first.get_or_insert(remaining[index].0);
        remaining = &remaining[index + segment.len()..];
    }
    first
}

// Ordered by halfwidth U+FF61..U+FF9F. Fullwidth forms aren't contiguous.
const KANA: &str = "。「」、・ヲァィゥェォャュョッーアイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン゛゜";
const VOICED: &str = "ヴガギグゲゴザジズゼゾダヂヅデドバビブベボヷヺ";
const BASES: &str = "ウカキクケコサシスセソタチツテトハヒフヘホワヲ";
const SEMIVOICED: &str = "パピプペポ";
const H_BASES: &str = "ハヒフヘホ";

fn paired(c: char, from: &str, to: &str) -> Option<char> {
    from.chars()
        .zip(to.chars())
        .find_map(|(a, b)| (a == c).then_some(b))
}

fn widen(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        let full = match c {
            ' ' => '　',
            '!'..='~' => char::from_u32(u32::from(c) + 0xfee0).unwrap_or(c),
            '｡'..='ﾟ' => {
                let index = (u32::from(c) - 0xff61) as usize;
                let base = KANA.chars().nth(index).unwrap_or(c);
                let composed = match chars.peek() {
                    Some('ﾞ') => paired(base, BASES, VOICED),
                    Some('ﾟ') => paired(base, H_BASES, SEMIVOICED),
                    _ => None,
                };
                if let Some(kana) = composed {
                    chars.next();
                    kana
                } else {
                    base
                }
            }
            _ => c,
        };
        out.push(full);
    }
    out
}

fn narrow(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '　' => out.push(' '),
            '！'..='～' => out.push(char::from_u32(u32::from(c) - 0xfee0).unwrap_or(c)),
            '、'..='。' | '「' | '」' | '゛'..='ヿ' => {
                let (base, mark) = if let Some(base) = paired(c, VOICED, BASES) {
                    (base, Some('ﾞ'))
                } else if let Some(base) = paired(c, SEMIVOICED, H_BASES) {
                    (base, Some('ﾟ'))
                } else {
                    (c, None)
                };
                let half = KANA
                    .chars()
                    .position(|k| k == base)
                    .and_then(|i| char::from_u32(0xff61 + i as u32));
                out.push(half.unwrap_or(c));
                out.extend(mark);
            }
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::{CellAddr, CellValue, Workbook};

    #[test]
    fn len_spills_textsplit_lengths_and_preserves_padding_errors() -> crate::Result<()> {
        let mut book = Workbook::new();
        let anchor = CellAddr::from_a1("A1")?;
        book.set_formula(0, anchor, r#"=LEN(TEXTSPLIT("red,blue",","))"#)?;
        book.set_formula(
            0,
            CellAddr::from_a1("A3")?,
            r#"=LEN(TEXTSPLIT("😀,;x",",",";"))"#,
        )?;
        book.recalculate()?;

        assert_eq!(
            book.spill_range(0, anchor).map(|s| (s.rows, s.cols)),
            Some((1, 2))
        );
        for (cell, expected) in [
            ("A1", CellValue::Number(3.0)),
            ("B1", CellValue::Number(4.0)),
            ("A3", CellValue::Number(2.0)),
            ("B3", CellValue::Number(0.0)),
            ("A4", CellValue::Number(1.0)),
            ("B4", CellValue::Error("#N/A".into())),
        ] {
            assert_eq!(
                book.effective_value(0, CellAddr::from_a1(cell)?),
                Some(&expected),
                "{cell}"
            );
        }
        Ok(())
    }
}
