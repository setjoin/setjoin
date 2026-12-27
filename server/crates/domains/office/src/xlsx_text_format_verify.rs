//! Independent X12 Stage A checks on already-coerced scalar arguments.
//! A successful string is the expected cell text, even if it spells "#VALUE!".
//! Positions count Unicode scalars, while the cell ceiling counts UTF-16 units.
#![forbid(unsafe_code)]

pub const MAX_TEXT_UNITS: usize = 32_767;
pub const VALUE_ERROR: &str = "#VALUE!";
pub type TextResult = Result<String, &'static str>;

fn units(value: &str) -> Result<usize, &'static str> {
    let count = value.encode_utf16().take(MAX_TEXT_UNITS + 1).count();
    if count > MAX_TEXT_UNITS {
        return Err(VALUE_ERROR);
    }
    Ok(count)
}

/// CONCAT over flattened cells in worksheet order.
pub fn concat(values: &[&str]) -> TextResult {
    textjoin("", false, values)
}

/// TEXTJOIN skips only empty cells when requested. Spaces are data.
pub fn textjoin(delimiter: &str, ignore_empty: bool, values: &[&str]) -> TextResult {
    let parts = values
        .iter()
        .copied()
        .filter(|s| !ignore_empty || !s.is_empty());
    join(delimiter, parts)
}

// Replay borrowed pieces so even a failure on the last delimiter allocates
// nothing. The accepted UTF-8 byte count is at most three times the unit cap.
fn join<'a>(delimiter: &str, parts: impl Iterator<Item = &'a str> + Clone) -> TextResult {
    let separator_units = units(delimiter)?;
    let mut remaining = MAX_TEXT_UNITS;
    let mut bytes = 0;
    for (i, part) in parts.clone().enumerate() {
        if i != 0 {
            remaining = remaining.checked_sub(separator_units).ok_or(VALUE_ERROR)?;
            bytes += delimiter.len();
        }
        remaining = remaining.checked_sub(units(part)?).ok_or(VALUE_ERROR)?;
        bytes += part.len();
    }
    let mut result = String::with_capacity(bytes);
    for (i, part) in parts.enumerate() {
        if i != 0 {
            result.push_str(delimiter);
        }
        result.push_str(part);
    }
    Ok(result)
}

/// REPT checks the product before allocating or iterating over repetitions.
pub fn rept(source: &str, times: i64) -> TextResult {
    let length = units(source)?;
    if times < 0 {
        return Err(VALUE_ERROR);
    }
    if length == 0 || times == 0 {
        return Ok(String::new());
    }
    let count = usize::try_from(times).map_err(|_| VALUE_ERROR)?;
    if length.checked_mul(count).ok_or(VALUE_ERROR)? > MAX_TEXT_UNITS {
        return Err(VALUE_ERROR);
    }
    Ok(source.repeat(count))
}

/// SUBSTITUTE matches literal, case-sensitive, non-overlapping occurrences.
/// An omitted instance selects all matches.
pub fn substitute(source: &str, old: &str, new: &str, instance_num: Option<i64>) -> TextResult {
    if instance_num.is_some_and(|n| n < 1) {
        return Err(VALUE_ERROR);
    }
    units(source)?;
    units(old)?;
    units(new)?;
    if old.is_empty() {
        return Ok(source.to_owned());
    }
    let Some(n) = instance_num else {
        return join(new, source.split(old));
    };
    let index = usize::try_from(n - 1).unwrap_or(usize::MAX);
    let Some((offset, _)) = source.match_indices(old).nth(index) else {
        return Ok(source.to_owned());
    };
    let (head, tail) = source.split_at_checked(offset).ok_or(VALUE_ERROR)?;
    concat(&[head, new, tail.strip_prefix(old).ok_or(VALUE_ERROR)?])
}

fn split_chars(value: &str, count: i64) -> Result<(&str, &str), &'static str> {
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    let offset = value
        .char_indices()
        .nth(count)
        .map_or(value.len(), |(i, _)| i);
    value.split_at_checked(offset).ok_or(VALUE_ERROR)
}

/// REPLACE uses a one-based start. Starting beyond the last scalar appends.
pub fn replace(source: &str, start_num: i64, num_chars: i64, new: &str) -> TextResult {
    if start_num < 1 || num_chars < 0 {
        return Err(VALUE_ERROR);
    }
    units(source)?;
    let (head, rest) = split_chars(source, start_num - 1)?;
    let (_, tail) = split_chars(rest, num_chars)?;
    concat(&[head, new, tail])
}

/// TRIM collapses runs of U+0020 and removes them at the ends.
pub fn trim(source: &str) -> TextResult {
    units(source)?;
    join(" ", source.split(' ').filter(|s| !s.is_empty()))
}

/// CLEAN removes U+0000 through U+001F, preserving DEL and C1 controls.
pub fn clean(source: &str) -> TextResult {
    units(source)?;
    Ok(source.chars().filter(|&c| c >= ' ').collect())
}

/// TEXT for finite numbers in the locale-independent X12 numeric profile.
/// Supports General, @, positive/negative/zero sections, literals, 0 and #,
/// thousands separators, comma scaling and percentages. Unsupported masks
/// (including date/time, scientific and conditional formats) return #VALUE!.
pub fn text(value: f64, format: &str) -> TextResult {
    if !value.is_finite() || units(format)? > 255 {
        return Err(VALUE_ERROR);
    }
    if format.eq_ignore_ascii_case("General") || format == "@" {
        return Ok(if value == 0.0 {
            "0".into()
        } else {
            value.to_string()
        });
    }

    let sections = sections(format)?;
    let index = if value < 0.0 && sections.len() >= 2 {
        1
    } else if value == 0.0 && sections.len() >= 3 {
        2
    } else {
        0
    };
    let mut prefix = String::new();
    let mut suffix = String::new();
    let mut mask = String::new();
    let mut scale = 0;
    for &token in sections.get(index).ok_or(VALUE_ERROR)? {
        let literal = match token {
            Token::Code(c @ ('0' | '#' | '.' | ',')) => {
                if !suffix.is_empty() {
                    return Err(VALUE_ERROR);
                }
                mask.push(c);
                continue;
            }
            Token::Code('%') => {
                scale += 2;
                '%'
            }
            Token::Code(c) if c.is_ascii_alphabetic() || "*?_@".contains(c) => {
                return Err(VALUE_ERROR);
            }
            Token::Code(c) | Token::Literal(c) => c,
        };
        if mask.is_empty() {
            prefix.push(literal);
        } else {
            suffix.push(literal);
        }
    }
    if mask.is_empty() {
        return Ok(prefix);
    }
    let sign = if value < 0.0 && index == 0 { "-" } else { "" };
    let digits = decimal(value.abs(), &mask, scale)?;
    concat(&[sign, &prefix, &digits, &suffix])
}

#[derive(Clone, Copy)]
enum Token {
    Literal(char),
    Code(char),
}

fn sections(format: &str) -> Result<Vec<Vec<Token>>, &'static str> {
    let mut result = Vec::new();
    let mut section = Vec::new();
    let mut quoted = false;
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            _ if quoted => section.push(Token::Literal(c)),
            '\\' => section.push(Token::Literal(chars.next().ok_or(VALUE_ERROR)?)),
            ';' if result.len() < 3 => result.push(std::mem::take(&mut section)),
            ';' | '[' | ']' => return Err(VALUE_ERROR),
            _ => section.push(Token::Code(c)),
        }
    }
    if quoted {
        return Err(VALUE_ERROR);
    }
    result.push(section);
    Ok(result)
}

fn decimal(value: f64, mask: &str, mut scale: i32) -> TextResult {
    let (integer, fraction) = mask.split_once('.').unwrap_or((mask, ""));
    let whole = integer.trim_end_matches(',');
    let places = fraction.trim_end_matches(',');
    if !mask.contains(['0', '#']) || places.contains(['.', ',']) {
        return Err(VALUE_ERROR);
    }
    let commas = (integer.len() - whole.len()) + (fraction.len() - places.len());
    scale -= 3 * commas as i32;

    // Shift the decimal point in the shortest decimal representation. Rounding
    // the binary product instead would round e.g. 1.005 down to 1.00.
    // A finite f64 and a 255-unit format bound all digit counts and shifts.
    let raw = value.to_string();
    let point = raw.find('.').unwrap_or(raw.len()) as i32;
    let keep = point + scale + places.len() as i32;
    let mut digits: Vec<u8> = raw.bytes().filter(u8::is_ascii_digit).collect();
    let length = keep.max(0) as usize;
    let round_up = keep >= 0 && digits.get(length).is_some_and(|&d| d >= b'5');
    digits.resize(length, b'0');
    if round_up {
        let mut carry = true;
        for digit in digits.iter_mut().rev() {
            if *digit != b'9' {
                *digit += 1;
                carry = false;
                break;
            }
            *digit = b'0';
        }
        if carry {
            digits.insert(0, b'1');
        }
    }

    let split = digits.len().saturating_sub(places.len());
    let (left, right) = digits.split_at_checked(split).ok_or(VALUE_ERROR)?;
    let significant = left.iter().copied().skip_while(|&b| b == b'0');
    let count = significant.clone().count();
    let width = count.max(whole.matches('0').count());
    let grouped = whole.contains(',');
    let mut result = String::new();
    let padded = std::iter::repeat_n(b'0', width - count).chain(significant);
    for (i, digit) in padded.enumerate() {
        if grouped && i > 0 && (width - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(char::from(digit));
    }
    if !places.is_empty() {
        result.push('.');
        result.extend(std::iter::repeat_n('0', places.len() - right.len()));
        result.extend(right.iter().copied().map(char::from));
        for _ in places.bytes().rev().take_while(|&b| b == b'#') {
            if !result.ends_with('0') {
                break;
            }
            result.pop();
        }
        if result.ends_with('.') {
            result.pop();
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_preserves_order_and_distinguishes_empty_from_space() {
        let cells = ["", "猫", "", " ", "dog", ""];
        assert_eq!(concat(&cells).as_deref(), Ok("猫 dog"));
        assert_eq!(textjoin("|", true, &cells).as_deref(), Ok("猫| |dog"));
        assert_eq!(textjoin("|", false, &cells).as_deref(), Ok("|猫|| |dog|"));
        assert_eq!(textjoin("x", true, &["", ""]).as_deref(), Ok(""));
        assert_eq!(textjoin("x", false, &["", ""]).as_deref(), Ok("x"));
        assert_eq!(concat(&["#VALUE!"]).as_deref(), Ok("#VALUE!"));
    }

    #[test]
    fn utf16_limit_includes_retained_separators() {
        let almost = "😀".repeat(16_383);
        let full = format!("{almost}界");
        assert_eq!(full.encode_utf16().count(), 32_767);
        assert_eq!(concat(&[&almost, "界"]).as_deref(), Ok(full.as_str()));
        assert_eq!(concat(&[&almost, "😀"]), Err(VALUE_ERROR));
        assert_eq!(
            textjoin("界", false, &[&almost, ""]).as_deref(),
            Ok(full.as_str())
        );
        assert_eq!(textjoin("😀", false, &[&almost, ""]), Err(VALUE_ERROR));
        assert_eq!(
            textjoin("😀", true, &["", &full, ""]).as_deref(),
            Ok(full.as_str())
        );
    }

    #[test]
    fn repetition_rejects_negative_and_overflowing_products() {
        assert_eq!(rept("界", 32_767), Ok("界".repeat(32_767)));
        assert_eq!(rept("😀", 16_383), Ok("😀".repeat(16_383)));
        assert_eq!(rept("😀", 16_384), Err(VALUE_ERROR));
        assert_eq!(rept("abc", i64::MAX), Err(VALUE_ERROR));
        assert_eq!(rept("", -1), Err(VALUE_ERROR));
        assert_eq!(rept("", i64::MAX).as_deref(), Ok(""));
        assert_eq!(rept("abc", 0).as_deref(), Ok(""));
    }

    #[test]
    fn substitution_is_literal_non_overlapping_and_one_based() {
        assert_eq!(substitute("aaaaa", "aa", "X", None).as_deref(), Ok("XXa"));
        assert_eq!(
            substitute("Ababa", "a", "!", Some(2)).as_deref(),
            Ok("Abab!")
        );
        assert_eq!(
            substitute(".*😀.*", ".*", "", Some(1)).as_deref(),
            Ok("😀.*")
        );
        assert_eq!(
            substitute("abc", "a", "x", Some(i64::MAX)).as_deref(),
            Ok("abc")
        );
        assert_eq!(substitute("abc", "", "x", None).as_deref(), Ok("abc"));
        for n in [i64::MIN, -1, 0] {
            assert_eq!(substitute("abc", "", "x", Some(n)), Err("#VALUE!"));
        }
    }

    #[test]
    fn replacement_uses_scalar_positions_and_clips_the_span() {
        assert_eq!(replace("😀中文", 2, 1, "A").as_deref(), Ok("😀A文"));
        assert_eq!(replace("a😀b", 2, 0, "X").as_deref(), Ok("aX😀b"));
        assert_eq!(
            replace("abc", i64::MAX, i64::MAX, "!").as_deref(),
            Ok("abc!")
        );
        assert_eq!(replace("abc", 2, i64::MAX, "").as_deref(), Ok("a"));
        for (start, count) in [(i64::MIN, 1), (-1, 0), (0, 0), (1, -1)] {
            assert_eq!(replace("abc", start, count, "x"), Err("#VALUE!"));
        }
    }

    #[test]
    fn edits_check_the_result_and_bound_expansion() {
        let full = "a".repeat(32_767);
        assert_eq!(replace(&full, 1, 1, "😀"), Err(VALUE_ERROR));
        assert_eq!(
            replace(&full, 1, 2, "😀"),
            Ok(format!("😀{}", "a".repeat(32_765)))
        );
        assert_eq!(substitute(&full, "a", &full, None), Err(VALUE_ERROR));
        assert_eq!(substitute(&full, "a", "😀", Some(1)), Err(VALUE_ERROR));
        assert_eq!(
            substitute("a", "a", &full, None).as_deref(),
            Ok(full.as_str())
        );
    }

    #[test]
    fn trim_only_treats_ascii_space_as_a_separator() {
        assert_eq!(trim("    ").as_deref(), Ok(""));
        assert_eq!(
            trim("  \t  a   b  \u{a0}\u{2003} \n  ").as_deref(),
            Ok("\t a b \u{a0}\u{2003} \n")
        );
    }

    #[test]
    fn clean_strips_exactly_c0() {
        let controls: String = ('\0'..='\u{1f}').collect();
        assert_eq!(
            clean(&format!("a{controls} \u{7f}\u{85}😀")).as_deref(),
            Ok("a \u{7f}\u{85}😀")
        );
    }

    #[test]
    fn oversized_input_is_rejected_even_when_filtering_would_shrink_it() {
        let long = "😀".repeat(16_384);
        assert_eq!(trim(&" ".repeat(32_768)), Err(VALUE_ERROR));
        assert_eq!(clean(&"\0".repeat(32_768)), Err(VALUE_ERROR));
        assert_eq!(replace(&long, 1, i64::MAX, ""), Err(VALUE_ERROR));
        assert_eq!(substitute(&long, "😀", "", None), Err(VALUE_ERROR));
        assert_eq!(rept(&long, 0), Err(VALUE_ERROR));
    }

    #[test]
    fn text_rounds_decimal_ties_and_applies_numeric_masks() {
        for (number, mask, expected) in [
            (1.005, "0.00", "1.01"),
            (-2.5, "0", "-3"),
            (999.995, "#,##0.00", "1,000.00"),
            (-1234.5, "$#,##0.00", "-$1,234.50"),
            (0.12345, "0.00%", "12.35%"),
            (0.5, "0.##", "0.5"),
            (2.0, "0.##", "2"),
            (1500.0, "0,", "2"),
            (1.0, "0.000,", "0.001"),
            (1234567000.0, "#,##0,,.00", "1,234.57"),
            (7.0, r#""id;"000\!"#, "id;007!"),
            (50.0, r"0\%", "50%"),
            (-2.0, r#"0;(0);"zero""#, "(2)"),
            (0.0, r#"0;(0);"zero""#, "zero"),
            (-0.0, "General", "0"),
            (1.25, "@", "1.25"),
            (1.0, "", ""),
        ] {
            assert_eq!(
                text(number, mask).as_deref(),
                Ok(expected),
                "{number} {mask}"
            );
        }
    }

    #[test]
    fn text_fails_closed_on_invalid_numbers_and_formats() {
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(text(n, "0"), Err(VALUE_ERROR));
        }
        for mask in [
            "0.0.0", "0-0", "[Red]0", "???", "\"oops", "0\\", "0;;;;", "0E+00",
        ] {
            assert_eq!(text(1.0, mask), Err(VALUE_ERROR), "{mask}");
        }
        let literal = "😀".repeat(126);
        let mask = format!("\"{literal}\"0");
        assert_eq!(text(1.0, &mask), Ok(format!("{literal}1")));
        assert_eq!(text(1.0, &format!("{mask}0")), Err(VALUE_ERROR));
    }
}
