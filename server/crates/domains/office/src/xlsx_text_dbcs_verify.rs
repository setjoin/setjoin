//! In-memory X11 Stage A checks for already-coerced worksheet arguments.
//! UTF-16 offsets follow the workbook profile. Byte offsets use Unicode
//! East_Asian_Width independently of the evaluator's code-page approximation.
#![forbid(unsafe_code)]

use setjoin_spreadsheet::{CellValue, MAX_TEXT_UNITS};

/// Each scalar consumes at least one UTF-16 unit and at most two DBCS bytes.
pub const MAX_DBCS_BYTES: usize = 2 * MAX_TEXT_UNITS;

/// Omitted LEFT/RIGHT counts default to one. MID arguments are (text, start,
/// count), with a one-based start. Numeric arguments truncate toward zero.
#[derive(Clone, Copy, Debug)]
pub enum TextFunction<'a> {
    Left(&'a str, Option<f64>),
    LeftB(&'a str, Option<f64>),
    Right(&'a str, Option<f64>),
    RightB(&'a str, Option<f64>),
    Mid(&'a str, f64, f64),
    MidB(&'a str, f64, f64),
    Len(&'a str),
    LenB(&'a str),
    Unicode(&'a str),
    Unichar(f64),
    Asc(&'a str),
    Dbcs(&'a str),
}

impl TextFunction<'_> {
    /// Compare the observation exactly, including the worksheet value type.
    pub fn verify(self, observed: &CellValue) -> bool {
        &self.evaluate() == observed
    }

    /// Return the expected worksheet value, including #VALUE! for invalid inputs.
    pub fn evaluate(self) -> CellValue {
        self.checked_value()
            .unwrap_or_else(|| CellValue::Error("#VALUE!".into()))
    }

    fn checked_value(self) -> Option<CellValue> {
        use TextFunction::*;
        use Units::{Bytes, Utf16};

        let output = match self {
            Len(s) => return Some(CellValue::Number(Utf16.length(s)? as f64)),
            LenB(s) => return Some(CellValue::Number(Bytes.length(s)? as f64)),
            Left(s, n) => Utf16.slice(s, Start::Left, n.unwrap_or(1.0))?,
            LeftB(s, n) => Bytes.slice(s, Start::Left, n.unwrap_or(1.0))?,
            Right(s, n) => Utf16.slice(s, Start::Right, n.unwrap_or(1.0))?,
            RightB(s, n) => Bytes.slice(s, Start::Right, n.unwrap_or(1.0))?,
            Mid(s, start, n) => Utf16.slice(s, Start::At(start), n)?,
            MidB(s, start, n) => Bytes.slice(s, Start::At(start), n)?,
            Unicode(s) => {
                Utf16.length(s)?;
                return Some(CellValue::Number(f64::from(u32::from(s.chars().next()?))));
            }
            Unichar(n) => {
                if !n.is_finite() {
                    return None;
                }
                let code = n.trunc();
                if !(1.0..=f64::from(u32::from(char::MAX))).contains(&code) {
                    return None;
                }
                char::from_u32(code as u32)?.to_string()
            }
            Asc(s) => narrow(s)?,
            Dbcs(s) => {
                Utf16.length(s)?;
                widen(s)
            }
        };
        Utf16.length(&output)?;
        Some(CellValue::Text(output))
    }
}

fn count(n: f64) -> Option<usize> {
    // Float-to-integer conversion saturates. Only measured lengths govern allocation.
    (n.is_finite() && n >= 0.0).then_some(n as usize)
}

enum Start {
    Left,
    Right,
    At(f64),
}

#[derive(Clone, Copy)]
enum Units {
    Utf16,
    Bytes,
}

impl Units {
    fn width(self, ch: char) -> usize {
        match self {
            Self::Utf16 => ch.len_utf16(),
            Self::Bytes => 1 + usize::from(is_wide_or_fullwidth(ch)),
        }
    }

    fn length(self, text: &str) -> Option<usize> {
        let mut utf16 = 0;
        let mut length = 0;
        for ch in text.chars() {
            // X11 excludes these three values even in intermediate strings.
            if matches!(ch, '\0' | '\u{fffe}' | '\u{ffff}') {
                return None;
            }
            utf16 += ch.len_utf16();
            length += self.width(ch);
            if utf16 > MAX_TEXT_UNITS || length > MAX_DBCS_BYTES {
                return None;
            }
        }
        Some(length)
    }

    fn slice(self, text: &str, start: Start, n: f64) -> Option<String> {
        let size = self.length(text)?;
        let take = count(n)?.min(size);
        let first = match start {
            Start::Left => 0,
            Start::Right => size - take,
            Start::At(position) => count(position)?.checked_sub(1)?,
        };
        if first >= size || take == 0 {
            return Some(String::new());
        }
        let end = (first + take).min(size);
        let mut out = String::new();
        let mut pos = 0;
        for ch in text.chars() {
            let next = pos + self.width(ch);
            if next > first {
                if pos >= first && next <= end {
                    out.push(ch);
                } else {
                    // Preserve one selected byte as a space. A lone UTF-16
                    // surrogate has no worksheet string representation.
                    match self {
                        Self::Bytes => out.push(' '),
                        Self::Utf16 => return None,
                    }
                }
            }
            if next >= end {
                break;
            }
            pos = next;
        }
        Some(out)
    }
}

// Fullwidth counterparts of U+FF61..U+FF9F, in halfwidth code point order.
const KANA: &str = "。「」、・ヲァィゥェォャュョッーアイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン゛゜";

// (halfwidth mark, halfwidth bases, precomposed fullwidth kana)
const MARKS: [(char, &str, &str); 2] = [
    (
        'ﾞ',
        "ｳｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾊﾋﾌﾍﾎﾜｦ",
        "ヴガギグゲゴザジズゼゾダヂヅデドバビブベボヷヺ",
    ),
    ('ﾟ', "ﾊﾋﾌﾍﾎ", "パピプペポ"),
];

fn counterpart(ch: char, from: &str, to: &str) -> Option<char> {
    from.chars()
        .zip(to.chars())
        .find_map(|(a, b)| (a == ch).then_some(b))
}

fn narrow(text: &str) -> Option<String> {
    let mut spare = MAX_TEXT_UNITS - Units::Utf16.length(text)?;
    let mut out = String::new();
    for ch in text.chars() {
        match ch {
            '\u{3000}' => out.push(' '),
            '！'..='～' => out.push(char::from_u32(u32::from(ch) - 0xfee0)?),
            '、'..='ヿ' => {
                if let Some((base, mark)) = MARKS.iter().find_map(|&(mark, bases, full)| {
                    counterpart(ch, full, bases).map(|base| (base, mark))
                }) {
                    spare = spare.checked_sub(1)?;
                    out.push(base);
                    out.push(mark);
                } else {
                    let half = KANA
                        .chars()
                        .zip('｡'..='ﾟ')
                        .find_map(|(full, half)| (full == ch).then_some(half));
                    out.push(half.unwrap_or(ch));
                }
            }
            _ => out.push(ch),
        }
    }
    Some(out)
}

fn widen(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        let full = match ch {
            ' ' => '\u{3000}',
            '!'..='~' => char::from_u32(u32::from(ch) + 0xfee0).unwrap_or(ch),
            '｡'..='ﾟ' => {
                let composed = MARKS.iter().find_map(|&(mark, bases, full)| {
                    if chars.peek() == Some(&mark) {
                        counterpart(ch, bases, full)
                    } else {
                        None
                    }
                });
                if let Some(kana) = composed {
                    chars.next();
                    kana
                } else {
                    KANA.chars()
                        .nth((u32::from(ch) - 0xff61) as usize)
                        .unwrap_or(ch)
                }
            }
            _ => ch,
        };
        out.push(full);
    }
    out
}

// Unicode 17.0.0, https://www.unicode.org/Public/17.0.0/ucd/EastAsianWidth.txt
// Union of W and F, merging adjacent intervals. Ambiguous characters cost one.
// Unicode-3.0 notice below.
fn is_wide_or_fullwidth(ch: char) -> bool {
    matches!(
        u32::from(ch),
        0x1100..=0x115f
            | 0x231a..=0x231b
            | 0x2329..=0x232a
            | 0x23e9..=0x23ec
            | 0x23f0
            | 0x23f3
            | 0x25fd..=0x25fe
            | 0x2614..=0x2615
            | 0x2630..=0x2637
            | 0x2648..=0x2653
            | 0x267f
            | 0x268a..=0x268f
            | 0x2693
            | 0x26a1
            | 0x26aa..=0x26ab
            | 0x26bd..=0x26be
            | 0x26c4..=0x26c5
            | 0x26ce
            | 0x26d4
            | 0x26ea
            | 0x26f2..=0x26f3
            | 0x26f5
            | 0x26fa
            | 0x26fd
            | 0x2705
            | 0x270a..=0x270b
            | 0x2728
            | 0x274c
            | 0x274e
            | 0x2753..=0x2755
            | 0x2757
            | 0x2795..=0x2797
            | 0x27b0
            | 0x27bf
            | 0x2b1b..=0x2b1c
            | 0x2b50
            | 0x2b55
            | 0x2e80..=0x2e99
            | 0x2e9b..=0x2ef3
            | 0x2f00..=0x2fd5
            | 0x2ff0..=0x303e
            | 0x3041..=0x3096
            | 0x3099..=0x30ff
            | 0x3105..=0x312f
            | 0x3131..=0x318e
            | 0x3190..=0x31e5
            | 0x31ef..=0x321e
            | 0x3220..=0x3247
            | 0x3250..=0xa48c
            | 0xa490..=0xa4c6
            | 0xa960..=0xa97c
            | 0xac00..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe10..=0xfe19
            | 0xfe30..=0xfe52
            | 0xfe54..=0xfe66
            | 0xfe68..=0xfe6b
            | 0xff01..=0xff60
            | 0xffe0..=0xffe6
            | 0x16fe0..=0x16fe4
            | 0x16ff0..=0x16ff6
            | 0x17000..=0x18cd5
            | 0x18cff..=0x18d1e
            | 0x18d80..=0x18df2
            | 0x1aff0..=0x1aff3
            | 0x1aff5..=0x1affb
            | 0x1affd..=0x1affe
            | 0x1b000..=0x1b122
            | 0x1b132
            | 0x1b150..=0x1b152
            | 0x1b155
            | 0x1b164..=0x1b167
            | 0x1b170..=0x1b2fb
            | 0x1d300..=0x1d356
            | 0x1d360..=0x1d376
            | 0x1f004
            | 0x1f0cf
            | 0x1f18e
            | 0x1f191..=0x1f19a
            | 0x1f200..=0x1f202
            | 0x1f210..=0x1f23b
            | 0x1f240..=0x1f248
            | 0x1f250..=0x1f251
            | 0x1f260..=0x1f265
            | 0x1f300..=0x1f320
            | 0x1f32d..=0x1f335
            | 0x1f337..=0x1f37c
            | 0x1f37e..=0x1f393
            | 0x1f3a0..=0x1f3ca
            | 0x1f3cf..=0x1f3d3
            | 0x1f3e0..=0x1f3f0
            | 0x1f3f4
            | 0x1f3f8..=0x1f43e
            | 0x1f440
            | 0x1f442..=0x1f4fc
            | 0x1f4ff..=0x1f53d
            | 0x1f54b..=0x1f54e
            | 0x1f550..=0x1f567
            | 0x1f57a
            | 0x1f595..=0x1f596
            | 0x1f5a4
            | 0x1f5fb..=0x1f64f
            | 0x1f680..=0x1f6c5
            | 0x1f6cc
            | 0x1f6d0..=0x1f6d2
            | 0x1f6d5..=0x1f6d8
            | 0x1f6dc..=0x1f6df
            | 0x1f6eb..=0x1f6ec
            | 0x1f6f4..=0x1f6fc
            | 0x1f7e0..=0x1f7eb
            | 0x1f7f0
            | 0x1f90c..=0x1f93a
            | 0x1f93c..=0x1f945
            | 0x1f947..=0x1f9ff
            | 0x1fa70..=0x1fa7c
            | 0x1fa80..=0x1fa8a
            | 0x1fa8e..=0x1fac6
            | 0x1fac8
            | 0x1facd..=0x1fadc
            | 0x1fadf..=0x1faea
            | 0x1faef..=0x1faf8
            | 0x20000..=0x2fffd
            | 0x30000..=0x3fffd
    )
}

/*
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 1991-2025 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.
*/

#[cfg(test)]
mod tests {
    use super::{TextFunction::*, MAX_DBCS_BYTES, MAX_TEXT_UNITS};
    use setjoin_spreadsheet::CellValue::{self, Number, Text};

    fn invalid() -> CellValue {
        CellValue::Error("#VALUE!".into())
    }

    #[test]
    fn utf16_positions_preserve_complete_scalars() {
        let s = "é😀中";
        assert!(Len(s).verify(&Number(4.0)));
        assert!(!Len(s).verify(&Text("4".into())));
        assert!(Left(s, None).verify(&Text("é".into())));
        assert!(Right(s, None).verify(&Text("中".into())));
        assert!(Mid(s, 2.9, 2.5).verify(&Text("😀".into())));
        assert!(Mid("e\u{301}", 2.0, 1.0).verify(&Text("\u{301}".into())));
        assert!(Mid(s, 3.0, 0.0).verify(&Text(String::new())));
        for call in [Left(s, Some(2.0)), Right(s, Some(2.0)), Mid(s, 3.0, 1.0)] {
            assert_eq!(call.evaluate(), invalid());
        }
    }

    #[test]
    fn only_wide_and_fullwidth_scalars_cost_two_bytes() {
        for ch in "中あガ한Ａ！　￦😀𠀀\u{30000}".chars() {
            assert_eq!(LenB(&ch.to_string()).evaluate(), Number(2.0), "{ch:?}");
        }
        for ch in "A éΩｶﾞﾡ\u{301}\u{303f}\u{ffef}𝄞".chars() {
            assert_eq!(LenB(&ch.to_string()).evaluate(), Number(1.0), "{ch:?}");
        }
        assert!(LenB("A中Ｂｶﾞ").verify(&Number(7.0)));
        assert!(MidB("é𝄞漢", 2.0, 1.0).verify(&Text("𝄞".into())));
    }

    #[test]
    fn partial_dbcs_characters_use_one_space_per_cut() {
        let s = "中a文";
        for (call, expected) in [
            (LeftB(s, None), " "),
            (RightB(s, None), " "),
            (LeftB(s, Some(2.0)), "中"),
            (RightB(s, Some(2.0)), "文"),
            (MidB(s, 2.0, 3.0), " a "),
            (MidB("中文", 2.0, 2.0), "  "),
            (MidB("ｶ😀Ａ", 2.0, 2.0), "😀"),
            (MidB(s, 4.0, f64::MAX), "文"),
            (MidB(s, 6.0, 1.0), ""),
            (RightB(s, Some(0.0)), ""),
        ] {
            assert_eq!(call.evaluate(), Text(expected.into()), "{call:?}");
        }
    }

    #[test]
    fn positions_and_counts_are_checked_before_slicing() {
        for call in [
            Left("x", Some(-0.1)),
            RightB("", Some(-1.0)),
            LeftB("中", Some(f64::INFINITY)),
            Right("a", Some(f64::NAN)),
            Mid("a", 0.9, 1.0),
            MidB("a", 0.0, 0.0),
            MidB("a", 1.0, -1.0),
            Mid("a", f64::NEG_INFINITY, 1.0),
        ] {
            assert_eq!(call.evaluate(), invalid());
        }
        assert!(Mid("a", f64::MAX, f64::MAX).verify(&Text(String::new())));
        assert!(RightB("中a", Some(f64::MAX)).verify(&Text("中a".into())));
        assert!(Left("", None).verify(&Text(String::new())));
        assert!(LenB("").verify(&Number(0.0)));
    }

    #[test]
    fn character_codes_use_the_first_scalar_and_reject_invalid_codes() {
        for ch in ['A', '中', '\u{d7ff}', '\u{e000}', '😀', char::MAX] {
            let code = f64::from(u32::from(ch));
            assert!(Unicode(&format!("{ch}tail")).verify(&Number(code)));
            assert!(Unichar(code).verify(&Text(ch.to_string())));
        }
        assert!(Unicode("").verify(&invalid()));
        assert!(Unichar(65.9).verify(&Text("A".into())));
        for n in [
            -1.0,
            0.0,
            0.99,
            55296.0,
            56320.0,
            57343.0,
            65534.0,
            65535.0,
            1114112.0,
            f64::MAX,
            f64::NAN,
            f64::INFINITY,
        ] {
            assert_eq!(Unichar(n).evaluate(), invalid(), "{n:?}");
        }
    }

    #[test]
    fn unichar_truncates_before_checking_code_point_bounds() {
        assert_eq!(Unichar(1_114_111.9).evaluate(), Text("\u{10FFFF}".into()));
        assert_eq!(Unichar(1_114_112.0).evaluate(), invalid());
        assert_eq!(Unichar(0.9).evaluate(), invalid());
    }

    #[test]
    fn width_folding_maps_printable_ascii_and_leaves_other_text_intact() {
        let ascii: String = (' '..='~').collect();
        let full: String = std::iter::once('\u{3000}').chain('！'..='～').collect();
        assert!(Dbcs(&ascii).verify(&Text(full.clone())));
        assert!(Asc(&full).verify(&Text(ascii)));
        let mixed = "\t\n中éあ😀";
        assert!(Asc(mixed).verify(&Text(mixed.into())));
        assert!(Dbcs(mixed).verify(&Text(mixed.into())));
    }

    #[test]
    fn kana_marks_combine_only_with_supported_bases() {
        let narrow = "｢ｶﾞﾊﾟｳﾞﾜﾞｦﾞ｣｡ｱﾞ";
        let wide = "「ガパヴヷヺ」。ア゛";
        assert!(Asc(wide).verify(&Text(narrow.into())));
        assert!(Dbcs(narrow).verify(&Text(wide.into())));
        assert!(LenB("ｶﾞガ").verify(&Number(4.0)));
    }

    #[test]
    fn limits_apply_to_the_entire_input_and_expanded_output() {
        let mut wide = "漢".repeat(MAX_TEXT_UNITS);
        assert!(LenB(&wide).verify(&Number(MAX_DBCS_BYTES as f64)));
        assert!(RightB(&wide, Some(2.0)).verify(&Text("漢".into())));
        wide.push('a');
        for call in [
            LenB(&wide),
            Left(&wide, Some(0.0)),
            Unicode(&wide),
            Dbcs(&wide),
        ] {
            assert_eq!(call.evaluate(), invalid());
        }
        let mut astral = "😀".repeat(MAX_TEXT_UNITS / 2);
        astral.push('a');
        assert!(Len(&astral).verify(&Number(MAX_TEXT_UNITS as f64)));
        astral.push('b');
        assert!(LenB(&astral).verify(&invalid()));
        let mut voiced = "ガ".repeat(MAX_TEXT_UNITS / 2);
        voiced.push('Ａ');
        assert!(Asc(&voiced).verify(&Text("ｶﾞ".repeat(MAX_TEXT_UNITS / 2) + "A")));
        voiced.push('ガ');
        assert!(Asc(&voiced).verify(&invalid()));
    }
}
