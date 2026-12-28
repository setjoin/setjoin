//! CJK/Latin mixed line breaking with Kinsoku shori (禁则处理).
//!
//! Input is a sequence of measured [`Glyph`] values for one hard line. Wide CJK
//! characters break between characters, Latin words break at spaces and after
//! explicit hyphen/slash separators, and emergency breaks split oversized words
//! at character boundaries. Combining dakuten and handakuten stay with their
//! base and add no width. Kinsoku forbids a break before closing punctuation
//! (line-start prohibition) or after opening punctuation (line-end prohibition).

/// Measured glyph used by the line breaker and paragraph layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Glyph {
    pub(crate) ch: char,
    pub(crate) advance_twips: i32,
    pub(crate) ascent_twips: i32,
    pub(crate) descent_twips: i32,
    pub(crate) line_gap_twips: i32,
    pub(crate) is_space: bool,
    pub(crate) is_wide: bool,
}

/// Characters that may not begin a line under Kinsoku shori. Includes CJK
/// closing punctuation/brackets and ASCII closing punctuation.
const KINSOKU_NO_START: &[char] = &[
    ',', '.', ';', ':', '?', '!', ')', ']', '}',
    '\u{00b7}', // middle dot (used in some CJK tables)
    '\u{2019}', // ’
    '\u{201d}', // ”
    '\u{2025}', // ‥
    '\u{2026}', // …
    '\u{3001}', // 、
    '\u{3002}', // 。
    '\u{3009}', // 〉
    '\u{300b}', // 》
    '\u{300d}', // 」
    '\u{300f}', // 』
    '\u{3011}', // 】
    '\u{3015}', // 〕
    '\u{3017}', // 〗
    '\u{3019}', // 〙
    '\u{301b}', // 〛
    '\u{3005}', // 々
    '\u{309d}', // ゝ
    '\u{309e}', // ゞ
    '\u{30fb}', // ・
    '\u{30fc}', // ー
    '\u{ff01}', // ！
    '\u{ff03}', // ＃
    '\u{ff05}', // ％
    '\u{ff06}', // ＆
    '\u{ff09}', // ）
    '\u{ff0a}', // ＊
    '\u{ff0b}', // ＋
    '\u{ff0c}', // ，
    '\u{ff0d}', // －
    '\u{ff0e}', // ．
    '\u{ff1a}', // ：
    '\u{ff1b}', // ；
    '\u{ff1c}', // ＜
    '\u{ff1d}', // ＝
    '\u{ff1e}', // ＞
    '\u{ff1f}', // ？
    '\u{ff20}', // ＠
    '\u{ff3d}', // ］
    '\u{ff5d}', // ｝
    '\u{ff5e}', // ～
];

/// Characters that may not end a line under Kinsoku shori. Includes CJK
/// opening brackets and quotation marks plus ASCII opening brackets and
/// full-width currency prefixes.
const KINSOKU_NO_END: &[char] = &[
    '(', '[', '{', '\u{2018}', // ‘
    '\u{201c}', // “
    '\u{3008}', // 〈
    '\u{300a}', // 《
    '\u{300c}', // 「
    '\u{300e}', // 『
    '\u{3010}', // 【
    '\u{3014}', // 〔
    '\u{3016}', // 〖
    '\u{3018}', // 〘
    '\u{301a}', // 〚
    '\u{ff08}', // （
    '\u{ff3b}', // ［
    '\u{ff5b}', // ｛
    '\u{ff04}', // ＄
    '\u{ffe5}', // ￥
];

/// Whether `ch` is a wide/full-width CJK character used for East Asian font
/// selection and CJK line breaking.
pub fn is_east_asian_wide(ch: char) -> bool {
    matches!(
        ch,
        '\u{1100}'..='\u{115f}'
            | '\u{2e80}'..='\u{303e}'
            | '\u{3041}'..='\u{33ff}'
            | '\u{3400}'..='\u{4dbf}'
            | '\u{4e00}'..='\u{9fff}'
            | '\u{a000}'..='\u{a4cf}'
            | '\u{ac00}'..='\u{d7a3}'
            | '\u{f900}'..='\u{faff}'
            | '\u{fe10}'..='\u{fe19}'
            | '\u{fe30}'..='\u{fe6f}'
            | '\u{ff00}'..='\u{ff60}'
            | '\u{ffe0}'..='\u{ffe6}'
            | '\u{20000}'..='\u{2fffd}'
            | '\u{30000}'..='\u{3fffd}'
    )
}

/// Whether Kinsoku shori forbids starting a line with `ch` (closing
/// punctuation, closing brackets, trailing marks).
pub fn kinsoku_forbids_line_start(ch: char) -> bool {
    KINSOKU_NO_START.contains(&ch)
}

/// Whether Kinsoku shori forbids ending a line with `ch` (opening punctuation
/// or opening brackets).
pub fn kinsoku_forbids_line_end(ch: char) -> bool {
    KINSOKU_NO_END.contains(&ch)
}

fn is_ascii_closing(ch: char) -> bool {
    matches!(ch, ',' | '.' | ';' | ':' | '?' | '!' | ')' | ']' | '}')
}

fn is_ascii_opening(ch: char) -> bool {
    matches!(ch, '(' | '[' | '{')
}

// Keep East Asian font selection for these marks, but ignore the advance
// assigned by scalar font metrics. U+309B and U+309C are spacing forms.
pub(crate) fn is_combining_kana_mark(ch: char) -> bool {
    matches!(ch, '\u{3099}' | '\u{309a}')
}

/// Whether a line may break between `left` and `right`.
pub(crate) fn may_break_between(left: &Glyph, right: &Glyph, kinsoku: bool) -> bool {
    if right.is_space || is_combining_kana_mark(right.ch) {
        return false;
    }
    if kinsoku && (kinsoku_forbids_line_start(right.ch) || kinsoku_forbids_line_end(left.ch)) {
        return false;
    }
    if is_ascii_closing(right.ch) || is_ascii_opening(left.ch) {
        return false;
    }
    if left.is_space {
        return true;
    }
    if left.is_wide && right.is_wide {
        return true;
    }
    if left.is_wide != right.is_wide {
        return true;
    }
    // Latin/other runs keep words together except after explicit separators.
    matches!(left.ch, '-' | '\u{2010}' | '\u{2013}' | '/')
}

/// Width of `glyphs[start..end]` excluding trailing spaces. Trailing spaces
/// hang at the line end and do not force a wrap; leading spaces are included
/// once a non-space follows them.
pub(crate) fn trimmed_width(glyphs: &[Glyph], start: usize, end: usize) -> i64 {
    let mut total = 0i64;
    let mut last_non_space = 0i64;
    for glyph in glyphs.iter().take(end).skip(start) {
        if is_combining_kana_mark(glyph.ch) {
            continue;
        }
        total += i64::from(glyph.advance_twips);
        if !glyph.is_space {
            last_non_space = total;
        }
    }
    last_non_space
}

/// Text of `glyphs[start..end]`.
pub(crate) fn line_text(glyphs: &[Glyph], start: usize, end: usize) -> String {
    let mut out = String::new();
    for glyph in glyphs.iter().take(end).skip(start) {
        out.push(glyph.ch);
    }
    out
}

fn boundary_is_kinsoku_safe(glyphs: &[Glyph], start: usize, end: usize, kinsoku: bool) -> bool {
    // Emergency breaks can bypass may_break_between.
    if glyphs
        .get(end)
        .is_some_and(|g| is_combining_kana_mark(g.ch))
    {
        return false;
    }
    if !kinsoku {
        return true;
    }
    // Spaces hang at the line end or lead the next line, so a break next to
    // them still must not expose opening/closing punctuation at the visible
    // line edge.
    let ends_safely = glyphs[start..end]
        .iter()
        .rev()
        .find(|glyph| !glyph.is_space && !is_combining_kana_mark(glyph.ch))
        .is_none_or(|glyph| !kinsoku_forbids_line_end(glyph.ch));
    let starts_safely = glyphs[end..]
        .iter()
        .find(|glyph| !glyph.is_space && !is_combining_kana_mark(glyph.ch))
        .is_none_or(|glyph| !kinsoku_forbids_line_start(glyph.ch));
    ends_safely && starts_safely
}

/// Choose the exclusive end index of one wrapped line starting at `start`.
///
/// Prefers the latest legal break position whose trimmed width fits
/// `available_width`. When no legal break fits (for example a Latin word wider
/// than the line), falls back to the largest fitting character boundary while
/// still avoiding Kinsoku line-start/line-end violations where possible. If an
/// extreme width leaves a single opening punctuation mark at the line end or a
/// closing punctuation mark at the next line start, the line is allowed to
/// overflow by the smallest number of glyphs that restores Kinsoku; if even
/// that is impossible it advances one base with its attached marks.
pub(crate) fn choose_line_end(
    glyphs: &[Glyph],
    start: usize,
    available_width: i64,
    kinsoku: bool,
) -> usize {
    let length = glyphs.len();
    if start >= length {
        return start;
    }
    let mut total = 0i64;
    let mut last_non_space = 0i64;
    let mut best_legal: Option<usize> = None;
    let mut max_fitting: usize = start;
    let mut base = &glyphs[start];
    for end in (start + 1)..=length {
        let glyph = &glyphs[end - 1];
        if !is_combining_kana_mark(glyph.ch) {
            base = glyph;
            total += i64::from(glyph.advance_twips);
            if !glyph.is_space {
                last_non_space = total;
            }
        }
        if last_non_space > available_width {
            break;
        }
        max_fitting = end;
        if end == length
            || (may_break_between(base, &glyphs[end], kinsoku)
                && boundary_is_kinsoku_safe(glyphs, start, end, kinsoku))
        {
            best_legal = Some(end);
        }
    }
    if let Some(end) = best_legal {
        return end;
    }
    // Even an oversized first glyph must advance with all its marks.
    let mut first_end = start + 1;
    while first_end < length && is_combining_kana_mark(glyphs[first_end].ch) {
        first_end += 1;
    }
    let fitting_end = max_fitting.max(first_end);
    for end in (first_end..=fitting_end).rev() {
        if boundary_is_kinsoku_safe(glyphs, start, end, kinsoku) {
            return end;
        }
    }
    // No fitting boundary satisfies Kinsoku. Extend past the line width by the
    // smallest number of glyphs that restores both boundary rules.
    for end in (fitting_end + 1)..=length {
        if boundary_is_kinsoku_safe(glyphs, start, end, kinsoku) {
            return end;
        }
    }
    first_end
}

#[cfg(test)]
mod tests {
    use super::*;

    fn glyph(ch: char, advance: i32) -> Glyph {
        Glyph {
            ch,
            advance_twips: advance,
            ascent_twips: 800,
            descent_twips: 200,
            line_gap_twips: 0,
            is_space: matches!(ch, ' ' | '\t' | '\u{3000}'),
            is_wide: is_east_asian_wide(ch),
        }
    }

    fn wrapped_ranges(text: &str, width_twips: i32) -> Vec<String> {
        let glyphs: Vec<Glyph> = text.chars().map(|ch| glyph(ch, 100)).collect();
        let mut ranges = Vec::new();
        let mut start = 0;
        while start < glyphs.len() {
            let end = choose_line_end(&glyphs, start, i64::from(width_twips), true);
            ranges.push(line_text(&glyphs, start, end));
            start = end;
        }
        ranges
    }

    #[test]
    fn kinsoku_character_classes_cover_common_punctuation() {
        for ch in [
            '。', '、', '，', '」', '）', '！', '？', '〉', ',', '.', ')',
        ] {
            assert!(kinsoku_forbids_line_start(ch), "no-start {ch}");
        }
        for ch in ['（', '「', '《', '【', '“', '(', '[', '＄', '￥'] {
            assert!(kinsoku_forbids_line_end(ch), "no-end {ch}");
        }
        for ch in ['＄', '￥'] {
            assert!(!kinsoku_forbids_line_start(ch), "not no-start {ch}");
        }
        assert!(!kinsoku_forbids_line_start('中'));
        assert!(!kinsoku_forbids_line_end('中'));
        assert!(is_east_asian_wide('中'));
        assert!(is_east_asian_wide('，'));
        assert!(!is_east_asian_wide('A'));
    }

    #[test]
    fn wide_characters_break_between_characters_but_latin_words_stay_together() {
        assert_eq!(
            wrapped_ranges("中文字", 200),
            vec!["中文".to_string(), "字".to_string()]
        );
        assert_eq!(
            wrapped_ranges("hello world", 500),
            vec!["hello ".to_string(), "world".to_string()]
        );
    }

    #[test]
    fn combining_kana_marks_share_the_base_cell_even_on_emergency_breaks() {
        for (base, mark) in [('か', '\u{3099}'), ('ハ', '\u{309a}')] {
            // Synthetic CJK metrics give every scalar a full em.
            let glyphs = [glyph(base, 100), glyph(mark, 100), glyph('次', 100)];
            for kinsoku in [true, false] {
                assert!(!may_break_between(&glyphs[0], &glyphs[1], kinsoku));
                for width in [50, 100] {
                    let end = choose_line_end(&glyphs, 0, width, kinsoku);
                    assert_eq!(end, 2);
                    assert_eq!(line_text(&glyphs, 0, end), format!("{base}{mark}"));
                    assert_eq!(trimmed_width(&glyphs, 0, end), 100);
                }
                assert_eq!(choose_line_end(&glyphs, 0, 200, kinsoku), 3);
            }
        }
    }

    #[test]
    fn kinsoku_backtracking_preserves_kana_clusters_and_spacing_marks() {
        // Neither side of the kana is legal, so the closing mark must hang.
        assert_eq!(wrapped_ranges("（か\u{3099}。", 200), ["（か\u{3099}。"]);
        assert_eq!(
            wrapped_ranges("前か\u{3099}\u{309a}次", 100),
            ["前", "か\u{3099}\u{309a}", "次"]
        );
        assert_eq!(
            wrapped_ranges("か\u{309b}\u{309c}", 100),
            ["か", "\u{309b}", "\u{309c}"]
        );
    }

    #[test]
    fn kinsoku_pushes_closing_punctuation_with_previous_character() {
        // "中文。" with width 200 (2 glyphs): breaking after "文" would start
        // the next line with "。", which Kinsoku forbids, so "中" wraps alone
        // and "文。" moves together.
        assert_eq!(
            wrapped_ranges("中文。", 200),
            vec!["中".to_string(), "文。".to_string()]
        );
    }

    #[test]
    fn kinsoku_line_start_rules_apply_immediately_after_a_space() {
        assert_eq!(
            wrapped_ranges("中文 。", 200),
            vec!["中".to_string(), "文 。".to_string()]
        );
        assert_eq!(
            wrapped_ranges("abc )", 420),
            vec!["ab".to_string(), "c )".to_string()]
        );
        let space = glyph(' ', 100);
        let closing = glyph(')', 100);
        assert!(!may_break_between(&space, &closing, true));
        assert!(!may_break_between(&space, &closing, false));
    }

    #[test]
    fn kinsoku_boundary_checks_skip_spaces_and_ignore_previous_lines() {
        assert_eq!(
            wrapped_ranges("合同（ 甲方", 420),
            vec!["合同".to_string(), "（ 甲方".to_string()]
        );
        assert_eq!(
            wrapped_ranges("金额￥ 100", 500),
            vec!["金额".to_string(), "￥ 100".to_string()]
        );
        assert_eq!(
            wrapped_ranges("foo ( bar", 500),
            vec!["foo ".to_string(), "( bar".to_string()]
        );
        // A line consisting only of spaces must not inherit the opening
        // punctuation that ended an earlier line when scanning backwards.
        let glyphs = vec![glyph('（', 100), glyph(' ', 100), glyph('a', 100)];
        assert!(boundary_is_kinsoku_safe(&glyphs, 1, 2, true));
    }

    #[test]
    fn kinsoku_currency_prefixes_cannot_end_a_line() {
        assert_eq!(
            wrapped_ranges("金额￥100", 480),
            vec!["金额".to_string(), "￥100".to_string()]
        );
        assert!(kinsoku_forbids_line_end('￥'));
        assert!(!kinsoku_forbids_line_start('￥'));
        assert!(kinsoku_forbids_line_end('＄'));
        assert!(!kinsoku_forbids_line_start('＄'));
    }

    #[test]
    fn kinsoku_break_before_opening_punctuation_is_allowed() {
        // It is legal to move an opening bracket to the next line; only
        // trailing it at the end of a line is forbidden.
        assert_eq!(
            wrapped_ranges("中文（续", 200),
            vec!["中文".to_string(), "（续".to_string()]
        );
        assert_eq!(
            wrapped_ranges("中（续", 200),
            vec!["中".to_string(), "（续".to_string()]
        );
    }

    #[test]
    fn kinsoku_never_leaves_an_opening_punctuation_at_line_end() {
        // Width 50 can hold only one 100-twip glyph; Kinsoku extends the line
        // by the following character instead of ending on an opening bracket.
        let glyphs: Vec<Glyph> = "中（续".chars().map(|ch| glyph(ch, 100)).collect();
        let first = choose_line_end(&glyphs, 0, 50, true);
        assert_eq!(line_text(&glyphs, 0, first), "中");
        let second = choose_line_end(&glyphs, first, 50, true);
        assert!(
            !kinsoku_forbids_line_end(
                line_text(&glyphs, first, second)
                    .chars()
                    .last()
                    .unwrap_or('中')
            ),
            "line must not end with opening punctuation"
        );
        assert_eq!(line_text(&glyphs, first, second), "（续");
    }

    #[test]
    fn oversized_latin_word_breaks_at_character_boundary() {
        let glyphs: Vec<Glyph> = "abcdef".chars().map(|ch| glyph(ch, 100)).collect();
        let end = choose_line_end(&glyphs, 0, 200, true);
        assert_eq!(end, 2);
        let end = choose_line_end(&glyphs, 2, 200, true);
        assert_eq!(end, 4);
        let end = choose_line_end(&glyphs, 4, 200, true);
        assert_eq!(end, 6);
    }

    #[test]
    fn oversized_single_glyph_always_advances() {
        let glyphs = vec![glyph('中', 5000)];
        assert_eq!(choose_line_end(&glyphs, 0, 100, true), 1);
    }

    #[test]
    fn kinsoku_can_be_disabled_per_paragraph() {
        // With Kinsoku disabled a closing punctuation mark may start a line.
        let glyphs: Vec<Glyph> = "甲乙。".chars().map(|ch| glyph(ch, 100)).collect();
        assert_eq!(choose_line_end(&glyphs, 0, 200, false), 2);
    }
}
