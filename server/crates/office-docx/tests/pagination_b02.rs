//! B02 (#1024) deterministic fixed-font CJK/Latin pagination acceptance and
//! regression tests.
//!
//! All inputs are synthetic: no real documents, fonts, network, database,
//! credential or native Word process is involved. The tests pin line breaking,
//! Kinsoku boundaries, widow/orphan and keep semantics, multi-section geometry,
//! headers/footers, page numbering fields, missing-font diagnostics and
//! automatic reflow after paragraph insertion/deletion.

mod support;

use std::time::{Duration, Instant};

use setjoin_office_docx::pagination::{
    is_east_asian_wide, kinsoku_forbids_line_end, kinsoku_forbids_line_start, Alignment,
    FontMetricsTable, FontSlot, HeaderFooterBinding, HeaderFooterContent, HeaderFooterVariant,
    LayoutConfig, LayoutDiagnostic, LayoutDocument, LayoutError, LayoutParagraph, LayoutRun,
    LineSpacing, Margins, MissingFont, Orientation, PageField, PageNumbering, PageStartCause,
    PaperSize, Rect, Section, BUILTIN_FALLBACK_LABEL, SYNTHETIC_CJK_FONT, SYNTHETIC_LATIN_FONT,
};
use setjoin_office_docx::{Document, ParagraphFormat, RunDraft};
use support::{contract_body, package_with_body, package_with_parts, paragraph_texts, WML};

const LATIN: &str = SYNTHETIC_LATIN_FONT;
const CJK: &str = SYNTHETIC_CJK_FONT;

fn metrics() -> FontMetricsTable {
    FontMetricsTable::synthetic()
}

/// 12 pt default size: synthetic Latin default glyph = 120 twips, space = 60
/// twips, synthetic CJK full-width glyph = 240 twips, natural line = 240 twips.
fn config() -> LayoutConfig {
    LayoutConfig::default().with_default_font_size_half_points(24)
}

fn mixed_run(text: &str) -> LayoutRun {
    LayoutRun::plain(text)
        .with_latin_font(LATIN)
        .with_east_asian_font(CJK)
        .with_size_half_points(24)
}

fn mixed_paragraph(text: &str) -> LayoutParagraph {
    LayoutParagraph::new(vec![mixed_run(text)])
}

fn custom_page(width_twips: i32, height_twips: i32) -> Section {
    let (short, long, orientation) = if width_twips <= height_twips {
        (width_twips, height_twips, Orientation::Portrait)
    } else {
        (height_twips, width_twips, Orientation::Landscape)
    };
    Section::new(
        PaperSize::Custom {
            width_twips: short,
            height_twips: long,
        },
        orientation,
    )
}

/// Page with 100-twip margins, no header/footer reservation, body width
/// `content_width` and body height `body_height`.
fn simple_section(content_width: i32, body_height: i32) -> Section {
    custom_page(content_width + 200, body_height + 200)
        .with_margins(Margins::all(100))
        .with_header_footer_heights(0, 0)
        .with_header_footer_distances(0, 0)
}

fn page_line_texts(layout: &setjoin_office_docx::pagination::Layout, page: usize) -> Vec<String> {
    layout.pages[page].lines_text()
}

fn labeled_footer(label: &str) -> HeaderFooterContent {
    HeaderFooterContent::text(label)
        .with_text(" p")
        .with_field(PageField::PageNumber)
        .with_text("/")
        .with_field(PageField::TotalPages)
        .with_text(" s")
        .with_field(PageField::SectionPageNumber)
        .with_text("/")
        .with_field(PageField::SectionPages)
}

#[test]
fn kinsoku_boundaries_prevent_forbidden_line_breaks() {
    let section = simple_section(480, 3000);
    let table = metrics();
    let cfg = config();

    // Width 480 holds two CJK glyphs. Breaking before "。" would leave the
    // closing punctuation at line start, so "中" wraps alone and "文。" stays.
    let mut document = LayoutDocument::new(section.clone());
    document.append_paragraph(mixed_paragraph("中文。"));
    let layout = document
        .layout(&table, &cfg)
        .expect("kinsoku closing layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["中", "文。"]);
    assert_eq!(layout.pages[0].lines.len(), 2);
    assert_eq!(layout.paragraphs[0].line_count, 2);

    // Width 720 holds three CJK glyphs, so "（" fits on line 1 by raw width.
    // With Kinsoku it moves to line 2; without Kinsoku it stays on line 1.
    let opening_section = simple_section(720, 3000);
    let mut document = LayoutDocument::new(opening_section.clone());
    document.append_paragraph(mixed_paragraph("中文（续").with_kinsoku(true));
    let layout = document
        .layout(&table, &cfg)
        .expect("kinsoku opening layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["中文", "（续"]);
    let mut document = LayoutDocument::new(opening_section);
    document.append_paragraph(mixed_paragraph("中文（续").with_kinsoku(false));
    let layout = document
        .layout(&table, &cfg)
        .expect("kinsoku opening disabled layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["中文（", "续"]);

    // A mixed contract paragraph keeps Kinsoku on every wrapped boundary.
    // Width 720 holds "甲方（" by raw width, so "（" is a real Kinsoku choice.
    let mut document = LayoutDocument::new(simple_section(720, 4000));
    document.append_paragraph(mixed_paragraph(
        "甲方（Party A）：星河科技有限公司。Contract 2024。",
    ));
    let layout = document
        .layout(&table, &cfg)
        .expect("mixed contract layout");
    let page_lines = &layout.pages[0].lines;
    assert!(page_lines.len() > 2);
    assert_eq!(page_lines[0].text, "甲方");
    assert!(page_lines[1].text.starts_with('（'));
    for (index, line) in page_lines.iter().enumerate() {
        let chars: Vec<char> = line.text.chars().collect();
        if index > 0 {
            if let Some(first) = chars.first() {
                assert!(
                    !kinsoku_forbids_line_start(*first),
                    "line {index} starts with forbidden punctuation: {:?}",
                    line.text
                );
            }
        }
        if let Some(last) = chars.last() {
            assert!(
                !kinsoku_forbids_line_end(*last),
                "line {index} ends with forbidden punctuation: {:?}",
                line.text
            );
        }
    }
    let mut document = LayoutDocument::new(simple_section(720, 4000));
    document.append_paragraph(
        mixed_paragraph("甲方（Party A）：星河科技有限公司。Contract 2024。").with_kinsoku(false),
    );
    let layout = document
        .layout(&table, &cfg)
        .expect("mixed contract disabled layout");
    assert_eq!(
        layout.pages[0].lines[0].text, "甲方（",
        "without Kinsoku the fitting opening bracket stays on line 1"
    );

    // Kinsoku can be disabled per paragraph; then "。" may start a line.
    let mut document = LayoutDocument::new(section);
    document.append_paragraph(mixed_paragraph("甲乙。").with_kinsoku(false));
    let layout = document
        .layout(&table, &cfg)
        .expect("kinsoku disabled layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["甲乙", "。"]);
}

#[test]
fn kinsoku_enforces_closing_and_currency_rules_across_spaces() {
    let table = metrics();
    let cfg = config();

    // "中文 。": breaking after the space would start the next line
    // with "。", so "中" wraps alone and "文 。" stays together.
    let mut document = LayoutDocument::new(simple_section(480, 3000));
    document.append_paragraph(mixed_paragraph("中文 。"));
    let layout = document.layout(&table, &cfg).expect("kinsoku space layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["中", "文 。"]);

    // "abc )": ASCII closing punctuation may not start a line even after a
    // space, so the wrap must not split after the space.
    let mut document = LayoutDocument::new(simple_section(420, 3000));
    document.append_paragraph(mixed_paragraph("abc )"));
    let layout = document.layout(&table, &cfg).expect("ascii space layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["ab", "c )"]);
    for page in &layout.pages {
        for line in &page.lines {
            if let Some(first) = line.text.trim_start().chars().next() {
                assert!(
                    !kinsoku_forbids_line_start(first),
                    "line starts with forbidden punctuation: {:?}",
                    line.text
                );
                assert_ne!(first, ')', "line starts with ASCII closing bracket");
            }
        }
    }

    // "合同（ 甲方": width 780 fits "合同（ " by raw width, but a break after
    // the space would strand the opening bracket at line end, so the break
    // moves before "（".
    let mut document = LayoutDocument::new(simple_section(780, 3000));
    document.append_paragraph(mixed_paragraph("合同（ 甲方"));
    let layout = document
        .layout(&table, &cfg)
        .expect("kinsoku opening space layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["合同", "（ 甲方"]);
    let mut document = LayoutDocument::new(simple_section(780, 3000));
    document.append_paragraph(mixed_paragraph("合同（ 甲方").with_kinsoku(false));
    let layout = document
        .layout(&table, &cfg)
        .expect("kinsoku opening space disabled layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["合同（ ", "甲方"]);

    // Full-width currency prefixes stay with the following amount instead of
    // being stranded at the end of a line. Width 720 holds "金额￥" and
    // "金额＄" by raw width, so Kinsoku alone decides the break.
    for prefix in ['￥', '＄'] {
        assert!(kinsoku_forbids_line_end(prefix));
        assert!(!kinsoku_forbids_line_start(prefix));
        let text = format!("金额{prefix}100");
        let mut document = LayoutDocument::new(simple_section(720, 3000));
        document.append_paragraph(mixed_paragraph(&text).with_kinsoku(true));
        let layout = document
            .layout(&table, &cfg)
            .expect("currency prefix layout");
        assert_eq!(
            page_line_texts(&layout, 0),
            vec!["金额".to_string(), format!("{prefix}100")]
        );
        assert!(
            !layout.pages[0]
                .lines
                .iter()
                .any(|line| line.text.ends_with(prefix)),
            "currency prefix must not end a line"
        );
        let mut document = LayoutDocument::new(simple_section(720, 3000));
        document.append_paragraph(mixed_paragraph(&text).with_kinsoku(false));
        let layout = document
            .layout(&table, &cfg)
            .expect("currency prefix disabled layout");
        assert_eq!(
            page_line_texts(&layout, 0),
            vec![format!("金额{prefix}"), "100".to_string()]
        );
        assert!(
            layout.pages[0].lines[0].text.ends_with(prefix),
            "without Kinsoku the fitting currency prefix stays on line 1"
        );
    }

    // "〉" is a closing bracket matching the "〈" opening-bracket rule.
    assert!(kinsoku_forbids_line_start('〉'));
    let mut document = LayoutDocument::new(simple_section(480, 3000));
    document.append_paragraph(mixed_paragraph("中文〉"));
    let layout = document
        .layout(&table, &cfg)
        .expect("rangle kinsoku layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["中", "文〉"]);
}

#[test]
fn latin_words_wrap_at_spaces_and_oversized_words_break_cleanly() {
    let table = metrics();
    let cfg = config();

    let mut document = LayoutDocument::new(simple_section(800, 3000));
    document.append_paragraph(mixed_paragraph("alpha beta gamma"));
    let layout = document.layout(&table, &cfg).expect("latin word layout");
    let lines = &layout.pages[0].lines;
    let trimmed: Vec<&str> = lines.iter().map(|line| line.text.trim_end()).collect();
    assert_eq!(trimmed, vec!["alpha", "beta", "gamma"]);
    assert_eq!(lines[0].width_twips, 540);
    assert_eq!(lines[1].width_twips, 480);
    assert_eq!(lines[2].width_twips, 744);
    assert_eq!(
        lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<String>(),
        "alpha beta gamma"
    );

    // A word wider than the line breaks at character boundaries.
    let mut document = LayoutDocument::new(simple_section(240, 3000));
    document.append_paragraph(mixed_paragraph("abcdef"));
    let layout = document
        .layout(&table, &cfg)
        .expect("oversized word layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["ab", "cd", "ef"]);

    // CJK/Latin mixes break between scripts at legal boundaries.
    let mut document = LayoutDocument::new(simple_section(480, 3000));
    document.append_paragraph(mixed_paragraph("中文ABC汉字"));
    let layout = document.layout(&table, &cfg).expect("mixed script layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["中文", "ABC", "汉字"]);
}

#[test]
fn overflow_keeps_hanging_spaces_with_the_visible_text_across_reflow() -> Result<(), LayoutError> {
    let table = metrics();
    let cfg = config();
    let mut document = LayoutDocument::new(simple_section(1, 240));
    let text = "甲。 \tAB\u{3000}乙 ";
    let paragraph = mixed_paragraph(text).with_line_spacing(LineSpacing::ExactTwips(240));
    document.append_paragraph(paragraph);

    // One line per page. The full stop must stay with 甲 even when
    // only 甲 fits. At full width the tab advances from 540 to 840 twips.
    for (width, expected) in [
        (
            1,
            vec![
                ("甲。 \t", 480),
                ("A", 120),
                ("B\u{3000}", 120),
                ("乙 ", 240),
            ],
        ),
        (
            240,
            vec![("甲。 \t", 480), ("AB\u{3000}", 240), ("乙 ", 240)],
        ),
        (1560, vec![(text, 1560)]),
    ] {
        document.sections_mut()[0] = simple_section(width, 240);
        let layout = document.layout(&table, &cfg)?;
        let lines: Vec<_> = layout
            .lines_for_paragraph(0)
            .into_iter()
            .map(|line| (line.text.as_str(), line.width_twips))
            .collect();
        assert_eq!(lines, expected, "body width {width}");
        assert_eq!(layout.page_count(), expected.len());
        assert_eq!(layout.text_by_page().concat(), text);
        assert_eq!(layout, document.layout(&table, &cfg)?);
    }
    Ok(())
}

#[test]
fn empty_lines_require_positive_body_and_paragraph_widths() -> Result<(), LayoutError> {
    let table = metrics();
    let cfg = config();
    for width in [0, -1] {
        let document = LayoutDocument::new(simple_section(width, 240));
        assert!(matches!(
            document.layout(&table, &cfg),
            Err(LayoutError::InvalidSection {
                section_index: 0,
                ..
            })
        ));
    }
    for (left, right, first) in [(0, 0, 1), (1, 0, -1), (i32::MAX, i32::MAX, 0)] {
        let mut document = LayoutDocument::new(simple_section(1, 240));
        document.append_paragraph(LayoutParagraph::new(vec![]).with_indents(left, right, first));
        assert!(matches!(
            document.layout(&table, &cfg),
            Err(LayoutError::InvalidParagraph {
                paragraph_index: 0,
                ..
            })
        ));
    }

    let mut document = LayoutDocument::new(simple_section(1, 240));
    document.append_paragraph(LayoutParagraph::new(vec![]));
    document.append_paragraph(LayoutParagraph::text("A \n"));
    let layout = document.layout(&table, &cfg)?;
    assert_eq!(layout.text_by_page(), ["", "A ", ""]);
    assert_eq!(layout.paragraph_page_range(1), Some((1, 2)));
    assert!(layout.diagnostics.is_empty());
    Ok(())
}

#[test]
fn line_spacing_paragraph_spacing_indents_and_alignment_geometry() {
    let table = metrics();
    let cfg = config();
    let section = simple_section(2000, 2800);
    let mut document = LayoutDocument::new(section);

    let first = LayoutParagraph::new(vec![mixed_run("a\nb")])
        .with_spacing(999, 150)
        .with_line_spacing(LineSpacing::ExactTwips(300));
    let second = LayoutParagraph::new(vec![mixed_run("c\nd")])
        .with_spacing(100, 0)
        .with_indents(300, 200, 200)
        .with_line_spacing(LineSpacing::ExactTwips(200));
    document.append_paragraph(first);
    document.append_paragraph(second);
    let layout = document
        .layout(&table, &cfg)
        .expect("spacing and indent layout");
    assert_eq!(layout.page_count(), 1);
    let lines = &layout.pages[0].lines;
    assert_eq!(lines.len(), 4);

    // Spacing before the first paragraph is suppressed at the page top.
    assert_eq!(lines[0].y_twips, 100);
    assert_eq!(lines[0].height_twips, 300);
    assert_eq!(lines[0].baseline_y_twips, 100 + 192);
    assert_eq!(lines[1].y_twips, 400);
    // Adjacent paragraph spacing collapses to max(150, 100) = 150 twips.
    assert_eq!(lines[2].y_twips, 850);
    assert_eq!(lines[3].y_twips, 1050);
    // First-line indent adds to the left indent; following lines do not.
    assert_eq!(lines[2].x_twips, 100 + 300 + 200);
    assert_eq!(lines[3].x_twips, 100 + 300);

    // Alignment geometry for a 120-twip Latin line in a 2000-twip body.
    let mut document = LayoutDocument::new(simple_section(2000, 2000));
    document.append_paragraph(mixed_paragraph("a").with_alignment(Alignment::Center));
    document.append_paragraph(mixed_paragraph("a").with_alignment(Alignment::Right));
    document.append_paragraph(mixed_paragraph("a").with_alignment(Alignment::Justified));
    let layout = document.layout(&table, &cfg).expect("alignment layout");
    let lines = &layout.pages[0].lines;
    assert_eq!(lines[0].x_twips, 100 + (2000 - 120) / 2);
    assert_eq!(lines[1].x_twips, 100 + 2000 - 120);
    assert_eq!(lines[2].x_twips, 100);

    // Line spacing rules: natural 240 twips; 150% = 360, at-least 300 = 300,
    // exact 500 = 500.
    let mut document = LayoutDocument::new(simple_section(2000, 3000));
    document.append_paragraph(mixed_paragraph("x").with_line_spacing(LineSpacing::Percent(150)));
    document
        .append_paragraph(mixed_paragraph("x").with_line_spacing(LineSpacing::AtLeastTwips(300)));
    document.append_paragraph(mixed_paragraph("x").with_line_spacing(LineSpacing::ExactTwips(500)));
    let layout = document.layout(&table, &cfg).expect("line spacing layout");
    let heights: Vec<i32> = layout.pages[0]
        .lines
        .iter()
        .map(|line| line.height_twips)
        .collect();
    assert_eq!(heights, vec![360, 300, 500]);
}

#[test]
fn widow_orphan_keep_lines_and_keep_with_next_control_page_breaks() {
    let table = metrics();
    let cfg = config();
    // Body height = four natural 240-twip lines.
    let section = simple_section(2000, 960);
    let five_lines = simple_section(2000, 1200);

    // Widow/orphan control moves a three-line paragraph whole rather than
    // leaving a single-line tail on the first page.
    let mut document = LayoutDocument::new(five_lines.clone());
    document.append_paragraph(mixed_paragraph("a\nb\nc"));
    document.append_paragraph(mixed_paragraph("d\ne\nf"));
    let layout = document.layout(&table, &cfg).expect("widow control layout");
    assert_eq!(layout.page_count(), 2);
    assert_eq!(page_line_texts(&layout, 0), vec!["a", "b", "c"]);
    assert_eq!(page_line_texts(&layout, 1), vec!["d", "e", "f"]);
    assert_eq!(layout.paragraphs[0].first_page_index, 0);
    assert_eq!(layout.paragraphs[0].last_page_index, 0);
    assert_eq!(layout.paragraphs[1].first_page_index, 1);
    assert_eq!(layout.paragraphs[1].last_page_index, 1);

    // With control disabled the same paragraph splits after the two fitting
    // lines, leaving a one-line tail on page 2.
    let mut document = LayoutDocument::new(five_lines.clone());
    document.append_paragraph(mixed_paragraph("a\nb\nc"));
    document.append_paragraph(mixed_paragraph("d\ne\nf").with_widow_orphan_control(false));
    let layout = document
        .layout(&table, &cfg)
        .expect("widow disabled layout");
    assert_eq!(layout.page_count(), 2);
    assert_eq!(page_line_texts(&layout, 0), vec!["a", "b", "c", "d", "e"]);
    assert_eq!(page_line_texts(&layout, 1), vec!["f"]);
    assert_eq!(layout.paragraphs[1].first_page_index, 0);
    assert_eq!(layout.paragraphs[1].last_page_index, 1);

    // Orphan prevention: only one line remains on page 1 for a four-line
    // paragraph, so it moves whole to page 2.
    let mut document = LayoutDocument::new(five_lines);
    document.append_paragraph(mixed_paragraph("a\nb\nc\nd"));
    document.append_paragraph(mixed_paragraph("e\nf\ng\nh"));
    let layout = document
        .layout(&table, &cfg)
        .expect("orphan control layout");
    assert_eq!(layout.page_count(), 2);
    assert_eq!(page_line_texts(&layout, 0), vec!["a", "b", "c", "d"]);
    assert_eq!(page_line_texts(&layout, 1), vec!["e", "f", "g", "h"]);

    // keep_lines_together keeps a four-line paragraph on one page even though
    // two lines would fit after the first paragraph.
    let mut document = LayoutDocument::new(section.clone());
    document.append_paragraph(mixed_paragraph("a\nb"));
    document.append_paragraph(mixed_paragraph("c\nd\ne\nf").with_keep_lines_together(true));
    let layout = document.layout(&table, &cfg).expect("keep lines layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["a", "b"]);
    assert_eq!(page_line_texts(&layout, 1), vec!["c", "d", "e", "f"]);
    let mut document = LayoutDocument::new(section.clone());
    document.append_paragraph(mixed_paragraph("a\nb"));
    document.append_paragraph(mixed_paragraph("c\nd\ne\nf"));
    let layout = document
        .layout(&table, &cfg)
        .expect("split four-line layout");
    assert_eq!(page_line_texts(&layout, 0), vec!["a", "b", "c", "d"]);
    assert_eq!(page_line_texts(&layout, 1), vec!["e", "f"]);

    // keep_with_next pulls the single-line paragraph to page 2 so it stays
    // with the first line of the following two-line paragraph.
    let mut document = LayoutDocument::new(section.clone());
    document.append_paragraph(mixed_paragraph("a\nb"));
    document.append_paragraph(mixed_paragraph("c").with_keep_with_next(true));
    document.append_paragraph(mixed_paragraph("d\ne"));
    let layout = document
        .layout(&table, &cfg)
        .expect("keep with next layout");
    assert_eq!(option_lines(&layout, 0), vec!["a", "b"]);
    assert_eq!(option_lines(&layout, 1), vec!["c", "d", "e"]);
    assert_eq!(layout.paragraphs[1].first_page_index, 1);
    assert_eq!(layout.paragraphs[2].first_page_index, 1);
    let mut document = LayoutDocument::new(section);
    document.append_paragraph(mixed_paragraph("a\nb"));
    document.append_paragraph(mixed_paragraph("c"));
    document.append_paragraph(mixed_paragraph("d\ne"));
    let layout = document
        .layout(&table, &cfg)
        .expect("unkept boundary layout");
    assert_eq!(option_lines(&layout, 0), vec!["a", "b", "c"]);
    assert_eq!(option_lines(&layout, 1), vec!["d", "e"]);
}

#[test]
fn widow_orphan_control_avoids_single_line_continuation_fragments() {
    let table = metrics();
    let cfg = config();
    // Body height 1000 with line heights 300, 300, 300, 300, 300, 500.
    // Greedy filling would choose 3 / 1 / 2 or 3 / 2 / 1 and strand a single
    // line, so widow/orphan feasibility requires the legal 2 / 2 / 2 split.
    let mut document = LayoutDocument::new(simple_section(2000, 1000));
    document.append_paragraph(LayoutParagraph::new(vec![
        mixed_run("a\nb\nc\nd\ne\n").with_size_half_points(30),
        mixed_run("f").with_size_half_points(50),
    ]));
    let layout = document
        .layout(&table, &cfg)
        .expect("widow fragment layout");
    assert_eq!(layout.page_count(), 3);
    assert_eq!(page_line_texts(&layout, 0), vec!["a", "b"]);
    assert_eq!(page_line_texts(&layout, 1), vec!["c", "d"]);
    assert_eq!(page_line_texts(&layout, 2), vec!["e", "f"]);
    let heights: Vec<Vec<i32>> = layout
        .pages
        .iter()
        .map(|page| page.lines.iter().map(|line| line.height_twips).collect())
        .collect();
    assert_eq!(
        heights,
        vec![vec![300, 300], vec![300, 300], vec![300, 500]]
    );
    for page in &layout.pages {
        assert_eq!(
            page.lines.len(),
            2,
            "no page may hold a single-line continuation fragment"
        );
    }
}

#[test]
fn large_exact_twips_paragraph_lays_out_in_linear_time_on_one_page() {
    let table = metrics();
    let cfg = config();
    // A4 body height is 13958 twips. 13,957 soft breaks produce 13,958 blank
    // lines at ExactTwips(1), exactly fitting one page. The former per-break
    // O(P^2) DP made this quadratic/cubic CPU work.
    let newlines = 13_957usize;
    let expected_lines = newlines + 1;
    let mut document = LayoutDocument::new(Section::a4());
    document.append_paragraph(
        mixed_paragraph(&"\n".repeat(newlines)).with_line_spacing(LineSpacing::ExactTwips(1)),
    );
    let started = Instant::now();
    let layout = document
        .layout(&table, &cfg)
        .expect("large exact-spacing paragraph layouts");
    let elapsed = started.elapsed();
    assert_eq!(layout.page_count(), 1);
    assert_eq!(layout.pages[0].lines.len(), expected_lines);
    assert_eq!(layout.paragraphs.len(), 1);
    assert_eq!(layout.paragraphs[0].line_count, expected_lines);
    assert_eq!(layout.paragraphs[0].first_page_index, 0);
    assert_eq!(layout.paragraphs[0].last_page_index, 0);
    assert!(
        elapsed < Duration::from_secs(1),
        "large ExactTwips(1) layout took {elapsed:?}, expected well under 1s"
    );
    eprintln!("large ExactTwips(1) paragraph ({expected_lines} lines) laid out in {elapsed:?}");
}

#[test]
fn widow_orphan_exact_boundary_splits_preserve_feasibility() {
    let table = metrics();
    let cfg = config();
    // Each line is ExactTwips(100) and the body holds exactly `capacity`
    // lines. Splits follow the greedy latest legal break under the exact
    // widow/orphan suffix feasibility rule; only an unpartitionable remainder
    // (capacity 2 with odd count) may fall back to a single line.
    let cases: &[(usize, usize, &[usize])] = &[
        (3, 2, &[2, 1]),
        (4, 2, &[2, 2]),
        (5, 2, &[2, 2, 1]),
        (6, 2, &[2, 2, 2]),
        (7, 2, &[2, 2, 2, 1]),
        (3, 3, &[3]),
        (4, 3, &[2, 2]),
        (5, 3, &[3, 2]),
        (6, 3, &[3, 3]),
        (7, 3, &[3, 2, 2]),
        (3, 4, &[3]),
        (4, 4, &[4]),
        (5, 4, &[3, 2]),
        (6, 4, &[4, 2]),
        (7, 4, &[4, 3]),
    ];
    for &(count, capacity, expected) in cases {
        let mut document = LayoutDocument::new(simple_section(2000, (capacity * 100) as i32));
        let text = (0..count)
            .map(|line| format!("l{line}"))
            .collect::<Vec<_>>()
            .join("\n");
        document.append_paragraph(
            mixed_paragraph(&text).with_line_spacing(LineSpacing::ExactTwips(100)),
        );
        let layout = document
            .layout(&table, &cfg)
            .unwrap_or_else(|error| panic!("count {count} capacity {capacity}: {error}"));
        let splits: Vec<usize> = layout.pages.iter().map(|page| page.lines.len()).collect();
        assert_eq!(
            splits, expected,
            "count {count} capacity {capacity} split mismatch"
        );
        assert_eq!(splits.iter().sum::<usize>(), count);
        if !(capacity == 2 && count % 2 == 1) {
            assert!(
                splits.iter().all(|&lines| lines >= 2),
                "unexpected single-line fragment for count {count} capacity {capacity}: {splits:?}"
            );
        }
    }
    assert_eq!(cases[3].2, &[2, 2, 2]);
}

fn option_lines(layout: &setjoin_office_docx::pagination::Layout, page: usize) -> Vec<String> {
    layout.pages[page].lines_text()
}

#[test]
fn missing_fonts_follow_first_use_across_wraps_and_hard_breaks() -> Result<(), LayoutError> {
    let cfg = config().with_fallback_font("AbsentFallback");
    let mut document = LayoutDocument::new(simple_section(480, 480));
    let paragraph = LayoutParagraph::new(vec![
        LayoutRun::plain("").with_latin_font("Unused"),
        LayoutRun::plain("甲AB乙\n丙CD丁")
            .with_east_asian_font(CJK)
            .with_font_slot(FontSlot::HighAnsi, LATIN),
        mixed_run("EF"),
    ])
    .with_line_spacing(LineSpacing::ExactTwips(240));
    document.append_paragraph(paragraph);

    let reference = document.layout(&metrics(), &cfg)?;
    assert!(reference.diagnostics.is_empty());
    assert_eq!(reference.text_by_page(), ["甲AB\n乙", "丙CD\n丁EF"]);
    let empty = FontMetricsTable::new();
    let layout = document.layout(&empty, &cfg)?;
    assert_eq!(layout.pages, reference.pages);
    assert_eq!(layout.paragraphs, reference.paragraphs);
    let warning = |run_index, slot, family: &str| {
        LayoutDiagnostic::MissingFont(MissingFont {
            paragraph_index: 0,
            run_index,
            slot,
            family: family.to_owned(),
            fallback: BUILTIN_FALLBACK_LABEL.to_owned(),
        })
    };
    assert_eq!(
        layout.diagnostics,
        [
            warning(1, FontSlot::EastAsia, CJK),
            warning(1, FontSlot::HighAnsi, LATIN),
            warning(2, FontSlot::Ascii, LATIN),
        ]
    );
    assert_eq!(layout, document.layout(&empty, &cfg)?);
    Ok(())
}

#[test]
fn missing_font_is_structured_diagnostic_without_substituted_page_breaks() {
    let table = metrics();
    let cfg = config();
    let section = Section::a4();

    let missing = LayoutParagraph::new(vec![
        LayoutRun::plain("AB")
            .with_latin_font("MissingLatin")
            .with_size_half_points(24),
        LayoutRun::plain("CD")
            .with_latin_font("MissingLatin")
            .with_size_half_points(24),
        LayoutRun::plain("中")
            .with_east_asian_font("MissingCjk")
            .with_size_half_points(24),
    ]);
    let mut document = LayoutDocument::new(section.clone());
    document.append_paragraph(missing);
    let layout = document.layout(&table, &cfg).expect("missing font layout");
    assert_eq!(layout.diagnostics.len(), 3);
    assert!(layout.has_missing_fonts());
    let diagnostics: Vec<&MissingFont> = layout.missing_fonts().collect();
    assert_eq!(
        diagnostics[0],
        &MissingFont {
            paragraph_index: 0,
            run_index: 0,
            slot: FontSlot::Ascii,
            family: "MissingLatin".to_string(),
            fallback: BUILTIN_FALLBACK_LABEL.to_string(),
        }
    );
    assert_eq!(diagnostics[1].run_index, 1);
    assert_eq!(diagnostics[1].slot, FontSlot::Ascii);
    assert_eq!(diagnostics[2].run_index, 2);
    assert_eq!(diagnostics[2].slot, FontSlot::EastAsia);
    assert_eq!(diagnostics[2].family, "MissingCjk");
    assert_eq!(layout.diagnostics[0].code(), "missing_font");
    assert_eq!(layout.diagnostics[0].missing_font(), Some(diagnostics[0]));

    // Same missing family requested in both slots emits both slot diagnostics.
    let mut document = LayoutDocument::new(section.clone());
    document.append_paragraph(LayoutParagraph::new(vec![LayoutRun::plain("A中")
        .with_latin_font("Ghost")
        .with_east_asian_font("Ghost")
        .with_size_half_points(24)]));
    let layout = document
        .layout(&table, &cfg)
        .expect("two slot missing layout");
    let slots: Vec<FontSlot> = layout.missing_fonts().map(|missing| missing.slot).collect();
    assert_eq!(slots, vec![FontSlot::Ascii, FontSlot::EastAsia]);

    // Reference document using the fallback metrics directly must paginate
    // identically; only diagnostics differ. No manual page break is injected.
    let mut missing_document = LayoutDocument::new(section.clone());
    for index in 0..4 {
        missing_document.append_paragraph(LayoutParagraph::new(vec![mixed_run_with(
            &format!("Clause {index}: 条款中文内容 and English text repeated for wrapping. "),
            "MissingLatin",
            "MissingCjk",
        )]));
    }
    let missing_layout = missing_document
        .layout(&table, &cfg)
        .expect("missing contract layout");
    assert!(missing_layout.has_missing_fonts());
    assert!(missing_layout
        .missing_fonts()
        .all(|missing| missing.fallback == BUILTIN_FALLBACK_LABEL));
    assert!(missing_layout
        .pages
        .iter()
        .all(|page| !matches!(page.start_cause, PageStartCause::PageBreakBefore)));

    let mut reference_document = LayoutDocument::new(section.clone());
    for index in 0..4 {
        reference_document.append_paragraph(mixed_paragraph(&format!(
            "Clause {index}: 条款中文内容 and English text repeated for wrapping. "
        )));
    }
    let reference_layout = reference_document
        .layout(&table, &cfg)
        .expect("reference layout");
    assert!(!reference_layout.has_missing_fonts());
    assert_eq!(missing_layout.pages, reference_layout.pages);
    assert_eq!(missing_layout.paragraphs, reference_layout.paragraphs);
    assert_eq!(missing_layout.diagnostics.len(), 8);

    // A configured fallback family is named in the diagnostic and used for
    // measurement.
    let configured = LayoutConfig::with_default_fonts(LATIN, CJK)
        .with_default_font_size_half_points(24)
        .with_fallback_font("SyntheticFallback");
    let mut table_with_fallback = metrics();
    table_with_fallback.insert("SyntheticFallback", synthetic_latin_for_test());
    let mut configured_doc = LayoutDocument::new(section);
    configured_doc.append_paragraph(LayoutParagraph::new(vec![LayoutRun::plain(
        "fallback text",
    )
    .with_latin_font("MissingConfigured")
    .with_size_half_points(24)]));
    let configured_layout = configured_doc
        .layout(&table_with_fallback, &configured)
        .expect("configured fallback layout");
    let missing = configured_layout
        .missing_fonts()
        .next()
        .expect("configured fallback diagnostic");
    assert_eq!(missing.family, "MissingConfigured");
    assert_eq!(missing.fallback, "SyntheticFallback");
    assert_eq!(configured_layout.page_count(), 1);
}

fn mixed_run_with(text: &str, latin: &str, east_asian: &str) -> LayoutRun {
    LayoutRun::plain(text)
        .with_latin_font(latin)
        .with_east_asian_font(east_asian)
        .with_size_half_points(24)
}

fn synthetic_latin_for_test() -> setjoin_office_docx::pagination::FontMetrics {
    setjoin_office_docx::pagination::synthetic_latin_metrics()
}

#[test]
fn loaded_metric_table_drives_measured_line_widths_and_breaks() {
    let table = FontMetricsTable::parse(
        "font ContractLatin units 1000 ascent 800 descent 200 gap 0 default 500\n\
         glyph ContractLatin U+0041 400\n\
         glyph ContractLatin U+0062 600\n\
         glyph ContractLatin U+0020 200\n\
         font ContractCjk units 1000 ascent 800 descent 200 gap 0 default 1000\n",
    )
    .expect("loaded metric table parses");
    let cfg = LayoutConfig::with_default_fonts("ContractLatin", "ContractCjk")
        .with_default_font_size_half_points(20);
    let mut document = LayoutDocument::new(simple_section(400, 2000));
    document.append_paragraph(LayoutParagraph::new(vec![LayoutRun::plain("Ab 中")
        .with_latin_font("ContractLatin")
        .with_east_asian_font("ContractCjk")
        .with_size_half_points(20)]));
    let layout = document
        .layout(&table, &cfg)
        .expect("loaded metrics layout");
    let lines = &layout.pages[0].lines;
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].text, "Ab ");
    assert_eq!(lines[0].width_twips, 200);
    assert_eq!(lines[1].text, "中");
    assert_eq!(lines[1].width_twips, 200);
    assert_eq!(lines[0].height_twips, 200);
    assert!(!layout.has_missing_fonts());
}

#[test]
fn sections_orientation_margins_headers_footers_and_numbering() {
    let table = metrics();
    let cfg = config();
    let section0 = Section::new(PaperSize::A4, Orientation::Portrait)
        .with_margins(Margins::new(1000, 1200, 1100, 1300))
        .with_header_footer_heights(500, 600)
        .with_header_footer_distances(400, 500)
        .with_different_first_page(true)
        .with_different_odd_even(true)
        .with_headers(
            HeaderFooterBinding::new()
                .with_odd(labeled_footer("H0-odd"))
                .with_even(labeled_footer("H0-even"))
                .with_first(labeled_footer("H0-first")),
        )
        .with_footers(
            HeaderFooterBinding::new()
                .with_odd(labeled_footer("F0-odd"))
                .with_even(labeled_footer("F0-even"))
                .with_first(labeled_footer("F0-first")),
        );
    let section1 = Section::new(PaperSize::Letter, Orientation::Landscape)
        .with_margins(Margins::new(800, 1000, 900, 1100))
        .with_header_footer_heights(700, 800)
        .with_header_footer_distances(600, 700)
        .with_different_first_page(true)
        .with_different_odd_even(true)
        .with_headers(
            HeaderFooterBinding::new()
                .with_odd(labeled_footer("H1-odd"))
                .with_even(labeled_footer("H1-even"))
                .with_first(labeled_footer("H1-first")),
        )
        .with_footers(
            HeaderFooterBinding::new()
                .with_odd(labeled_footer("F1-odd"))
                .with_even(labeled_footer("F1-even"))
                .with_first(labeled_footer("F1-first")),
        )
        .with_page_numbering(PageNumbering::start_at(1));

    let mut document = LayoutDocument::new(section0.clone());
    document.append_paragraph(
        mixed_paragraph("s0-1\ns0-2\ns0-3\ns0-4\ns0-5\ns0-6\ns0-7\ns0-8")
            .with_line_spacing(LineSpacing::ExactTwips(2000)),
    );
    document.push_section(section1.clone());
    document.append_paragraph(
        mixed_paragraph(
            "s1-1\ns1-2\ns1-3\ns1-4\ns1-5\ns1-6\ns1-7\ns1-8\ns1-9\ns1-10\ns1-11\ns1-12",
        )
        .with_line_spacing(LineSpacing::ExactTwips(2000)),
    );
    let layout = document.layout(&table, &cfg).expect("multi-section layout");
    assert_eq!(layout.page_count(), 5);

    // Section 0: A4 portrait, two pages, first/even bindings.
    let section0_expected_header = Rect {
        x_twips: 1300,
        y_twips: 400,
        width_twips: 11906 - 1300 - 1200,
        height_twips: 500,
    };
    let section0_expected_footer = Rect {
        x_twips: 1300,
        y_twips: 16838 - 500 - 600,
        width_twips: 11906 - 1300 - 1200,
        height_twips: 600,
    };
    let section0_expected_body = Rect {
        x_twips: 1300,
        y_twips: 1000,
        width_twips: 11906 - 1300 - 1200,
        height_twips: 15738 - 1000,
    };
    for (page_index, expected_number) in [(0usize, 1u32), (1, 2)] {
        let page = &layout.pages[page_index];
        assert_eq!(page.section_index, 0);
        assert_eq!(page.page_size.width_twips, 11906);
        assert_eq!(page.page_size.height_twips, 16838);
        assert_eq!(page.orientation, Orientation::Portrait);
        assert_eq!(page.margins, section0.margins);
        assert_eq!(page.body_rect, section0_expected_body);
        assert_eq!(page.displayed_number, expected_number);
        assert_eq!(page.section_page_number, expected_number);
        assert_eq!(
            page.start_cause,
            if page_index == 0 {
                PageStartCause::DocumentStart
            } else {
                PageStartCause::Flow
            }
        );
        let header = page.header.as_ref().expect("section 0 header");
        let footer = page.footer.as_ref().expect("section 0 footer");
        assert_eq!(header.rect, section0_expected_header);
        assert_eq!(footer.rect, section0_expected_footer);
        if page_index == 0 {
            assert_eq!(header.variant, HeaderFooterVariant::First);
            assert_eq!(header.text, "H0-first p1/5 s1/2");
            assert_eq!(footer.variant, HeaderFooterVariant::First);
            assert_eq!(footer.text, "F0-first p1/5 s1/2");
        } else {
            assert_eq!(header.variant, HeaderFooterVariant::Even);
            assert_eq!(header.text, "H0-even p2/5 s2/2");
            assert_eq!(footer.variant, HeaderFooterVariant::Even);
            assert_eq!(footer.text, "F0-even p2/5 s2/2");
        }
    }
    assert_eq!(layout.pages[0].lines_text().len(), 6);
    assert_eq!(layout.pages[1].lines_text().len(), 2);
    assert_eq!(layout.pages[0].lines[0].text, "s0-1");
    assert_eq!(
        layout.pages[1].lines.last().expect("last line").text,
        "s0-8"
    );

    // Section 1: Letter landscape, restarted numbering at 1, three pages with
    // first/even/odd bindings.
    let section1_expected_header = Rect {
        x_twips: 1100,
        y_twips: 600,
        width_twips: 15840 - 1100 - 1000,
        height_twips: 700,
    };
    let section1_expected_footer = Rect {
        x_twips: 1100,
        y_twips: 12240 - 700 - 800,
        width_twips: 15840 - 1100 - 1000,
        height_twips: 800,
    };
    let section1_expected_body = Rect {
        x_twips: 1100,
        y_twips: 1300,
        width_twips: 15840 - 1100 - 1000,
        height_twips: 10740 - 1300,
    };
    for (offset, (variant, label, expected_number)) in [
        (HeaderFooterVariant::First, "first", 1u32),
        (HeaderFooterVariant::Even, "even", 2),
        (HeaderFooterVariant::Odd, "odd", 3),
    ]
    .into_iter()
    .enumerate()
    {
        let page_index = 2 + offset;
        let page = &layout.pages[page_index];
        assert_eq!(page.section_index, 1);
        assert_eq!(page.page_size.width_twips, 15840);
        assert_eq!(page.page_size.height_twips, 12240);
        assert_eq!(page.orientation, Orientation::Landscape);
        assert_eq!(page.margins, section1.margins);
        assert_eq!(page.body_rect, section1_expected_body);
        assert_eq!(page.displayed_number, expected_number);
        assert_eq!(page.section_page_number, expected_number);
        assert_eq!(
            page.start_cause,
            if offset == 0 {
                PageStartCause::SectionBreak
            } else {
                PageStartCause::Flow
            }
        );
        let expected_header_text = format!("H1-{label} p{expected_number}/5 s{expected_number}/3");
        let expected_footer_text = format!("F1-{label} p{expected_number}/5 s{expected_number}/3");
        let header = page.header.as_ref().expect("section 1 header");
        let footer = page.footer.as_ref().expect("section 1 footer");
        assert_eq!(header.rect, section1_expected_header);
        assert_eq!(footer.rect, section1_expected_footer);
        assert_eq!(header.variant, variant);
        assert_eq!(header.text, expected_header_text);
        assert_eq!(footer.variant, variant);
        assert_eq!(footer.text, expected_footer_text);
        assert_eq!(page.lines_text().len(), 4);
    }
    assert_eq!(
        layout
            .pages
            .iter()
            .map(|page| page.lines.len())
            .collect::<Vec<_>>(),
        vec![6, 2, 4, 4, 4]
    );
}

#[test]
fn header_footer_bindings_fall_back_to_odd_only_when_distinct_flags_are_off() {
    let table = metrics();
    let cfg = config();

    // With distinct-binding flags off, every page uses the default odd binding.
    let section = simple_section(2000, 480)
        .with_headers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd header")))
        .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd footer")));
    let mut document = LayoutDocument::new(section);
    document.append_paragraph(mixed_paragraph("a\nb\nc\nd"));
    let layout = document.layout(&table, &cfg).expect("odd fallback layout");
    assert_eq!(layout.page_count(), 2);
    for page in &layout.pages {
        let header = page.header.as_ref().expect("odd fallback header");
        assert_eq!(header.variant, HeaderFooterVariant::Odd);
        assert_eq!(header.text, "odd header");
        let footer = page.footer.as_ref().expect("odd fallback footer");
        assert_eq!(footer.variant, HeaderFooterVariant::Odd);
        assert_eq!(footer.text, "odd footer");
    }

    // different_first_page with an absent first binding renders the first page
    // blank; later pages still use odd when different_odd_even is off.
    let section = simple_section(2000, 480)
        .with_different_first_page(true)
        .with_headers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd header")))
        .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd footer")));
    let mut document = LayoutDocument::new(section);
    document.append_paragraph(mixed_paragraph("a\nb\nc\nd"));
    let layout = document
        .layout(&table, &cfg)
        .expect("blank first page layout");
    assert_eq!(layout.page_count(), 2);
    assert!(layout.pages[0].header.is_none());
    assert!(layout.pages[0].footer.is_none());
    for page in &layout.pages[1..] {
        assert_eq!(
            page.header.as_ref().expect("odd header").variant,
            HeaderFooterVariant::Odd
        );
        assert_eq!(
            page.footer.as_ref().expect("odd footer").variant,
            HeaderFooterVariant::Odd
        );
    }

    // different_odd_even with an absent even binding renders even pages blank;
    // odd pages keep the default odd binding.
    let section = simple_section(2000, 240)
        .with_different_odd_even(true)
        .with_headers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd header")))
        .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd footer")));
    let mut document = LayoutDocument::new(section);
    document.append_paragraph(mixed_paragraph("a\nb\nc"));
    let layout = document
        .layout(&table, &cfg)
        .expect("blank even page layout");
    assert_eq!(layout.page_count(), 3);
    assert_eq!(layout.pages[1].displayed_number, 2);
    assert_eq!(layout.pages[1].section_page_number, 2);
    assert_eq!(
        layout.pages[0]
            .header
            .as_ref()
            .expect("odd page 1 header")
            .variant,
        HeaderFooterVariant::Odd
    );
    assert_eq!(
        layout.pages[0]
            .footer
            .as_ref()
            .expect("odd page 1 footer")
            .variant,
        HeaderFooterVariant::Odd
    );
    assert!(layout.pages[1].header.is_none());
    assert!(layout.pages[1].footer.is_none());
    assert_eq!(
        layout.pages[2]
            .header
            .as_ref()
            .expect("odd page 3 header")
            .variant,
        HeaderFooterVariant::Odd
    );
    assert_eq!(
        layout.pages[2]
            .footer
            .as_ref()
            .expect("odd page 3 footer")
            .variant,
        HeaderFooterVariant::Odd
    );

    // Both distinct flags enabled with only odd bindings: first and even pages
    // are intentionally blank, while odd pages keep the odd binding.
    let section = simple_section(2000, 240)
        .with_different_first_page(true)
        .with_different_odd_even(true)
        .with_headers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd header")))
        .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::text("odd footer")));
    let mut document = LayoutDocument::new(section);
    document.append_paragraph(mixed_paragraph("a\nb\nc"));
    let layout = document
        .layout(&table, &cfg)
        .expect("blank first/even layout");
    assert_eq!(layout.page_count(), 3);
    assert!(layout.pages[0].header.is_none());
    assert!(layout.pages[0].footer.is_none());
    assert!(layout.pages[1].header.is_none());
    assert!(layout.pages[1].footer.is_none());
    assert_eq!(
        layout.pages[2]
            .header
            .as_ref()
            .expect("odd page 3 header")
            .variant,
        HeaderFooterVariant::Odd
    );
    assert_eq!(
        layout.pages[2]
            .footer
            .as_ref()
            .expect("odd page 3 footer")
            .variant,
        HeaderFooterVariant::Odd
    );
}

#[test]
fn orientation_and_margin_switches_change_wrap_width_per_section() {
    let table = metrics();
    let cfg = config();
    let portrait = custom_page(1000, 2000)
        .with_margins(Margins::all(100))
        .with_header_footer_heights(0, 0)
        .with_header_footer_distances(0, 0);
    let landscape = Section::new(
        PaperSize::Custom {
            width_twips: 1000,
            height_twips: 2000,
        },
        Orientation::Landscape,
    )
    .with_margins(Margins::new(100, 500, 100, 100))
    .with_header_footer_heights(0, 0)
    .with_header_footer_distances(0, 0);
    let paragraph = mixed_paragraph("一二三四五六七八九十");

    let mut document = LayoutDocument::new(portrait);
    document.append_paragraph(paragraph.clone());
    document.push_section(landscape);
    document.append_paragraph(paragraph);
    let layout = document
        .layout(&table, &cfg)
        .expect("orientation/margin layout");
    assert_eq!(layout.page_count(), 2);
    assert_eq!(layout.pages[0].page_size.width_twips, 1000);
    assert_eq!(layout.pages[0].page_size.height_twips, 2000);
    assert_eq!(layout.pages[0].orientation, Orientation::Portrait);
    assert_eq!(layout.pages[0].body_rect.width_twips, 800);
    assert_eq!(
        page_line_texts(&layout, 0),
        vec!["一二三", "四五六", "七八九", "十"]
    );
    assert_eq!(layout.pages[1].page_size.width_twips, 2000);
    assert_eq!(layout.pages[1].page_size.height_twips, 1000);
    assert_eq!(layout.pages[1].orientation, Orientation::Landscape);
    assert_eq!(layout.pages[1].body_rect.width_twips, 1400);
    assert_eq!(
        page_line_texts(&layout, 1),
        vec!["一二三四五", "六七八九十"]
    );
    assert_eq!(layout.pages[1].start_cause, PageStartCause::SectionBreak);
}

#[test]
fn explicit_page_break_before_only_breaks_when_page_has_content() {
    let table = metrics();
    let cfg = config();
    let section = simple_section(2000, 960);

    let mut document = LayoutDocument::new(section.clone());
    document.append_paragraph(mixed_paragraph("a\nb"));
    document.append_paragraph(mixed_paragraph("c").with_page_break_before(true));
    let layout = document
        .layout(&table, &cfg)
        .expect("explicit page break layout");
    assert_eq!(layout.page_count(), 2);
    assert_eq!(page_line_texts(&layout, 0), vec!["a", "b"]);
    assert_eq!(page_line_texts(&layout, 1), vec!["c"]);
    assert_eq!(layout.pages[0].start_cause, PageStartCause::DocumentStart);
    assert_eq!(layout.pages[1].start_cause, PageStartCause::PageBreakBefore);

    let mut document = LayoutDocument::new(section);
    document.append_paragraph(mixed_paragraph("a\nb").with_page_break_before(true));
    let layout = document
        .layout(&table, &cfg)
        .expect("page top break layout");
    assert_eq!(layout.page_count(), 1);
    assert_eq!(layout.pages[0].start_cause, PageStartCause::DocumentStart);
    assert_eq!(page_line_texts(&layout, 0), vec!["a", "b"]);
}

#[test]
fn numbering_can_restart_after_the_maximum_displayed_page() {
    let table = metrics();
    let cfg = config();
    let opening = Section::a4().with_page_numbering(PageNumbering::start_at(u32::MAX - 1));
    let mut document = LayoutDocument::new(opening);
    document.append_paragraph(mixed_paragraph("A"));
    document.append_paragraph(mixed_paragraph("B").with_page_break_before(true));
    let divider = document.push_section(
        Section::letter()
            .with_margins(Margins::new(800, 1100, 700, 900))
            .with_header_footer_distances(400, 500)
            .with_header_footer_heights(600, 700)
            .with_different_odd_even(true)
            .with_headers(HeaderFooterBinding::new().with_even(labeled_footer("H")))
            .with_footers(HeaderFooterBinding::new().with_even(labeled_footer("F"))),
    );
    document.push_section(Section::a4());
    document.append_paragraph(mixed_paragraph("C"));

    assert!(matches!(
        document.layout(&table, &cfg),
        Err(LayoutError::InvalidSection {
            section_index: 0,
            ..
        })
    ));
    // An explicit restart needs no successor to the previous displayed number.
    document.sections_mut()[divider].page_numbering = PageNumbering::start_at(0);
    let layout = document.layout(&table, &cfg).expect("restart at divider");
    assert_eq!(layout.page_count(), 4);
    assert_eq!(layout.pages[1].displayed_number, u32::MAX);
    let page = &layout.pages[2];
    assert_eq!(page.start_cause, PageStartCause::SectionBreak);
    assert!(page.lines.is_empty());
    assert_eq!(page.displayed_number, 0);
    let header = page.header.as_ref().expect("even header");
    let footer = page.footer.as_ref().expect("even footer");
    assert_eq!(header.variant, HeaderFooterVariant::Even);
    assert_eq!(footer.variant, HeaderFooterVariant::Even);
    assert_eq!(header.text, "H p0/4 s1/1");
    assert_eq!(footer.text, "F p0/4 s1/1");
    assert_eq!(
        page.body_rect,
        Rect {
            x_twips: 900,
            y_twips: 1000,
            width_twips: 12240 - 900 - 1100,
            height_twips: 15840 - 1000 - 1200,
        }
    );
    assert_eq!(layout.pages[3].displayed_number, 1);
}

#[test]
fn continuous_and_restarted_numbering_reflow_after_paragraph_insert_and_delete() {
    let table = metrics();
    let cfg = config();
    for numbering in [
        PageNumbering::continue_previous(),
        PageNumbering::start_at(10),
    ] {
        let section = custom_page(2000, 1310)
            .with_margins(Margins::all(100))
            .with_header_footer_heights(0, 200)
            .with_header_footer_distances(0, 50)
            .with_footers(
                HeaderFooterBinding::new().with_odd(
                    HeaderFooterContent::text("P")
                        .with_field(PageField::PageNumber)
                        .with_text("/")
                        .with_field(PageField::TotalPages)
                        .with_text(" S")
                        .with_field(PageField::SectionPageNumber)
                        .with_text("/")
                        .with_field(PageField::SectionPages),
                ),
            );
        let mut document = LayoutDocument::new(section.clone());
        document.append_paragraph(mixed_paragraph("s0-a\ns0-b"));
        document.push_section(section.with_page_numbering(numbering));
        document.append_paragraph(mixed_paragraph("s1-a\ns1-b"));

        let initial = document
            .layout(&table, &cfg)
            .expect("initial numbered layout");
        assert_eq!(initial.page_count(), 2);
        assert_eq!(initial.pages[0].displayed_number, 1);
        assert_eq!(initial.pages[0].section_page_number, 1);
        assert_eq!(initial.pages[1].section_index, 1);
        let expected_second = match numbering.start {
            setjoin_office_docx::pagination::PageNumberStart::Continue => 2,
            setjoin_office_docx::pagination::PageNumberStart::StartAt(start) => start,
        };
        let expected_after_insert_second = match numbering.start {
            setjoin_office_docx::pagination::PageNumberStart::Continue => 3,
            setjoin_office_docx::pagination::PageNumberStart::StartAt(start) => start,
        };
        assert_eq!(initial.pages[1].displayed_number, expected_second);
        assert_eq!(initial.pages[1].section_page_number, 1);
        assert_eq!(
            initial.pages[0].footer.as_ref().expect("footer").text,
            "P1/2 S1/1"
        );
        assert_eq!(
            initial.pages[1].footer.as_ref().expect("footer").text,
            format!("P{expected_second}/2 S1/1")
        );

        // Insert enough lines into section 0 to add a second page, shifting the
        // section 1 page index and updating all total-page fields.
        document
            .insert_paragraph_in_section(1, 0, mixed_paragraph("new-a\nnew-b\nnew-c\nnew-d"))
            .expect("insert into section 0");
        let after_insert = document.layout(&table, &cfg).expect("reflowed layout");
        assert_eq!(after_insert.page_count(), 3);
        assert_eq!(after_insert.pages[0].displayed_number, 1);
        assert_eq!(after_insert.pages[1].displayed_number, 2);
        assert_eq!(after_insert.pages[1].section_index, 0);
        assert_eq!(after_insert.pages[1].section_page_number, 2);
        assert_eq!(after_insert.pages[2].section_index, 1);
        assert_eq!(
            after_insert.pages[2].displayed_number,
            expected_after_insert_second
        );
        assert_eq!(after_insert.pages[2].section_page_number, 1);
        assert_eq!(
            after_insert.pages[0].footer.as_ref().expect("footer").text,
            "P1/3 S1/2"
        );
        assert_eq!(
            after_insert.pages[1].footer.as_ref().expect("footer").text,
            "P2/3 S2/2"
        );
        assert_eq!(
            after_insert.pages[2].footer.as_ref().expect("footer").text,
            format!("P{expected_after_insert_second}/3 S1/1")
        );
        assert_eq!(after_insert.paragraphs[2].section_index, 1);
        assert_eq!(after_insert.paragraphs[2].first_page_index, 2);

        // Deleting the inserted paragraph restores the exact initial layout.
        let removed = document
            .delete_paragraph(1)
            .expect("delete inserted paragraph");
        assert_eq!(removed.runs[0].text, "new-a\nnew-b\nnew-c\nnew-d");
        let restored = document.layout(&table, &cfg).expect("restored layout");
        assert_eq!(restored, initial);
    }
}

#[test]
fn paragraph_edits_reflow_page_count_mappings_and_page_fields() {
    let table = metrics();
    let cfg = config();
    let section = custom_page(2000, 1310)
        .with_margins(Margins::all(100))
        .with_header_footer_heights(0, 200)
        .with_header_footer_distances(0, 50)
        .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total()));
    let mut document = LayoutDocument::new(section);
    for index in 0..4 {
        document.append_paragraph(mixed_paragraph(&format!("p{index}-a\np{index}-b")));
    }
    let initial = document.layout(&table, &cfg).expect("initial layout");
    assert_eq!(initial.page_count(), 2);
    assert_eq!(
        page_line_texts(&initial, 0),
        vec!["p0-a", "p0-b", "p1-a", "p1-b"]
    );
    assert_eq!(
        page_line_texts(&initial, 1),
        vec!["p2-a", "p2-b", "p3-a", "p3-b"]
    );
    assert_eq!(initial.paragraphs[0].first_page_index, 0);
    assert_eq!(initial.paragraphs[1].first_page_index, 0);
    assert_eq!(initial.paragraphs[2].first_page_index, 1);
    assert_eq!(initial.paragraphs[3].first_page_index, 1);
    assert_eq!(
        initial.pages[0].footer.as_ref().expect("footer").text,
        "1 / 2"
    );
    assert_eq!(
        initial.pages[1].footer.as_ref().expect("footer").text,
        "2 / 2"
    );

    document
        .insert_paragraph(1, mixed_paragraph("ins-a\nins-b"))
        .expect("insert paragraph");
    let after_insert = document.layout(&table, &cfg).expect("layout after insert");
    assert_eq!(after_insert.page_count(), 3);
    assert_eq!(after_insert.paragraphs.len(), 5);
    assert_eq!(after_insert.paragraphs[0].first_page_index, 0);
    assert_eq!(after_insert.paragraphs[1].first_page_index, 0);
    assert_eq!(after_insert.paragraphs[2].first_page_index, 1);
    assert_eq!(after_insert.paragraphs[3].first_page_index, 1);
    assert_eq!(after_insert.paragraphs[4].first_page_index, 2);
    assert_eq!(
        after_insert.pages[0].footer.as_ref().expect("footer").text,
        "1 / 3"
    );
    assert_eq!(
        after_insert.pages[1].footer.as_ref().expect("footer").text,
        "2 / 3"
    );
    assert_eq!(
        after_insert.pages[2].footer.as_ref().expect("footer").text,
        "3 / 3"
    );

    document
        .delete_paragraph(1)
        .expect("delete inserted paragraph");
    let restored = document.layout(&table, &cfg).expect("layout after delete");
    assert_eq!(restored, initial);

    // Deleting original paragraphs shrinks the page count and updates fields.
    document.delete_paragraph(3).expect("delete p3");
    document.delete_paragraph(2).expect("delete p2");
    let shrink = document.layout(&table, &cfg).expect("shrunk layout");
    assert_eq!(shrink.page_count(), 1);
    assert_eq!(shrink.paragraphs.len(), 2);
    assert_eq!(shrink.pages[0].displayed_number, 1);
    assert_eq!(
        shrink.pages[0].footer.as_ref().expect("footer").text,
        "1 / 1"
    );
    assert_eq!(
        page_line_texts(&shrink, 0),
        vec!["p0-a", "p0-b", "p1-a", "p1-b"]
    );
}

#[test]
fn cjk_latin_contract_reflows_after_b01_paragraph_insert_and_delete() {
    let mut table = metrics();
    table.insert(
        "Calibri",
        setjoin_office_docx::pagination::synthetic_latin_metrics(),
    );
    table.insert(
        "Arial",
        setjoin_office_docx::pagination::synthetic_latin_metrics(),
    );
    table.insert(
        "SimSun",
        setjoin_office_docx::pagination::synthetic_cjk_metrics(),
    );
    let cfg = LayoutConfig::with_default_fonts("Calibri", "SimSun")
        .with_default_font_size_half_points(21);
    let section = custom_page(2600, 1800)
        .with_margins(Margins::all(100))
        .with_header_footer_heights(0, 0)
        .with_header_footer_distances(0, 0)
        .with_footers(HeaderFooterBinding::new().with_odd(HeaderFooterContent::page_of_total()));
    // Note: custom_page(2600, 1800) is landscape 2600 x 1800; body is
    // 2400 x 1600 twips, small enough for the contract to wrap across pages.
    let package = package_with_body(contract_body());
    let original = Document::open(&package).expect("contract opens");
    assert!(original.is_editable());
    let initial_document =
        LayoutDocument::from_document(&original, section.clone()).expect("editable body converts");
    assert_eq!(initial_document.paragraphs().len(), 6);
    let initial_layout = initial_document
        .layout(&table, &cfg)
        .expect("initial contract layouts");
    assert!(!initial_layout.has_missing_fonts());
    assert!(initial_layout.page_count() >= 2);
    assert_eq!(initial_layout.paragraphs.len(), 6);

    // Insert a long mixed Chinese/English clause through the B01 editor.
    let mut edited = original.clone();
    let inserted_text = "新增条款：Party B shall deliver the complete set of contract documents 中文附件 in 2024 年 7 月 15 日前，and the parties shall cooperate on the 星河 project. ";
    edited
        .insert_paragraph(
            1,
            &[RunDraft::plain(inserted_text.repeat(6))],
            &ParagraphFormat::styled("ContractBody"),
        )
        .expect("insert mixed contract paragraph");
    let edited_document =
        LayoutDocument::from_document(&edited, section.clone()).expect("edited body converts");
    assert_eq!(edited_document.paragraphs().len(), 7);
    let after_insert = edited_document
        .layout(&table, &cfg)
        .expect("edited contract layouts");
    assert!(!after_insert.has_missing_fonts());
    assert!(after_insert.page_count() > initial_layout.page_count());
    assert_eq!(after_insert.paragraphs.len(), 7);
    assert_eq!(after_insert.paragraphs[0].paragraph_index, 0);
    // Every original paragraph after the insertion moved at or below its
    // previous page.
    for original_index in 1..6 {
        let old_page = initial_layout.paragraphs[original_index].first_page_index;
        let new_page = after_insert.paragraphs[original_index + 1].first_page_index;
        assert!(new_page >= old_page);
    }
    // Footer total-pages fields reflect the new page count on every page.
    let total_after = after_insert.page_count() as u32;
    for page in &after_insert.pages {
        let footer = page.footer.as_ref().expect("contract footer");
        assert_eq!(
            footer.text,
            format!("{} / {total_after}", page.displayed_number)
        );
    }

    // Save/reopen through B01 preserves the same layout, then deleting the
    // inserted paragraph reflows back to the initial layout.
    let saved = edited.save().expect("edited contract saves");
    let reopened = Document::open(&saved).expect("saved contract reopens");
    let reopened_layout = LayoutDocument::from_document(&reopened, section.clone())
        .expect("reopened body converts")
        .layout(&table, &cfg)
        .expect("reopened layout");
    assert_eq!(reopened_layout, after_insert);

    let mut after_delete = reopened.clone();
    after_delete
        .delete_paragraph(1)
        .expect("delete inserted paragraph");
    let restored_layout = LayoutDocument::from_document(&after_delete, section.clone())
        .expect("deleted body converts")
        .layout(&table, &cfg)
        .expect("restored contract layout");
    assert_eq!(restored_layout, initial_layout);
    let text_paragraphs = paragraph_texts(&after_delete);
    assert_eq!(text_paragraphs.len(), 6);

    // A read-only B01 document exposes no paragraph model and is refused.
    let read_only_package = package_with_parts(
        contract_body(),
        &[(
            "word/header1.xml",
            format!("<w:hdr xmlns:w=\"{WML}\"/>").as_bytes(),
        )],
    );
    let read_only = Document::open(&read_only_package).expect("read-only package opens");
    assert!(!read_only.is_editable());
    assert!(matches!(
        LayoutDocument::from_document(&read_only, section),
        Err(LayoutError::ReadOnlyDocument { .. })
    ));
}

#[test]
fn layout_is_deterministic_across_repeats_and_metric_table_order() {
    let section = Section::a4()
        .with_different_odd_even(true)
        .with_headers(
            HeaderFooterBinding::new()
                .with_odd(labeled_footer("H"))
                .with_even(labeled_footer("He")),
        )
        .with_footers(
            HeaderFooterBinding::new()
                .with_odd(HeaderFooterContent::page_of_total())
                .with_even(HeaderFooterContent::page_of_total()),
        );
    let mut document = LayoutDocument::new(section);
    document.append_paragraph(
        mixed_paragraph(
            &"合同条款：Party A and Party B agree to the 2024 delivery schedule. ".repeat(50),
        )
        .with_spacing(120, 120)
        .with_indents(200, 100, 100)
        .with_line_spacing(LineSpacing::Percent(150)),
    );

    let mut table_a = metrics();
    let mut table_b = FontMetricsTable::new();
    table_b.insert(
        CJK,
        setjoin_office_docx::pagination::synthetic_cjk_metrics(),
    );
    table_b.insert(
        LATIN,
        setjoin_office_docx::pagination::synthetic_latin_metrics(),
    );
    // Inserting unrelated families in a different order must not change output.
    table_a.insert(
        "ExtraA",
        setjoin_office_docx::pagination::synthetic_latin_metrics(),
    );
    table_b.insert(
        "ExtraB",
        setjoin_office_docx::pagination::synthetic_cjk_metrics(),
    );

    let cfg = config();
    let first = document.layout(&table_a, &cfg).expect("first layout");
    let second = document.layout(&table_b, &cfg).expect("second layout");
    let third = document.layout(&table_a, &cfg).expect("repeat layout");
    assert_eq!(first, second);
    assert_eq!(first, third);
    assert!(first.page_count() >= 1);
    assert_eq!(first.paragraphs.len(), 1);
    assert_eq!(
        first.paragraphs[0].line_count,
        first
            .pages
            .iter()
            .map(|page| page.lines.len())
            .sum::<usize>()
    );
    // Same document/metrics/paper always yields the same line breaks and
    // paragraph-to-page mapping.
    let lines: Vec<&str> = first
        .pages
        .iter()
        .flat_map(|page| page.lines.iter().map(|line| line.text.as_str()))
        .collect();
    assert_eq!(
        lines,
        third
            .pages
            .iter()
            .flat_map(|page| page.lines.iter().map(|line| line.text.as_str()))
            .collect::<Vec<_>>()
    );
    let total_pages = first.page_count();
    assert_eq!(
        first.pages[0].footer.as_ref().expect("footer").text,
        format!("1 / {total_pages}")
    );
    assert_eq!(
        first
            .pages
            .last()
            .expect("last page")
            .footer
            .as_ref()
            .expect("footer")
            .text,
        format!("{total_pages} / {total_pages}")
    );
}

#[test]
fn missing_font_diagnostics_display_and_codes_are_stable() {
    let missing = MissingFont {
        paragraph_index: 2,
        run_index: 3,
        slot: FontSlot::EastAsia,
        family: "SimSun".to_string(),
        fallback: BUILTIN_FALLBACK_LABEL.to_string(),
    };
    let diagnostic = LayoutDiagnostic::MissingFont(missing.clone());
    assert_eq!(diagnostic.code(), "missing_font");
    assert_eq!(diagnostic.missing_font(), Some(&missing));
    assert!(diagnostic.to_string().contains("SimSun"));
    assert!(diagnostic.to_string().contains("east_asia"));
    assert!(is_east_asian_wide('中'));
    assert!(!is_east_asian_wide('A'));
    assert!(kinsoku_forbids_line_start('。'));
    assert!(kinsoku_forbids_line_end('（'));
}
