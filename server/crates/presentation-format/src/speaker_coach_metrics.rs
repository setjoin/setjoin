//! Presenter-only estimates for a decoded slideshow, in visible playback order.
//! Supply notes from [crate::notes_handout] or a rehearsal script. No audio,
//! wall clock, or audience frames are involved. Results and errors retain only
//! slide IDs, numbers and fixed categories, never text or matching excerpts.
//!
//! Estimates count Unicode alphanumeric runs with internal apostrophes and
//! one unit per Han ideograph. Filler matches are suggestions based on a
//! fixed list of hesitation sounds. They can include ordinary words in
//! other languages. Only notes contribute to timing and filler warnings.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use crate::courseware::{MAX_SLIDE_MS, MAX_TEXT_BYTES};
use crate::notes_handout::{sanitize_notes, MAX_NOTES_BYTES};
use crate::slide_diff::MAX_SLIDES;
use crate::{SlideId, SlideshowDeck, SlideshowSlide, MAX_ADVANCE_AFTER_MS};

const MAX_LINES: usize = 8192;
const MINUTE_MS: u64 = 60_000;

/// Audience presets for visible text density, not inferred literacy scores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadingLevel {
    Easy,
    Standard,
    Advanced,
}

impl ReadingLevel {
    /// Inclusive maximum across all public lines of a slide.
    pub const fn word_cap(self) -> u64 {
        match self {
            Self::Easy => 30,
            Self::Standard => 50,
            Self::Advanced => 75,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoachOptions {
    /// Planned speaking rate, from 60 through 300 words per minute.
    pub target_wpm: u32,
    /// Shorter nonempty scripts prompt a warning. Capped at the effective
    /// budget when auto-advance is earlier. Zero disables this check.
    pub min_slide_ms: u32,
    /// Per-slide speaking budget, up to one hour. Earlier auto-advance wins.
    pub max_slide_ms: u32,
    pub reading_level: ReadingLevel,
}

impl Default for CoachOptions {
    fn default() -> Self {
        Self {
            target_wpm: 130,
            min_slide_ms: 10_000,
            max_slide_ms: 60_000,
            reading_level: ReadingLevel::Standard,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoachError {
    InvalidOptions,
    SlideCount,
    DuplicateSlide(SlideId),
    InvalidAdvance(SlideId),
    TextLimit(SlideId),
    Overflow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Warning {
    MissingNotes,
    TooShort,
    OverBudget,
    FillerWords,
    DenseSlide,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pacing {
    pub note_words: u64,
    pub budget_ms: u64,
    /// Whole words that fit in the available time at the target rate.
    pub word_budget: u64,
    /// Speaking time at the target rate, rounded up to a millisecond.
    pub estimated_ms: u64,
    /// Minimum whole WPM to finish within budget. This is not measured speech.
    pub required_wpm: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlideMetrics {
    pub slide: SlideId,
    pub pacing: Pacing,
    pub filler_words: u64,
    pub visible_words: u64,
    /// At most one of each kind, in declaration order.
    pub warnings: Vec<Warning>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoachSummary {
    pub options: CoachOptions,
    /// Pooled time and words, rounded once. Spare time on another slide
    /// cannot clear an individual over-budget warning.
    pub pacing: Pacing,
    pub filler_words: u64,
    pub visible_words: u64,
    pub slides: Vec<SlideMetrics>,
}

fn pacing(words: u64, budget_ms: u64, target_wpm: u32) -> Result<Pacing, CoachError> {
    let rate = u64::from(target_wpm);
    if rate == 0 || budget_ms == 0 {
        return Err(CoachError::InvalidOptions);
    }
    let scaled = words.checked_mul(MINUTE_MS).ok_or(CoachError::Overflow)?;
    let capacity = budget_ms.checked_mul(rate).ok_or(CoachError::Overflow)?;
    Ok(Pacing {
        note_words: words,
        budget_ms,
        word_budget: capacity / MINUTE_MS,
        estimated_ms: scaled.div_ceil(rate),
        required_wpm: scaled.div_ceil(budget_ms),
    })
}

fn add(total: &mut u64, amount: u64) -> Result<(), CoachError> {
    *total = total.checked_add(amount).ok_or(CoachError::Overflow)?;
    Ok(())
}

fn is_han(c: char) -> bool {
    matches!(u32::from(c), 0x3400..=0x4dbf | 0x4e00..=0x9fff | 0xf900..=0xfaff
        | 0x20000..=0x2fa1f | 0x30000..=0x323af)
}

/// Count words and whole hesitation tokens without collecting the script.
fn count_words(text: &str) -> Result<(u64, u64), CoachError> {
    let mut words = 0;
    let mut fillers = 0;
    for c in text.chars().filter(|&c| is_han(c)) {
        add(&mut words, 1)?;
        if matches!(c, '呃' | '嗯') {
            add(&mut fillers, 1)?;
        }
    }
    for part in text.split(|c: char| is_han(c) || !(c.is_alphanumeric() || matches!(c, '\'' | '’')))
    {
        let word = part.trim_matches(['\'', '’']);
        if word.is_empty() {
            continue;
        }
        add(&mut words, 1)?;
        if ["um", "uh", "erm", "er", "hmm", "äh", "ähm", "Äh", "Ähm"]
            .iter()
            .any(|filler| word.eq_ignore_ascii_case(filler))
        {
            add(&mut fillers, 1)?;
        }
    }
    Ok((words, fillers))
}

fn count_sanitized_words(mut text: &str, slide: SlideId) -> Result<(u64, u64), CoachError> {
    let limit = CoachError::TextLimit(slide);
    let sanitize = |part: &str| sanitize_notes(part).map_err(|_| limit);
    if text.len() <= MAX_NOTES_BYTES {
        return count_words(sanitize(text)?.as_str());
    }

    // Public lines can exceed the notes limit. Rejoin before counting so a
    // word spanning two sanitizer calls still counts once.
    let mut cleaned = String::with_capacity(text.len());
    while !text.is_empty() {
        let (part, rest) = text
            .split_at_checked(text.floor_char_boundary(MAX_NOTES_BYTES))
            .ok_or(limit)?;
        cleaned.push_str(sanitize(part)?.as_str());
        text = rest;
    }
    count_words(&cleaned)
}

fn analyze_slide(
    slide: &SlideshowSlide,
    options: CoachOptions,
) -> Result<SlideMetrics, CoachError> {
    let advance = slide.transition.as_ref().and_then(|t| t.advance_after_ms);
    let budget = match advance {
        Some(ms) if (1..=MAX_ADVANCE_AFTER_MS).contains(&ms) => ms.min(options.max_slide_ms),
        Some(_) => return Err(CoachError::InvalidAdvance(slide.id)),
        None => options.max_slide_ms,
    };
    let (words, filler_words) = count_sanitized_words(slide.notes.as_str(), slide.id)?;
    let pacing = pacing(words, u64::from(budget), options.target_wpm)?;
    let mut visible_words = 0;
    for line in &slide.lines {
        add(&mut visible_words, count_sanitized_words(line, slide.id)?.0)?;
    }

    let mut warnings = Vec::new();
    if words == 0 {
        warnings.push(Warning::MissingNotes);
    } else if pacing.estimated_ms < u64::from(options.min_slide_ms.min(budget)) {
        warnings.push(Warning::TooShort);
    }
    if words > pacing.word_budget {
        warnings.push(Warning::OverBudget);
    }
    if filler_words > 0 {
        warnings.push(Warning::FillerWords);
    }
    if visible_words > options.reading_level.word_cap() {
        warnings.push(Warning::DenseSlide);
    }
    Ok(SlideMetrics {
        slide: slide.id,
        pacing,
        filler_words,
        visible_words,
        warnings,
    })
}

/// Analyze a slideshow without modifying it. Hidden slides count against
/// input limits and identity checks but contribute no metrics. Reject an
/// empty show or any invalid input without returning a partial summary.
///
/// Limits are 1,000 slides, 8,192 public lines, 1 MiB of combined UTF-8
/// text and the notes handout byte limit per slide, before normalization.
pub fn analyze_deck(
    deck: &SlideshowDeck,
    options: CoachOptions,
) -> Result<CoachSummary, CoachError> {
    if !(60..=300).contains(&options.target_wpm)
        || !(1..=MAX_SLIDE_MS).contains(&options.max_slide_ms)
        || options.min_slide_ms > options.max_slide_ms
    {
        return Err(CoachError::InvalidOptions);
    }
    if deck.len() > MAX_SLIDES {
        return Err(CoachError::SlideCount);
    }
    let mut ids = BTreeSet::new();
    let mut bytes_left = MAX_TEXT_BYTES;
    let mut lines_left = MAX_LINES;
    let mut slides = Vec::new();
    let mut words = 0;
    let mut fillers = 0;
    let mut visible = 0;
    let mut budget_ms = 0;
    for slide in deck.slides() {
        if !ids.insert(slide.id) {
            return Err(CoachError::DuplicateSlide(slide.id));
        }
        let limit = CoachError::TextLimit(slide.id);
        let notes_len = slide.notes.as_str().len();
        if notes_len > MAX_NOTES_BYTES {
            return Err(limit);
        }
        lines_left = lines_left.checked_sub(slide.lines.len()).ok_or(limit)?;
        bytes_left = bytes_left.checked_sub(notes_len).ok_or(limit)?;
        for line in &slide.lines {
            bytes_left = bytes_left.checked_sub(line.len()).ok_or(limit)?;
        }
        if slide.hidden {
            continue;
        }
        let metrics = analyze_slide(slide, options)?;
        add(&mut words, metrics.pacing.note_words)?;
        add(&mut budget_ms, metrics.pacing.budget_ms)?;
        add(&mut fillers, metrics.filler_words)?;
        add(&mut visible, metrics.visible_words)?;
        slides.push(metrics);
    }
    if slides.is_empty() {
        return Err(CoachError::SlideCount);
    }
    Ok(CoachSummary {
        options,
        pacing: pacing(words, budget_ms, options.target_wpm)?,
        filler_words: fillers,
        visible_words: visible,
        slides,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SlideTransition;

    fn slide(id: u32, notes: &str) -> SlideshowSlide {
        SlideshowSlide::new(SlideId(id), false, Vec::new(), notes)
    }

    #[test]
    fn pools_before_rounding_in_visible_order() {
        let mut hidden = slide(257, "um uh");
        hidden.hidden = true;
        hidden.lines.push("not presented".into());
        let deck = SlideshowDeck::new(vec![slide(258, "one"), hidden, slide(256, "two three")]);
        let options = CoachOptions::default();
        let summary = analyze_deck(&deck, options).unwrap();
        assert_eq!(analyze_deck(&deck, options), Ok(summary.clone()));
        assert_eq!(
            summary.slides.iter().map(|s| s.slide).collect::<Vec<_>>(),
            [SlideId(258), SlideId(256)]
        );
        assert_eq!(summary.filler_words, 0);
        assert_eq!(summary.visible_words, 0);
        assert_eq!(
            summary.pacing,
            Pacing {
                note_words: 3,
                budget_ms: 120_000,
                word_budget: 260,
                estimated_ms: 1_385,
                required_wpm: 2,
            }
        );
        assert_eq!(summary.slides[0].pacing.estimated_ms, 462);
        assert_eq!(summary.slides[1].pacing.estimated_ms, 924);
        for s in &summary.slides {
            assert_eq!(s.warnings, [Warning::TooShort]);
        }
    }

    #[test]
    fn auto_advance_and_word_budget_use_exact_boundaries() {
        let timed = |id, ms| {
            slide(id, "one two three")
                .with_transition(SlideTransition::none().with_advance_after_ms(ms))
        };
        let deck = SlideshowDeck::new(vec![
            timed(256, 1_500),
            timed(257, 1_499),
            timed(258, 5_000),
        ]);
        let options = CoachOptions {
            target_wpm: 120,
            min_slide_ms: 1_500,
            max_slide_ms: 2_000,
            ..CoachOptions::default()
        };
        let summary = analyze_deck(&deck, options).unwrap();
        let [exact, short, capped] = summary.slides.as_slice() else {
            panic!("expected three visible slides");
        };
        assert_eq!(exact.pacing.word_budget, 3);
        assert_eq!(exact.pacing.estimated_ms, 1_500);
        assert_eq!(exact.pacing.required_wpm, 120);
        assert!(exact.warnings.is_empty());
        assert_eq!(short.pacing.word_budget, 2);
        assert_eq!(short.pacing.required_wpm, 121);
        assert_eq!(short.warnings, [Warning::OverBudget]);
        assert_eq!(capped.pacing.budget_ms, 2_000);
        assert_eq!(summary.pacing.required_wpm, 109);
    }

    #[test]
    fn sanitizes_before_counting_and_matches_only_whole_fillers() {
        let mut input = slide(
            256,
            "U\u{202e}M,\r\n'Uh' résumé summer don't we’ll\t嗯你好 ÄHM! 🎤",
        );
        input.lines.push("um uh".into());
        let deck = SlideshowDeck::new(vec![input, slide(257, "\0 \r\n...’🎤")]);
        let summary = analyze_deck(&deck, CoachOptions::default()).unwrap();
        assert_eq!(summary.pacing.note_words, 10);
        assert_eq!(summary.filler_words, 4);
        assert_eq!(summary.visible_words, 2);
        assert_eq!(
            summary.slides[0].warnings,
            [Warning::TooShort, Warning::FillerWords]
        );
        let blank = &summary.slides[1];
        assert_eq!(blank.pacing.estimated_ms, 0);
        assert_eq!(blank.pacing.required_wpm, 0);
        assert_eq!(blank.warnings, [Warning::MissingNotes]);
    }

    #[test]
    fn visible_lines_and_notes_strip_the_same_controls_before_counting() {
        let text = "re\u{202e}port\tup\0date";
        let mut input = slide(256, text);
        input.lines.push(text.into());
        input
            .lines
            .push(format!("{}é\u{2067}nd", "a".repeat(MAX_NOTES_BYTES - 1)));
        let summary =
            analyze_deck(&SlideshowDeck::new(vec![input]), CoachOptions::default()).unwrap();
        assert_eq!(summary.pacing.note_words, 2);
        assert_eq!(summary.visible_words, 3);
        assert_eq!(summary.slides[0].visible_words, 3);
    }

    #[test]
    fn density_caps_are_inclusive_and_only_use_public_text() {
        for (reading_level, cap) in [
            (ReadingLevel::Easy, 30),
            (ReadingLevel::Standard, 50),
            (ReadingLevel::Advanced, 75),
        ] {
            let mut exact = slide(256, &"script ".repeat(80));
            exact.lines = vec!["title".into(), "字".repeat(cap - 1)];
            let mut over = slide(257, "");
            over.lines = vec!["text ".repeat(cap + 1)];
            let options = CoachOptions {
                reading_level,
                ..CoachOptions::default()
            };
            let summary = analyze_deck(&SlideshowDeck::new(vec![exact, over]), options).unwrap();
            assert!(summary.slides[0].warnings.is_empty());
            assert_eq!(
                summary.slides[1].warnings,
                [Warning::MissingNotes, Warning::DenseSlide]
            );
        }
    }

    #[test]
    fn debug_never_includes_text_even_on_warning_or_failure() {
        let mut input = slide(256, "PrivateCanary um uh");
        input.lines.push("PublicCanary ".repeat(51));
        let mut deck = SlideshowDeck::new(vec![input]);
        let options = CoachOptions::default();
        let summary = analyze_deck(&deck, options).unwrap();
        let metrics = &summary.slides[0];
        assert_eq!(
            metrics.warnings,
            [Warning::TooShort, Warning::FillerWords, Warning::DenseSlide]
        );
        deck.set_speaker_notes(0, format!("PrivateCanary{}", "x".repeat(MAX_NOTES_BYTES)))
            .unwrap();
        let error = analyze_deck(&deck, options).unwrap_err();
        assert_eq!(error, CoachError::TextLimit(SlideId(256)));
        for output in [
            format!("{summary:?}"),
            format!("{summary:#?}"),
            format!("{metrics:?}"),
            format!("{:?}", metrics.warnings),
            format!("{error:#?}"),
        ] {
            assert!(!output.to_lowercase().contains("canary"));
            assert!(!output.contains("um uh"));
        }
    }

    #[test]
    fn rejects_invalid_rates_budgets_and_advance_times() {
        let deck = SlideshowDeck::new(vec![slide(256, "word")]);
        let defaults = CoachOptions::default();
        for (target_wpm, min_slide_ms, max_slide_ms) in [
            (0, 0, 1),
            (59, 0, 1),
            (301, 0, 1),
            (130, 0, 0),
            (130, 2, 1),
            (130, 1, MAX_SLIDE_MS + 1),
        ] {
            let options = CoachOptions {
                target_wpm,
                min_slide_ms,
                max_slide_ms,
                ..defaults
            };
            assert_eq!(
                analyze_deck(&deck, options),
                Err(CoachError::InvalidOptions)
            );
        }
        for delay in [0, MAX_ADVANCE_AFTER_MS + 1] {
            let timed = slide(256, "word")
                .with_transition(SlideTransition::none().with_advance_after_ms(delay));
            assert_eq!(
                analyze_deck(&SlideshowDeck::new(vec![timed]), defaults),
                Err(CoachError::InvalidAdvance(SlideId(256)))
            );
        }
    }

    #[test]
    fn rejects_ambiguous_or_unbounded_decks_without_partial_results() {
        let analyze = |slides| analyze_deck(&SlideshowDeck::new(slides), CoachOptions::default());
        let mut hidden = slide(256, "");
        hidden.hidden = true;
        assert_eq!(analyze(vec![]), Err(CoachError::SlideCount));
        assert_eq!(analyze(vec![hidden.clone()]), Err(CoachError::SlideCount));
        assert_eq!(
            analyze(vec![hidden.clone(); MAX_SLIDES + 1]),
            Err(CoachError::SlideCount)
        );
        assert_eq!(
            analyze(vec![slide(256, ""), hidden]),
            Err(CoachError::DuplicateSlide(SlideId(256)))
        );

        let mut first = slide(256, &"字".repeat(MAX_NOTES_BYTES / 3));
        first.lines = vec!["x".repeat(MAX_TEXT_BYTES - first.notes.as_str().len())];
        assert!(analyze(vec![first.clone()]).is_ok());
        let limit = Err(CoachError::TextLimit(SlideId(257)));
        assert_eq!(analyze(vec![first, slide(257, "x")]), limit);
        let mut second = slide(257, "");
        second.lines = vec![String::new(); MAX_LINES + 1];
        assert_eq!(analyze(vec![second]), limit);
    }
}
