//! Text projections for an already decoded slideshow. The host supplies the
//! current, authenticated destination role and the complete private threads
//! from the same revision ([crate::review::ReviewView::threads]). All review
//! messages, including replies and resolved threads, are private.
//!
//! Only [project_audience] produces [AudienceSlide]s. Never forward the
//! source deck, presenter view or review metadata to an audience transport.
//! On any error withhold the entire deck and blank any previous output.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use crate::courseware::MAX_TEXT_BYTES;
use crate::notes_handout::{sanitize_notes, MAX_NOTES_BYTES};
use crate::review::{self, CommentThread};
use crate::slide_diff::MAX_SLIDES;
use crate::{AudienceSlide, SlideId, SlideshowDeck, SpeakerNotes};

const MAX_LINES: usize = 8192;
pub(crate) const MAX_SCAN_BYTES: usize = 512 * 1024 * 1024;
const UNICODE_BREAKS: [char; 2] = ['\u{2028}', '\u{2029}'];
const INVISIBLE: [char; 4] = ['\u{200b}', '\u{feff}', '\u{2060}', '\u{00ad}'];

/// A grant for one destination. Presenter access includes private review
/// access. Missing, ambiguous or revoked grants must map to Denied.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProjectionRole {
    #[default]
    Denied,
    Audience,
    Presenter,
}

/// No slide identities, excerpts or private counts in failure diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionError {
    Denied,
    InvalidDeck,
    InvalidReview,
    InputLimit,
    OutputLimit,
    ScanLimit,
    PrivateTextCollision,
}

/// Private display only. Hidden slides remain marked in source order.
#[derive(PartialEq, Eq)]
pub struct PresenterSlide<'a> {
    pub slide_id: SlideId,
    pub hidden: bool,
    pub lines: &'a [String],
    pub notes: SpeakerNotes,
    /// Plain text in thread ID and message order, without author metadata.
    pub comments: Vec<String>,
}

impl fmt::Debug for PresenterSlide<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresenterSlide").finish_non_exhaustive()
    }
}

/// Project visible public lines in playback order with dense zero-based
/// indices. The budget is 1..=1 MiB of UTF-8 text, excluding transport framing.
/// The whole input, including excluded text, must also fit in 1 MiB, 1,000
/// slides and 8,192 slide lines. Each line and notes body is at most 64 KiB.
pub fn project_audience(
    role: ProjectionRole,
    deck: &SlideshowDeck,
    threads: &BTreeMap<u32, CommentThread>,
    max_output_bytes: usize,
) -> Result<Vec<AudienceSlide>, ProjectionError> {
    if role != ProjectionRole::Audience {
        return Err(ProjectionError::Denied);
    }
    let comments = validate(deck, threads, role, max_output_bytes)?;
    let visible = deck.slides().iter().filter(|slide| !slide.hidden);
    // Check a flat copy so splitting a private line across public text
    // runs or slides cannot bypass the literal check.
    let public: String = visible
        .clone()
        .flat_map(|slide| &slide.lines)
        .map(String::as_str)
        .collect();
    let mut remaining = MAX_SCAN_BYTES;
    check_deck_private(deck, &public, &mut remaining)?;
    for text in comments.values().flatten() {
        check_private(&public, text, &mut remaining)?;
    }

    Ok(visible
        .enumerate()
        .map(|(index, slide)| AudienceSlide {
            index,
            slide_id: slide.id,
            lines: slide.lines.clone(),
        })
        .collect())
}

/// Also used when object builds join formerly nonadjacent public runs.
pub(crate) fn check_deck_private(
    deck: &SlideshowDeck,
    public: &str,
    remaining: &mut usize,
) -> Result<(), ProjectionError> {
    for slide in deck.slides() {
        check_private(public, slide.notes.as_str(), remaining)?;
        if slide.hidden {
            for line in &slide.lines {
                check_private(public, line, remaining)?;
            }
        }
    }
    Ok(())
}

/// Project all slides for a confirmed private display. The same limits as
/// [project_audience] apply, charging all text before control removal.
pub fn project_presenter<'a>(
    role: ProjectionRole,
    deck: &'a SlideshowDeck,
    threads: &BTreeMap<u32, CommentThread>,
    max_output_bytes: usize,
) -> Result<Vec<PresenterSlide<'a>>, ProjectionError> {
    if role != ProjectionRole::Presenter {
        return Err(ProjectionError::Denied);
    }
    let mut comments = validate(deck, threads, role, max_output_bytes)?;
    deck.slides()
        .iter()
        .map(|slide| {
            let messages = comments
                .remove(&slide.id)
                .ok_or(ProjectionError::InvalidDeck)?;
            Ok(PresenterSlide {
                slide_id: slide.id,
                hidden: slide.hidden,
                lines: &slide.lines,
                notes: clean(slide.notes.as_str())?,
                comments: messages
                    .into_iter()
                    .map(|text| Ok(clean(text)?.as_str().to_owned()))
                    .collect::<Result<_, ProjectionError>>()?,
            })
        })
        .collect()
}

fn clean_lines(text: &str) -> Result<SpeakerNotes, ProjectionError> {
    let notes = sanitize_notes(text).map_err(|_| ProjectionError::InputLimit)?;
    if notes.as_str().contains(INVISIBLE) {
        return Ok(SpeakerNotes::new(notes.as_str().replace(INVISIBLE, "")));
    }
    Ok(notes)
}

fn clean(text: &str) -> Result<SpeakerNotes, ProjectionError> {
    let notes = clean_lines(text)?;
    if notes.as_str().contains(UNICODE_BREAKS) {
        return Ok(SpeakerNotes::new(
            notes.as_str().replace(UNICODE_BREAKS, ""),
        ));
    }
    Ok(notes)
}

/// Preserve blank lines for the export budget, counting CRLF once and
/// avoiding a phantom line after a final separator.
pub(crate) fn private_lines(text: &str) -> impl Iterator<Item = &str> {
    const BREAKS: [char; 4] = ['\r', '\n', '\u{2028}', '\u{2029}'];
    let mut after_cr = false;
    text.split_inclusive(BREAKS).filter_map(move |part| {
        let joined_lf = after_cr && part == "\n";
        after_cr = part.ends_with('\r');
        (!joined_lf).then(|| part.strip_suffix(BREAKS).unwrap_or(part))
    })
}

// Match nonblank, trimmed private lines anywhere in public text, even on
// another slide. Like courseware export, refuse incidental matches as well.
fn check_private(public: &str, text: &str, remaining: &mut usize) -> Result<(), ProjectionError> {
    let mut check = |value: &str| {
        for line in private_lines(value)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *remaining = remaining
                .checked_sub(public.len())
                .ok_or(ProjectionError::ScanLimit)?;
            if public.contains(line) {
                return Err(ProjectionError::PrivateTextCollision);
            }
        }
        Ok(())
    };
    check(text)?;
    // Check cleaned lines before stripping breaks can join them together.
    let normalized = clean_lines(text)?;
    if normalized.as_str() != text {
        check(normalized.as_str())?;
    }
    Ok(())
}

fn validate<'a>(
    deck: &SlideshowDeck,
    threads: &'a BTreeMap<u32, CommentThread>,
    role: ProjectionRole,
    mut output_left: usize,
) -> Result<BTreeMap<SlideId, Vec<&'a str>>, ProjectionError> {
    use ProjectionError::{InputLimit, InvalidDeck, InvalidReview, OutputLimit};

    if !(1..=MAX_TEXT_BYTES).contains(&output_left) {
        return Err(OutputLimit);
    }
    if deck.len() > MAX_SLIDES || threads.len() > review::MAX_THREADS {
        return Err(InputLimit);
    }
    if deck.slides().iter().all(|slide| slide.hidden) {
        return Err(InvalidDeck);
    }
    let mut input_left = MAX_TEXT_BYTES;
    let mut lines_left = MAX_LINES;
    let mut charge = |bytes: usize, private: bool| -> Result<(), ProjectionError> {
        input_left = input_left.checked_sub(bytes).ok_or(InputLimit)?;
        if !private || role == ProjectionRole::Presenter {
            output_left = output_left.checked_sub(bytes).ok_or(OutputLimit)?;
        }
        Ok(())
    };
    let mut comments = BTreeMap::new();
    for slide in deck.slides() {
        if !(256..=2_147_483_647).contains(&slide.id.get())
            || comments.insert(slide.id, Vec::new()).is_some()
        {
            return Err(InvalidDeck);
        }
        let notes = slide.notes.as_str();
        if notes.len() > MAX_NOTES_BYTES {
            return Err(InputLimit);
        }
        charge(notes.len(), true)?;
        lines_left = lines_left
            .checked_sub(slide.lines.len())
            .ok_or(InputLimit)?;
        for line in &slide.lines {
            charge(line.len(), slide.hidden)?;
            // Preserve public lines exactly. Refuse controls that could
            // disappear in rendering and conceal a private text collision.
            if clean(line)?.as_str() != line {
                return Err(InvalidDeck);
            }
        }
    }
    for (&id, thread) in threads {
        let messages = comments
            .get_mut(&thread.anchor.slide)
            .ok_or(InvalidReview)?;
        if id == 0 || thread.messages.is_empty() {
            return Err(InvalidReview);
        }
        if thread.messages.len() > review::MAX_REPLIES + 1 {
            return Err(InputLimit);
        }
        for message in &thread.messages {
            if message.text.len() > review::MAX_TEXT_BYTES {
                return Err(InputLimit);
            }
            charge(message.text.len(), true)?;
            messages.push(message.text.as_str());
        }
    }
    Ok(comments)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::review::{Anchor, Comment, Stamp};
    use crate::SlideshowSlide;
    use ProjectionError::*;
    use ProjectionRole::{Audience, Presenter};

    fn slide(id: u32, hidden: bool, text: &str, notes: &str) -> SlideshowSlide {
        SlideshowSlide::new(SlideId(id), hidden, vec![text.to_owned()], notes)
    }

    fn review_for(slide: u32, text: &str) -> BTreeMap<u32, CommentThread> {
        let author = Stamp {
            actor: "private-author".into(),
            date: "2026-12-01".into(),
        };
        let message = |parent, text: &str| Comment {
            parent,
            author: author.clone(),
            edited: None,
            text: text.to_owned(),
        };
        BTreeMap::from([(
            1,
            CommentThread {
                anchor: Anchor {
                    slide: SlideId(slide),
                    object: None,
                    position: None,
                },
                messages: vec![message(None, text), message(Some(0), "private-reply")],
                resolved_by: Some(author),
            },
        )])
    }

    #[test]
    fn only_visible_lines_reach_the_audience_and_private_view_is_redacted_in_debug() {
        let deck = SlideshowDeck::new(vec![
            slide(258, false, "Agenda", "private-script\r\nnext"),
            slide(257, true, "private-draft", "private-hidden-note"),
            slide(256, false, "结束", ""),
        ]);
        let threads = review_for(256, "private-\u{202e}comment");
        let audience = project_audience(Audience, &deck, &threads, MAX_TEXT_BYTES).unwrap();
        assert_eq!(
            audience,
            [
                AudienceSlide {
                    index: 0,
                    slide_id: SlideId(258),
                    lines: vec!["Agenda".into()]
                },
                AudienceSlide {
                    index: 1,
                    slide_id: SlideId(256),
                    lines: vec!["结束".into()]
                },
            ]
        );
        let presenter = project_presenter(Presenter, &deck, &threads, MAX_TEXT_BYTES).unwrap();
        let [first, hidden, last] = presenter.as_slice() else {
            panic!("expected three presenter slides");
        };
        assert_eq!(first.notes.as_str(), "private-script\nnext");
        assert!(first.comments.is_empty());
        assert!(hidden.hidden);
        assert_eq!(hidden.lines, ["private-draft"]);
        assert_eq!(hidden.notes.as_str(), "private-hidden-note");
        assert_eq!(last.slide_id, SlideId(256));
        assert_eq!(last.comments, ["private-comment", "private-reply"]);
        assert!(!format!("{audience:?}{presenter:#?}").contains("private-"));
        assert_eq!(
            project_audience(Audience, &deck, &threads, MAX_TEXT_BYTES),
            Ok(audience)
        );
    }

    #[test]
    fn missing_and_mismatched_grants_fail_before_input_inspection() {
        let deck = SlideshowDeck::default();
        let threads = BTreeMap::new();
        for role in [ProjectionRole::default(), Presenter] {
            assert_eq!(project_audience(role, &deck, &threads, 0), Err(Denied));
        }
        for role in [ProjectionRole::default(), Audience] {
            assert_eq!(project_presenter(role, &deck, &threads, 0), Err(Denied));
        }
    }

    #[test]
    fn refuses_private_lines_even_across_slides_and_after_normalization() {
        let threads = review_for(257, "  private-comment  ");
        for suffix in ["script", "draft", "hidden-note", "comment", "reply"] {
            let deck = SlideshowDeck::new(vec![
                slide(
                    256,
                    false,
                    "prefix private-",
                    "other\r\nprivate-\u{202e}script",
                ),
                slide(257, true, "private-draft", "private-hidden-note"),
                slide(258, false, &format!("{suffix} tail"), ""),
            ]);
            let result = project_audience(Audience, &deck, &threads, MAX_TEXT_BYTES);
            assert_eq!(result, Err(PrivateTextCollision));
            assert!(!format!("{result:#?}").contains("private-"));
        }
    }

    #[test]
    fn invisible_characters_cannot_disguise_public_or_private_text() {
        let threads = review_for(256, "private-\u{2060}comment");
        for ch in [
            '\u{200b}', '\u{feff}', '\u{2060}', '\u{00ad}', '\u{2028}', '\u{2029}',
        ] {
            let disguised = format!("private-{ch}script");
            let public = SlideshowDeck::new(vec![slide(256, false, &disguised, "")]);
            assert_eq!(
                project_audience(Audience, &public, &threads, MAX_TEXT_BYTES),
                Err(InvalidDeck)
            );
            let deck = SlideshowDeck::new(vec![slide(256, false, "private-script", &disguised)]);
            assert_eq!(
                project_audience(Audience, &deck, &threads, MAX_TEXT_BYTES),
                Err(PrivateTextCollision)
            );
            let presenter = project_presenter(Presenter, &deck, &threads, MAX_TEXT_BYTES).unwrap();
            assert_eq!(presenter[0].notes.as_str(), "private-script");
            assert_eq!(presenter[0].comments, ["private-comment", "private-reply"]);
        }
    }

    #[test]
    fn unicode_line_breaks_separate_private_fragments_before_and_after_cleanup() {
        for separator in ['\u{2028}', '\u{2029}'] {
            for fragment in ["secret", "sec\u{200b}ret"] {
                let notes = format!("other{separator}{fragment}{separator}more");
                let deck = SlideshowDeck::new(vec![slide(256, false, "secret", &notes)]);
                assert_eq!(
                    project_audience(Audience, &deck, &BTreeMap::new(), MAX_TEXT_BYTES),
                    Err(PrivateTextCollision)
                );
            }
        }
    }

    #[test]
    fn output_budget_charges_utf8_per_destination_before_cleanup() {
        let deck = SlideshowDeck::new(vec![
            slide(256, false, "字", "é\r\n"),
            slide(257, true, "xy", ""),
        ]);
        let threads = review_for(257, "abc");
        let all = "字é\r\nxyabcprivate-reply".len();
        assert!(project_presenter(Presenter, &deck, &threads, all).is_ok());
        assert_eq!(
            project_presenter(Presenter, &deck, &threads, all - 1),
            Err(OutputLimit)
        );
        assert!(project_audience(Audience, &deck, &threads, 3).is_ok());
        for limit in [0, 2, MAX_TEXT_BYTES + 1, usize::MAX] {
            assert_eq!(
                project_audience(Audience, &deck, &threads, limit),
                Err(OutputLimit)
            );
        }
    }

    #[test]
    fn refuses_empty_ambiguous_or_unbound_inputs() {
        let visible = slide(256, false, "title", "");
        let hidden = slide(256, true, "private", "");
        for slides in [
            vec![],
            vec![hidden.clone()],
            vec![visible.clone(), hidden],
            vec![slide(0, false, "", "")],
            vec![slide(256, false, "disguised\u{202e}text", "")],
        ] {
            let deck = SlideshowDeck::new(slides);
            assert_eq!(
                project_audience(Audience, &deck, &BTreeMap::new(), MAX_TEXT_BYTES),
                Err(InvalidDeck)
            );
        }
        let deck = SlideshowDeck::new(vec![visible]);
        let orphan = review_for(257, "private");
        assert_eq!(
            project_audience(Audience, &deck, &orphan, MAX_TEXT_BYTES),
            Err(InvalidReview)
        );
        assert_eq!(
            project_presenter(Presenter, &deck, &orphan, MAX_TEXT_BYTES),
            Err(InvalidReview)
        );
    }

    #[test]
    fn excluded_content_cannot_bypass_input_limits() {
        let visible = slide(256, false, "", "");
        let project = |slides| {
            project_audience(
                Audience,
                &SlideshowDeck::new(slides),
                &BTreeMap::new(),
                MAX_TEXT_BYTES,
            )
        };
        let mut hidden = slide(257, true, "", "");
        hidden.lines = vec![String::new(); MAX_LINES];
        assert_eq!(project(vec![visible.clone(), hidden]), Err(InputLimit));
        assert_eq!(
            project(vec![visible.clone(); MAX_SLIDES + 1]),
            Err(InputLimit)
        );
        let oversized = slide(257, true, "", &"x".repeat(MAX_NOTES_BYTES + 1));
        assert_eq!(project(vec![visible.clone(), oversized]), Err(InputLimit));
        let mut exact = slide(257, true, "", "");
        exact.lines = vec!["x".repeat(MAX_NOTES_BYTES); MAX_TEXT_BYTES / MAX_NOTES_BYTES];
        let deck = SlideshowDeck::new(vec![visible, exact]);
        assert!(project_audience(Audience, &deck, &BTreeMap::new(), MAX_TEXT_BYTES).is_ok());
        assert_eq!(
            project_audience(Audience, &deck, &review_for(257, "x"), MAX_TEXT_BYTES),
            Err(InputLimit)
        );
    }

    #[test]
    fn refuses_oversized_reviews_and_excessive_collision_work() {
        let deck = SlideshowDeck::new(vec![slide(256, false, "x", "")]);
        let oversized = review_for(256, &"字".repeat(review::MAX_TEXT_BYTES / 3 + 1));
        assert_eq!(
            project_audience(Audience, &deck, &oversized, 1),
            Err(InputLimit)
        );
        let mut remaining = 5;
        assert_eq!(check_private("title", "one", &mut remaining), Ok(()));
        assert_eq!(
            check_private("title", "two", &mut remaining),
            Err(ScanLimit)
        );
    }
}
