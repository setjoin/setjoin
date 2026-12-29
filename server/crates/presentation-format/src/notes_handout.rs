//! Read-only helpers for decoded presentation parts. Notes stay on the
//! presenter side. Handout planning accepts only the chosen slide IDs.
//! These helpers do not change which packages [`crate::open`] admits for editing.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::Node;

use crate::master_theme::{
    Diagnostic, InheritanceEngine, ResolvedBackground, ResolvedElement, Slide, SlideLayout,
    SlideMaster, Theme,
};
use crate::model::ro;
use crate::ooxml::{child, is_el, parse_xml, A_NS, MC_NS, PM_NS};
use crate::{ReadOnlyCode, ReadOnlyReason, SlideId, SpeakerNotes};

/// Slide, layout and master, counting the starting slide. The master owns
/// the theme reference and terminates the parent walk.
pub const MAX_INHERITANCE_DEPTH: usize = 3;

/// Parent links are canonical OPC part names. Check them independently of
/// typed model IDs, which can legitimately coincide across different roles.
/// A master's list of child layouts is never a parent link.
#[derive(Clone, Copy, Debug)]
pub enum InheritancePart<'a> {
    Slide {
        slide: &'a Slide,
        layout: &'a str,
    },
    Layout {
        layout: &'a SlideLayout,
        master: &'a str,
    },
    Master {
        master: &'a SlideMaster,
        theme: &'a Theme,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InheritanceError {
    MissingPart,
    Cycle,
    DepthExceeded,
    InvalidChain,
    Definition(Diagnostic),
}

impl From<Diagnostic> for InheritanceError {
    fn from(value: Diagnostic) -> Self {
        Self::Definition(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSlide {
    pub slide: SlideId,
    pub background: ResolvedBackground,
    /// In slide drawing order, including hidden elements and property sources.
    pub elements: Vec<ResolvedElement>,
}

/// Follow only the requested slide's ancestry. Validate the complete path
/// before applying the crate's master defaults, placeholder and local overrides.
/// A broken binding fails the whole resolution without returning partial styles.
pub fn resolve_inheritance(
    parts: &BTreeMap<&str, InheritancePart<'_>>,
    slide_part: &str,
) -> Result<ResolvedSlide, InheritanceError> {
    use InheritancePart::{Layout, Master, Slide};

    let mut seen = BTreeSet::new();
    let mut path = Vec::new();
    let mut name = slide_part;
    loop {
        if !seen.insert(name) {
            return Err(InheritanceError::Cycle);
        }
        if path.len() >= MAX_INHERITANCE_DEPTH {
            return Err(InheritanceError::DepthExceeded);
        }
        let part = *parts.get(name).ok_or(InheritanceError::MissingPart)?;
        path.push(part);
        name = match part {
            Slide { layout, .. } => layout,
            Layout { master, .. } => master,
            Master { .. } => break,
        };
    }
    let &[Slide { slide, .. }, Layout { layout, .. }, Master { master, theme }] = path.as_slice()
    else {
        return Err(InheritanceError::InvalidChain);
    };

    // Inserting just this chain also checks each typed ID against its parent.
    let mut engine = InheritanceEngine::new();
    engine.insert_theme(theme.clone())?;
    engine.insert_master(master.clone())?;
    engine.insert_layout(layout.clone())?;
    engine.insert_slide(slide.clone())?;
    Ok(ResolvedSlide {
        slide: slide.id,
        background: engine.resolve_background(slide.id)?,
        elements: slide
            .elements
            .iter()
            .map(|element| engine.resolve_element(slide.id, element.id))
            .collect::<Result<_, _>>()?,
    })
}

/// UTF-8 byte limit for one notes XML part.
pub const MAX_NOTES_XML_BYTES: usize = 1024 * 1024;
/// UTF-8 byte limit for plain text before control removal, including separators.
pub const MAX_NOTES_BYTES: usize = 64 * 1024;

fn notes_limit() -> ReadOnlyReason {
    ro(
        ReadOnlyCode::LimitExceeded,
        "speaker notes exceed text limit",
    )
}

/// Normalize CRLF and lone CR to LF. Preserve tabs and line breaks, removing
/// other control characters and directional formatting controls. Refuse oversized
/// input before allocating, so a caller never mistakes truncated notes for complete text.
pub fn sanitize_notes(text: &str) -> Result<SpeakerNotes, ReadOnlyReason> {
    if text.len() > MAX_NOTES_BYTES {
        return Err(notes_limit());
    }
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                chars.next_if_eq(&'\n');
                output.push('\n');
            }
            '\t' | '\n' => output.push(ch),
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => {}
            _ if ch.is_control() => {}
            _ => output.push(ch),
        }
    }
    Ok(SpeakerNotes::new(output))
}

// Resolve every Requires prefix in the Choice's own scope. The notes reader
// supports only core DrawingML and PresentationML.
fn note_branch<'a, 'input>(wrapper: Node<'a, 'input>) -> Option<Node<'a, 'input>> {
    for choice in wrapper.children().filter(|n| is_el(*n, MC_NS, "Choice")) {
        let requires = choice
            .attribute("Requires")
            .unwrap_or_default()
            .trim_ascii();
        if !requires.is_empty()
            && requires.split_ascii_whitespace().all(|prefix| {
                matches!(
                    choice.lookup_namespace_uri(Some(prefix)),
                    Some(A_NS | PM_NS)
                )
            })
        {
            return Some(choice);
        }
    }
    child(wrapper, MC_NS, "Fallback")
}

// A compatibility branch can wrap a whole shape or paragraph as well as a run.
// Resume at the wrapper's next sibling, keeping unrelated subtrees opaque.
fn note_children<'a, 'i>(parent: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    let mut children = parent.children();
    let mut pending = Vec::new();
    std::iter::from_fn(move || loop {
        let Some(node) = children.next() else {
            children = pending.pop()?;
            continue;
        };
        if !is_el(node, MC_NS, "AlternateContent") {
            return Some(node);
        }
        if let Some(branch) = note_branch(node) {
            pending.push(std::mem::replace(&mut children, branch.children()));
        }
    })
}

fn note_child<'a, 'i>(parent: Node<'a, 'i>, ns: &str, name: &str) -> Option<Node<'a, 'i>> {
    note_children(parent).find(|node| is_el(*node, ns, name))
}

fn append_note_runs(
    parent: Node<'_, '_>,
    append: &mut impl FnMut(&str) -> Result<(), ReadOnlyReason>,
) -> Result<(), ReadOnlyReason> {
    for run in note_children(parent) {
        if is_el(run, A_NS, "br") {
            append("\n")?;
        } else if is_el(run, A_NS, "tab") {
            append("\t")?;
        } else if is_el(run, A_NS, "r") || is_el(run, A_NS, "fld") {
            if let Some(value) = note_child(run, A_NS, "t").and_then(|node| node.text()) {
                append(value)?;
            }
        }
    }
    Ok(())
}

/// Extract plain text from one `p:notes` XML part. Only body placeholders
/// contribute text. Skip slide images, headers, dates, page numbers, unrelated
/// shapes and extension data. A page without a body has empty notes.
/// At each compatibility wrapper, read the first supported choice or its fallback.
pub fn extract_speaker_notes(xml: &str) -> Result<SpeakerNotes, ReadOnlyReason> {
    if xml.len() > MAX_NOTES_XML_BYTES {
        return Err(ro(
            ReadOnlyCode::LimitExceeded,
            "speaker notes exceed XML limit",
        ));
    }
    let doc = parse_xml("speaker notes", xml)?;
    let root = doc.root_element();
    let tree = note_child(root, PM_NS, "cSld")
        .filter(|_| is_el(root, PM_NS, "notes"))
        .and_then(|slide| note_child(slide, PM_NS, "spTree"))
        .ok_or_else(|| ro(ReadOnlyCode::UnsupportedPart, "expected a notes shape tree"))?;

    let mut text = String::new();
    let mut append = |fragment: &str| -> Result<(), ReadOnlyReason> {
        if text
            .len()
            .checked_add(fragment.len())
            .is_none_or(|n| n > MAX_NOTES_BYTES)
        {
            return Err(notes_limit());
        }
        text.push_str(fragment);
        Ok(())
    };
    let mut first = true;
    for shape in note_children(tree).filter(|node| is_el(*node, PM_NS, "sp")) {
        let role = note_child(shape, PM_NS, "nvSpPr")
            .and_then(|node| note_child(node, PM_NS, "nvPr"))
            .and_then(|node| note_child(node, PM_NS, "ph"))
            .and_then(|node| node.attribute("type"));
        if role != Some("body") {
            continue;
        }
        let Some(body) = note_child(shape, PM_NS, "txBody") else {
            continue;
        };
        for paragraph in note_children(body).filter(|node| is_el(*node, A_NS, "p")) {
            if !first {
                append("\n")?;
            }
            first = false;
            append_note_runs(paragraph, &mut append)?;
        }
    }
    sanitize_notes(&text)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Orientation {
    Portrait,
    Landscape,
}

/// Zero-based grid coordinates measured from the top left of the printable area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandoutSlot {
    pub slide: SlideId,
    pub row: usize,
    pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoutPage {
    pub page_index: usize,
    pub orientation: Orientation,
    pub rows: usize,
    pub columns: usize,
    pub slots: Vec<HandoutSlot>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedSlidesPerPage(pub usize);

/// Plan the caller's print selection in row-major order. Page indices start
/// at zero. The final sheet retains the full grid, without synthetic slides.
/// Only one page of slots needs to be allocated at a time.
pub fn plan_handouts(
    slides: &[SlideId],
    slides_per_page: usize,
    orientation: Orientation,
) -> Result<impl ExactSizeIterator<Item = HandoutPage> + '_, UnsupportedSlidesPerPage> {
    let (rows, columns) = match slides_per_page {
        1 => (1, 1),
        2 => (2, 1),
        3 => (3, 1),
        4 => (2, 2),
        6 => (3, 2),
        9 => (3, 3),
        other => return Err(UnsupportedSlidesPerPage(other)),
    };
    let (rows, columns) = match orientation {
        Orientation::Portrait => (rows, columns),
        Orientation::Landscape => (columns, rows),
    };
    // The exhaustive table above admits only nonzero chunk sizes.
    Ok(slides
        .chunks(slides_per_page)
        .enumerate()
        .map(move |(page_index, page)| {
            let positions = (0..rows).flat_map(|row| (0..columns).map(move |column| (row, column)));
            HandoutPage {
                page_index,
                orientation,
                rows,
                columns,
                slots: page
                    .iter()
                    .zip(positions)
                    .map(|(&slide, (row, column))| HandoutSlot { slide, row, column })
                    .collect(),
            }
        }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::master_theme::{
        Background, ColorRef, ColorScheme, DiagnosticCode, FontScheme, FontSet, Geometry, LayoutId,
        LayoutPlaceholder, MasterId, MasterPlaceholder, PlaceholderId, ResolutionSource, RgbColor,
        SlideElement, TextStyle, ThemeId,
    };
    use crate::{ObjectId, PlaceholderKind, PlaceholderRef};

    fn resolve_body(reference: PlaceholderRef) -> Result<ResolvedSlide, InheritanceError> {
        let fonts = FontSet::new("Arial", "SimSun", "Tahoma");
        let theme = Theme::new(
            ThemeId(1),
            "Theme",
            ColorScheme::from_array([RgbColor::BLACK; 12]),
            FontScheme::new(fonts.clone(), fonts),
        );
        let id = PlaceholderId(2);
        let master = SlideMaster::new(MasterId(1), "Master", theme.id).with_placeholder(
            MasterPlaceholder::new(id, PlaceholderKind::Body, Geometry::new(5, 7, 90, 60))
                .with_text_style(
                    TextStyle::new()
                        .with_bold(true)
                        .with_size_hundredths_pt(1800),
                ),
        );
        let layout = SlideLayout::new(LayoutId(1), "Layout", master.id)
            .with_background(Background::solid(ColorRef::rgb(12, 34, 56)))
            .with_placeholder(
                LayoutPlaceholder::new(id, PlaceholderKind::Body)
                    .with_text_style(TextStyle::new().with_italic(true))
                    .with_hidden(true),
            );
        let slide = Slide::new(SlideId(256), "Slide", layout.id).with_element(
            SlideElement::new(ObjectId(3), "Text")
                .with_placeholder(reference)
                .with_text_style(TextStyle::new().with_bold(false))
                .with_hidden(false),
        );
        let parts = BTreeMap::from([
            (
                "master",
                InheritancePart::Master {
                    master: &master,
                    theme: &theme,
                },
            ),
            (
                "slide",
                InheritancePart::Slide {
                    slide: &slide,
                    layout: "layout",
                },
            ),
            (
                "layout",
                InheritancePart::Layout {
                    layout: &layout,
                    master: "master",
                },
            ),
        ]);
        resolve_inheritance(&parts, "slide")
    }

    #[test]
    fn resolves_sparse_overrides_by_placeholder_with_provenance() {
        let resolved = resolve_body(PlaceholderRef::by_idx(2)).unwrap();
        assert_eq!(
            Ok(resolved.clone()),
            resolve_body(PlaceholderRef::by_kind(PlaceholderKind::Body))
        );
        assert_eq!(resolved.background.source, ResolutionSource::Layout);
        let element = resolved.elements.first().unwrap();
        assert_eq!(element.placeholder, Some(PlaceholderId(2)));
        assert_eq!(element.geometry, Geometry::new(5, 7, 90, 60));
        assert_eq!(element.size_hundredths_pt, Some(1800));
        assert_eq!(element.size_source, ResolutionSource::MasterPlaceholder);
        assert!(element.italic);
        assert_eq!(element.italic_source, ResolutionSource::LayoutPlaceholder);
        assert!(!element.bold);
        assert_eq!(element.bold_source, ResolutionSource::SlideElement);
        assert!(element.visible);
    }

    #[test]
    fn refuses_unresolved_placeholder_instead_of_returning_partial_styles() {
        assert!(matches!(
            resolve_body(PlaceholderRef::by_idx(99)),
            Err(InheritanceError::Definition(Diagnostic {
                code: DiagnosticCode::UnresolvedPlaceholder,
                ..
            }))
        ));
    }

    #[test]
    fn detects_cycles_missing_parts_and_overlong_paths() {
        let slide = Slide::new(SlideId(256), "Slide", LayoutId(1));
        let layout = SlideLayout::new(LayoutId(1), "Layout", MasterId(1));
        let mut parts = BTreeMap::from([(
            "s",
            InheritancePart::Slide {
                slide: &slide,
                layout: "l",
            },
        )]);
        assert_eq!(
            resolve_inheritance(&parts, "s"),
            Err(InheritanceError::MissingPart)
        );
        for parent in ["s", "l"] {
            parts.insert(
                "l",
                InheritancePart::Layout {
                    layout: &layout,
                    master: parent,
                },
            );
            assert_eq!(
                resolve_inheritance(&parts, "s"),
                Err(InheritanceError::Cycle)
            );
        }
        parts.insert(
            "l",
            InheritancePart::Layout {
                layout: &layout,
                master: "extra",
            },
        );
        parts.insert(
            "extra",
            InheritancePart::Layout {
                layout: &layout,
                master: "m",
            },
        );
        assert_eq!(
            resolve_inheritance(&parts, "s"),
            Err(InheritanceError::DepthExceeded)
        );
    }

    #[test]
    fn normalizes_line_endings_and_removes_controls_idempotently() {
        let clean = sanitize_notes("讲\0解\r\nA\tB\rC\n\u{1b}\u{7f}\u{85}\u{202e}🎤").unwrap();
        assert_eq!(clean.as_str(), "讲解\nA\tB\nC\n🎤");
        assert_eq!(sanitize_notes(clean.as_str()).unwrap(), clean);
    }

    fn notes_xml(paragraphs: &str) -> String {
        format!(
            r#"<p:notes xmlns:p="{PM_NS}" xmlns:a="{A_NS}"><p:cSld><p:spTree>
            <p:sp><p:nvSpPr><p:nvPr><p:ph type="sldNum"/></p:nvPr></p:nvSpPr>
                <p:txBody><a:p><a:fld><a:t>123</a:t></a:fld></a:p></p:txBody></p:sp>
            <p:sp><p:nvSpPr><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr>
                <p:txBody>{paragraphs}</p:txBody></p:sp>
        </p:spTree></p:cSld></p:notes>"#
        )
    }

    #[test]
    fn extracts_body_runs_fields_breaks_and_blank_paragraphs_only() {
        let xml = notes_xml(
            r#"<a:p><a:r><a:t>A &amp; </a:t></a:r><a:r><a:t>B</a:t></a:r>
            <a:br/><a:fld><a:t>日期</a:t></a:fld><a:tab/><a:r><a:t>ok&#x7F;</a:t></a:r>
            <a:extLst><a:r><a:t>ignore</a:t></a:r></a:extLst></a:p>
            <a:p/><a:p><a:r><a:t>done</a:t></a:r></a:p>"#,
        );
        assert_eq!(
            extract_speaker_notes(&xml).unwrap().as_str(),
            "A & B\n日期\tok\n\ndone"
        );
        assert!(extract_speaker_notes(&xml.replace("\"body\"", "\"ftr\""))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn playback_returns_a_compatibility_wrapped_cue_once() {
        use crate::deck_playback_facade::DeckPlayback;
        use crate::ooxml::R_NS;
        use crate::tests::fixture::Fixture;

        let mut fixture = Fixture::standard();
        fixture.replace(
            "ppt/slides/_rels/slide1.xml.rels",
            "</Relationships>",
            &format!(
                r#"<Relationship Id="n7" Type="{R_NS}/notesSlide"
                Target="../notesSlides/notesSlide7.xml"/></Relationships>"#
            ),
        );
        let cue = "<a:r><a:t>Private cue</a:t></a:r>";
        fixture.set(
            "ppt/notesSlides/notesSlide7.xml",
            notes_xml(&format!(
                r#"<a:p><mc:AlternateContent xmlns:mc="{MC_NS}">
                    <mc:Choice Requires="a">{cue}</mc:Choice>
                    <mc:Fallback>{cue}</mc:Fallback>
                </mc:AlternateContent></a:p>"#
            )),
        );
        let deck = DeckPlayback::from_pptx(&fixture.bytes()).unwrap();
        assert_eq!(
            deck.presenter_notes(SlideId(256)).unwrap().as_str(),
            "Private cue"
        );
    }

    #[test]
    fn playback_reopens_wrapped_notes_on_their_hidden_slide() {
        use crate::deck_playback_facade::DeckPlayback;
        use crate::ooxml::R_NS;
        use crate::slide_diff::{Change, Target};
        use crate::tests::fixture::Fixture;

        let mut fixture = Fixture::standard();
        let hidden = SlideId(257);
        let page = "ppt/notesSlides/notesSlide7.xml";
        fixture.replace(
            "ppt/slides/_rels/slide2.xml.rels",
            "</Relationships>",
            &format!(
                r#"<Relationship Id="n7" Type="{R_NS}/notesSlide"
                Target="../notesSlides/notesSlide7.xml"/></Relationships>"#
            ),
        );
        fixture.set(
            page,
            format!(
                r#"<p:notes xmlns:p="{PM_NS}" xmlns:a="{A_NS}" xmlns:mc="{MC_NS}"
                    xmlns:extra="urn:extra"><p:cSld><p:spTree>
                <mc:AlternateContent>
                    <mc:Choice Requires="extra"><extra:shape/></mc:Choice>
                    <mc:Fallback>
                        <p:sp><p:nvSpPr><p:nvPr>
                            <mc:AlternateContent>
                                <mc:Choice Requires="p"><p:ph type="body"/></mc:Choice>
                                <mc:Fallback><p:ph type="ftr"/></mc:Fallback>
                            </mc:AlternateContent>
                        </p:nvPr></p:nvSpPr>
                            <p:txBody>
                                <a:p><a:r><a:t>Pause</a:t></a:r></a:p>
                                <mc:AlternateContent>
                                    <mc:Choice Requires="a">
                                        <a:p/><a:p><a:r><a:t>问题 &amp; 答案</a:t></a:r></a:p>
                                    </mc:Choice>
                                    <mc:Fallback>
                                        <a:p><a:r><a:t>unused</a:t></a:r></a:p>
                                    </mc:Fallback>
                                </mc:AlternateContent>
                                <a:p><a:r><a:t>End</a:t></a:r></a:p>
                            </p:txBody>
                        </p:sp>
                    </mc:Fallback>
                </mc:AlternateContent>
                </p:spTree></p:cSld></p:notes>"#
            ),
        );
        let original = fixture.bytes();
        let read_only = crate::open(original.clone()).into_read_only().unwrap();
        assert_eq!(read_only.original_bytes(), original.as_slice());
        let deck = DeckPlayback::from_pptx(read_only.original_bytes()).unwrap();
        assert!(!deck.visible_slides().contains(&hidden));
        assert!(deck.presenter_notes(SlideId(256)).unwrap().is_empty());
        assert_eq!(
            deck.presenter_notes(hidden).unwrap().as_str(),
            "Pause\n\n问题 & 答案\nEnd"
        );

        // Supply a later package revision. Native notes edits stay outside the editor.
        fixture.replace(page, "问题", "提问");
        let updated = DeckPlayback::from_pptx(&fixture.bytes()).unwrap();
        assert_eq!(
            updated.presenter_notes(hidden).unwrap().as_str(),
            "Pause\n\n提问 & 答案\nEnd"
        );
        let diff = updated.review(Some(&original), &[]).unwrap().diff.unwrap();
        assert_eq!(
            diff.changes,
            BTreeMap::from([(Target::SpeakerNotes(hidden), Change::Modified)])
        );
    }

    #[test]
    fn only_selected_paragraphs_count_toward_the_notes_limit() {
        let page = |fallback: &str| {
            notes_xml(&format!(
                r#"<mc:AlternateContent xmlns:mc="{MC_NS}" xmlns:extra="urn:extra">
                    <mc:Choice Requires="extra"><a:p><a:r><a:t>ignored</a:t></a:r></a:p></mc:Choice>
                    {fallback}
                </mc:AlternateContent>"#
            ))
        };
        assert!(extract_speaker_notes(&page("")).unwrap().is_empty());
        let cue = "🎤".repeat(MAX_NOTES_BYTES / 4);
        let xml = page(&format!(
            "<mc:Fallback><a:p><a:r><a:t>{cue}</a:t></a:r></a:p></mc:Fallback>"
        ));
        assert_eq!(extract_speaker_notes(&xml).unwrap().as_str(), cue);
        let over = xml.replace("</mc:Fallback>", "<a:p/></mc:Fallback>");
        assert_eq!(
            extract_speaker_notes(&over).unwrap_err().code,
            ReadOnlyCode::LimitExceeded
        );
    }

    #[test]
    fn selects_first_supported_choice_and_nested_fallback_in_run_order() {
        let xml = notes_xml(&format!(
            r#"<a:p xmlns:mc="{MC_NS}" xmlns:future="urn:future">
                <a:r><a:t>before</a:t></a:r>
                <mc:AlternateContent>
                    <mc:Choice Requires="a future"><a:r><a:t>unsupported</a:t></a:r></mc:Choice>
                    <mc:Choice xmlns:x="{A_NS}" Requires="x p">
                        <a:tab/><a:fld><a:t>chosen</a:t></a:fld><a:br/>
                        <mc:AlternateContent>
                            <mc:Choice Requires="future"><a:r><a:t>unknown</a:t></a:r></mc:Choice>
                            <mc:Fallback><a:r><a:t>fall&#x202e;back</a:t></a:r></mc:Fallback>
                        </mc:AlternateContent>
                        <a:extLst><a:r><a:t>ignore</a:t></a:r></a:extLst>
                    </mc:Choice>
                    <mc:Choice Requires="a"><a:r><a:t>later</a:t></a:r></mc:Choice>
                    <mc:Fallback><a:r><a:t>unused</a:t></a:r></mc:Fallback>
                </mc:AlternateContent>
                <a:r><a:t> after</a:t></a:r>
            </a:p>"#
        ));
        assert_eq!(
            extract_speaker_notes(&xml).unwrap().as_str(),
            "before\tchosen\nfallback after"
        );
    }

    #[test]
    fn rejects_malformed_or_unrelated_xml() {
        assert!(extract_speaker_notes("<broken").is_err());
        assert!(extract_speaker_notes(&notes_xml("").replace("p:notes", "p:sld")).is_err());
        assert!(extract_speaker_notes(&notes_xml("").replace(PM_NS, "urn:other")).is_err());
        assert!(extract_speaker_notes(&format!(
            "<!DOCTYPE notes [<!ENTITY x 'x'>]>{}",
            notes_xml("")
        ))
        .is_err());
    }

    #[test]
    fn limits_utf8_bytes_for_plain_text_and_xml() {
        let exact = "🎤".repeat(MAX_NOTES_BYTES / 4);
        assert_eq!(sanitize_notes(&exact).unwrap().as_str(), exact);
        let over = format!("{exact}!");
        assert_eq!(
            sanitize_notes(&over).unwrap_err().code,
            ReadOnlyCode::LimitExceeded
        );
        let paragraph = format!("<a:p><a:r><a:t>{exact}</a:t></a:r></a:p>");
        assert_eq!(
            extract_speaker_notes(&notes_xml(&paragraph))
                .unwrap()
                .as_str(),
            exact
        );
        let xml = notes_xml(&format!("{paragraph}<a:p/>"));
        assert_eq!(
            extract_speaker_notes(&xml).unwrap_err().code,
            ReadOnlyCode::LimitExceeded
        );
        let oversized = " ".repeat(MAX_NOTES_XML_BYTES + 1);
        assert_eq!(
            extract_speaker_notes(&oversized).unwrap_err().code,
            ReadOnlyCode::LimitExceeded
        );
    }

    #[test]
    fn plans_every_grid_in_both_orientations_in_selection_order() {
        let slides: Vec<_> = (256..275).rev().map(SlideId).collect();
        for (count, rows, cols) in [
            (1, 1, 1),
            (2, 2, 1),
            (3, 3, 1),
            (4, 2, 2),
            (6, 3, 2),
            (9, 3, 3),
        ] {
            for (orientation, height, width) in [
                (Orientation::Portrait, rows, cols),
                (Orientation::Landscape, cols, rows),
            ] {
                let pages = plan_handouts(&slides, count, orientation).unwrap();
                let sheets = slides.chunks(count);
                assert_eq!(pages.len(), sheets.len());
                for (index, (page, expected)) in pages.zip(sheets).enumerate() {
                    assert_eq!(page.page_index, index);
                    assert_eq!(page.orientation, orientation);
                    assert_eq!((page.rows, page.columns), (height, width));
                    assert_eq!(page.slots.len(), expected.len());
                    for (i, (slot, &slide)) in page.slots.iter().zip(expected).enumerate() {
                        assert_eq!(Some(slot.row), i.checked_div(width));
                        assert_eq!(Some(slot.column), i.checked_rem(width));
                        assert_eq!(slot.slide, slide);
                    }
                }
            }
        }
    }

    #[test]
    fn empty_selection_and_invalid_capacities() {
        assert_eq!(
            plan_handouts(&[], 6, Orientation::Portrait).unwrap().len(),
            0
        );
        for count in [0, 5, 7, 8, 10, usize::MAX] {
            assert_eq!(
                plan_handouts(&[], count, Orientation::Landscape).err(),
                Some(UnsupportedSlidesPerPage(count))
            );
        }
    }
}
