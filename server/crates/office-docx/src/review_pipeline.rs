//! Merge decoded Word snapshots, personalize explicit field runs and open a review.
//!
//! The conflict-free merge is the baseline. Only subsequent edits are revisions.
//! No package writes or partial results. Keep the returned revision high-water
//! mark alongside saved fragments, including after accepting or rejecting edits.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::mail_merge_eval::{self as mail, Field, Record};
use crate::model::{is_attr_safe, push_escaped_attr, push_escaped_text};
use crate::package::WML_NS;
use crate::style_cascade::{self, Kind, StyleCascade};
use crate::three_way_merge::{self, ConflictHunk, MergeLimits, Paragraph, Versions};
use crate::tracked_changes::{
    self, Attribution, CommentAnchor, OoxmlFragments, RevisionId, TrackedChanges,
};

/// Each review mutation clones and validates the document. Charge rendered
/// XML, annotations and inserted bytes once for import and once per mutation.
pub const MAX_REVIEW_WORK: usize = 1_000_000;
/// Even a sequence of nested insertions must fit the review XML depth limit.
pub const MAX_EDITS: usize = 64;
/// Bound repeated walks over shared ancestor properties.
pub const MAX_DISTINCT_STYLES: usize = 256;

/// Each (paragraph ID, run ID) identifies a whole cached result to replace.
/// Instructions come only from this mapping. NEXT follows merged document order.
#[derive(Debug, Clone, Copy)]
pub struct MailMerge<'a> {
    pub instructions: &'a BTreeMap<(u32, u32), &'a str>,
    pub records: &'a [Record],
    pub start: usize,
}

/// Offsets count Unicode scalars in the current raw, personalized paragraph.
/// Deletions use half-open ranges. Decisions never release issued IDs.
#[derive(Debug, Clone, Copy)]
pub enum Edit<'a> {
    Insert {
        paragraph_id: u32,
        offset: usize,
        text: &'a str,
        by: &'a Attribution,
    },
    Delete {
        paragraph_id: u32,
        start: usize,
        end: usize,
        by: &'a Attribution,
    },
    Accept(RevisionId),
    Reject(RevisionId),
}

#[derive(Debug)]
pub struct ReviewRequest<'a> {
    pub versions: Versions<&'a [Paragraph]>,
    pub limits: MergeLimits,
    pub styles_xml: &'a str,
    pub mail: Option<MailMerge<'a>>,
    /// Greatest ID issued in each snapshot, including already decided edits.
    pub last_revision_ids: Versions<Option<RevisionId>>,
    pub edits: &'a [Edit<'a>],
}

#[derive(Debug)]
pub struct ReviewOutput {
    /// The merged template retains stable IDs and original cached results.
    pub merged: Vec<Paragraph>,
    /// Validated sheet for inspecting inherited properties and their sources.
    pub styles: StyleCascade,
    /// Personalized content with style references, comments and review edits.
    pub review: TrackedChanges,
    /// Final zero-based record index when mail merge was requested.
    pub record_index: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<'a> {
    Merge(three_way_merge::MergeError),
    Conflicts(Vec<ConflictHunk<'a>>),
    Style(style_cascade::Error),
    Mail(mail::Error),
    MissingFieldTarget,
    UnknownParagraph(u32),
    Review(tracked_changes::Error),
    Limit(&'static str),
}

/// Stop at conflicts before reading recipient data. A merged paragraph comment
/// must have a nonempty rendered anchor and an ID unique across the document.
pub fn process(request: ReviewRequest<'_>) -> Result<ReviewOutput, Error<'_>> {
    let Versions { base, left, right } = request.versions;
    let merged = three_way_merge::plan_merge(base, left, right, request.limits)
        .map_err(Error::Merge)?
        .into_merged()
        .map_err(Error::Conflicts)?;
    if request.edits.len() > MAX_EDITS {
        return Err(Error::Limit("edits"));
    }
    let styles = StyleCascade::parse(request.styles_xml).map_err(Error::Style)?;
    validate_styles(&merged, &styles)?;

    let (results, record_index) = match request.mail {
        Some(input) => {
            let (results, index) = evaluate_fields(&merged, input)?;
            (results, Some(index))
        }
        None => (BTreeMap::new(), None),
    };
    let fragments = render(&merged, &results)?;
    if review_work(&merged, fragments.document_xml.len(), request.edits)
        .is_none_or(|work| work > MAX_REVIEW_WORK)
    {
        return Err(Error::Limit("review work"));
    }

    let ids = request.last_revision_ids;
    let last = ids.base.max(ids.left).max(ids.right);
    let mut review = TrackedChanges::resume(&fragments, last).map_err(Error::Review)?;
    attach_comments(&mut review, &merged).map_err(Error::Review)?;
    for &edit in request.edits {
        let paragraph = |id| {
            merged
                .iter()
                .position(|p| p.id == id)
                .ok_or(Error::UnknownParagraph(id))
        };
        match edit {
            Edit::Insert {
                paragraph_id,
                offset,
                text,
                by,
            } => review.track_insertion(paragraph(paragraph_id)?, offset, text, by.clone()),
            Edit::Delete {
                paragraph_id,
                start,
                end,
                by,
            } => review.track_deletion(paragraph(paragraph_id)?, start, end, by.clone()),
            Edit::Accept(id) => review.accept_revision(id).map(|_| ()),
            Edit::Reject(id) => review.reject_revision(id).map(|_| ()),
        }
        .map_err(Error::Review)?;
    }
    Ok(ReviewOutput {
        merged,
        styles,
        review,
        record_index,
    })
}

fn validate_styles(paragraphs: &[Paragraph], styles: &StyleCascade) -> Result<(), Error<'static>> {
    let mut seen = BTreeSet::new();
    for p in paragraphs {
        let paragraph = (Kind::Paragraph, p.style_id.as_deref());
        let runs = p
            .runs
            .iter()
            .map(|r| (Kind::Character, r.style_id.as_deref()));
        for (kind, id) in std::iter::once(paragraph).chain(runs) {
            if !seen.insert((kind, id)) {
                continue;
            }
            if seen.len() > MAX_DISTINCT_STYLES {
                return Err(Error::Limit("distinct styles"));
            }
            if id.is_some_and(|s| s.len() > 128 || !is_attr_safe(s)) {
                return Err(Error::Style(style_cascade::Error::Invalid("style id")));
            }
            styles.resolve(kind, id).map_err(Error::Style)?;
        }
    }
    Ok(())
}

type FieldResults = BTreeMap<(u32, u32), String>;

fn evaluate_fields(
    paragraphs: &[Paragraph],
    input: MailMerge<'_>,
) -> Result<(FieldResults, usize), Error<'static>> {
    if input.instructions.len() > mail::MAX_FIELDS {
        return Err(Error::Mail(mail::Error::TooManyFields));
    }
    let mut slots = Vec::new();
    let mut fields = Vec::new();
    for p in paragraphs {
        for run in &p.runs {
            let key = (p.id, run.id);
            if let Some(code) = input.instructions.get(&key) {
                slots.push(key);
                fields.push(Field::parse(code).map_err(Error::Mail)?);
            }
        }
    }
    if slots.len() != input.instructions.len() {
        return Err(Error::MissingFieldTarget);
    }
    let evaluation = mail::evaluate(&fields, input.records, input.start).map_err(Error::Mail)?;
    let results = slots.into_iter().zip(evaluation.results).collect();
    Ok((results, evaluation.record_index))
}

// Build only the small fragment grammar accepted by TrackedChanges. The XML
// parser decodes evaluator results once, alongside ordinary escaped run text.
fn render(
    paragraphs: &[Paragraph],
    results: &FieldResults,
) -> Result<OoxmlFragments, Error<'static>> {
    let mut body = format!("<w:body xmlns:w=\"{WML_NS}\">");
    for p in paragraphs {
        body.push_str("<w:p>");
        if let Some(style) = &p.style_id {
            body.push_str("<w:pPr><w:pStyle w:val=\"");
            push_escaped_attr(&mut body, style);
            body.push_str("\"/></w:pPr>");
        }
        for run in &p.runs {
            body.push_str("<w:r>");
            if let Some(style) = &run.style_id {
                body.push_str("<w:rPr><w:rStyle w:val=\"");
                push_escaped_attr(&mut body, style);
                body.push_str("\"/></w:rPr>");
            }
            body.push_str("<w:t xml:space=\"preserve\">");
            if let Some(escaped) = results.get(&(p.id, run.id)) {
                body.push_str(escaped);
            } else {
                if run.text.len() > MAX_REVIEW_WORK {
                    return Err(Error::Limit("review work"));
                }
                // XML normalizes CR to LF, which would change raw edit offsets.
                if run.text.contains('\r') {
                    return Err(Error::Review(tracked_changes::Error::Review(
                        tracked_changes::ReviewError::InvalidXmlCharacter { character: '\r' },
                    )));
                }
                push_escaped_text(&mut body, &run.text);
            }
            body.push_str("</w:t></w:r>");
            if body.len() > MAX_REVIEW_WORK {
                return Err(Error::Limit("review work"));
            }
        }
        body.push_str("</w:p>");
        if body.len() > MAX_REVIEW_WORK {
            return Err(Error::Limit("review work"));
        }
    }
    body.push_str("</w:body>");
    Ok(OoxmlFragments::new(
        body,
        format!("<w:comments xmlns:w=\"{WML_NS}\"/>"),
    ))
}

fn review_work(paragraphs: &[Paragraph], mut bytes: usize, edits: &[Edit<'_>]) -> Option<usize> {
    let mut passes = edits.len().checked_add(1)?;
    let mut charge = |by: &Attribution, text: &str| {
        bytes = bytes
            .checked_add(by.author().as_str().len())?
            .checked_add(by.timestamp_utc().as_str().len())?
            .checked_add(text.len())?;
        Some(())
    };
    for p in paragraphs {
        for comment in &p.comments {
            passes = passes.checked_add(if comment.resolved { 2 } else { 1 })?;
            charge(&comment.attribution, &comment.body)?;
        }
    }
    for edit in edits {
        match edit {
            Edit::Insert { by, text, .. } => charge(by, text),
            Edit::Delete { by, .. } => charge(by, ""),
            Edit::Accept(_) | Edit::Reject(_) => Some(()),
        }?;
    }
    bytes.checked_mul(passes)
}

fn attach_comments(
    review: &mut TrackedChanges,
    paragraphs: &[Paragraph],
) -> Result<(), tracked_changes::Error> {
    for (paragraph, p) in paragraphs.iter().enumerate() {
        if p.comments.is_empty() {
            continue;
        }
        let end = review
            .document()
            .raw_paragraph_text(paragraph)?
            .chars()
            .count();
        let anchor = CommentAnchor {
            paragraph,
            start: 0,
            end,
        };
        for comment in &p.comments {
            review.add_comment(comment.attribution.clone(), &comment.body, anchor)?;
            if comment.resolved {
                review.resolve_thread(comment.attribution.id())?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::three_way_merge::{Comment, ConflictKind, MergeError, Run};

    fn by(id: u32) -> Attribution {
        Attribution::parse(id, "A & B", "2026-01-02T03:04:05Z").unwrap()
    }

    fn run(id: u32, text: &str) -> Run {
        Run {
            id,
            text: text.into(),
            style_id: None,
        }
    }

    fn paragraph(text: &str) -> Paragraph {
        Paragraph {
            id: 42,
            style_id: None,
            runs: vec![run(9, text)],
            comments: vec![],
        }
    }

    fn request(doc: &[Paragraph]) -> ReviewRequest<'_> {
        ReviewRequest {
            versions: Versions {
                base: doc,
                left: doc,
                right: doc,
            },
            limits: MergeLimits::default(),
            styles_xml: r#"<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>"#,
            mail: None,
            last_revision_ids: Versions::default(),
            edits: &[],
        }
    }

    #[test]
    fn merge_personalize_review_and_resume() {
        let mut p = paragraph("Hello ");
        p.runs
            .extend([run(8, "old name"), run(7, "old next"), run(6, "old amount")]);
        let base = [p.clone()];
        let mut left = p.clone();
        left.style_id = Some("Letter".into());
        left.runs.get_mut(1).unwrap().style_id = Some("A&B".into());
        p.runs.first_mut().unwrap().text = "你好 <".into();
        p.comments.push(Comment {
            attribution: by(4),
            body: "check & sign".into(),
            resolved: true,
        });
        let sheet = format!(
            r#"<w:styles xmlns:w="{WML_NS}">
            <w:style w:styleId="Letter"><w:basedOn w:val="Base"/></w:style>
            <w:style w:styleId="Base"><w:pPr><w:keepNext/></w:pPr></w:style>
            <w:style w:type="character" w:styleId="A&amp;B"><w:rPr><w:b/></w:rPr></w:style>
        </w:styles>"#
        );
        let instructions = BTreeMap::from([
            ((42, 8), "MERGEFIELD Name"),
            ((42, 7), "NEXT"),
            (
                (42, 6),
                r#"IF { MERGEFIELD Qty } < 0 "{ MERGEFIELD Qty }" "none""#,
            ),
        ]);
        let records = [
            Record::from([("Name".into(), "R&D <w:ins/> {NEXT}".into())]),
            Record::from([("Qty".into(), "-2.50".into())]),
        ];
        let result = process(ReviewRequest {
            versions: Versions {
                base: &base,
                left: &[left],
                right: &[p],
            },
            styles_xml: &sheet,
            mail: Some(MailMerge {
                instructions: &instructions,
                records: &records,
                start: 0,
            }),
            last_revision_ids: Versions {
                base: Some(3),
                left: Some(40),
                right: Some(10),
            },
            edits: &[
                Edit::Insert {
                    paragraph_id: 42,
                    offset: 2,
                    text: "!",
                    by: &by(41),
                },
                Edit::Delete {
                    paragraph_id: 42,
                    start: 0,
                    end: 1,
                    by: &by(42),
                },
            ],
            ..request(&base)
        })
        .unwrap();
        assert_eq!(result.record_index, Some(1));
        let template = result.merged.first().unwrap();
        assert_eq!(template.runs.get(1).unwrap().text, "old name");
        let props = result
            .styles
            .resolve(Kind::Paragraph, Some("Letter"))
            .unwrap();
        assert_eq!(props.get("pPr.keepNext").unwrap().source, Some("Base"));
        let review = result.review;
        let doc = review.document();
        assert_eq!(doc.rejected_text(), "你好 <R&D <w:ins/> {NEXT}-2.50");
        assert_eq!(doc.accepted_text(), "好! <R&D <w:ins/> {NEXT}-2.50");
        assert_eq!(doc.comment_anchor_text(4).unwrap(), doc.raw_text());
        assert!(doc.comment(4).unwrap().is_resolved());
        let fragments = review.to_ooxml_fragments().unwrap();
        assert!(fragments
            .document_xml
            .contains(r#"<w:pStyle w:val="Letter"/>"#));
        assert!(fragments
            .document_xml
            .contains(r#"<w:rStyle w:val="A&amp;B"/>"#));
        assert!(fragments.document_xml.contains("R&amp;D &lt;w:ins/&gt;"));
        let resumed = TrackedChanges::resume(&fragments, review.last_revision_id()).unwrap();
        assert_eq!(resumed, review);
        assert_eq!(resumed.next_revision_id(), Some(43));
    }

    #[test]
    fn decisions_never_reissue_ids_even_at_exhaustion() {
        let doc = [paragraph("ab")];
        let del = by(5);
        let ins = by(u32::MAX);
        let edits = [
            Edit::Delete {
                paragraph_id: 42,
                start: 0,
                end: 1,
                by: &del,
            },
            Edit::Accept(5),
            Edit::Insert {
                paragraph_id: 42,
                offset: 1,
                text: "c",
                by: &ins,
            },
            Edit::Reject(u32::MAX),
        ];
        let review = process(ReviewRequest {
            edits: &edits,
            ..request(&doc)
        })
        .unwrap()
        .review;
        assert_eq!(review.document().raw_text(), "b");
        let fragments = review.to_ooxml_fragments().unwrap();
        let resumed = TrackedChanges::resume(&fragments, review.last_revision_id()).unwrap();
        assert_eq!(resumed.next_revision_id(), None);
        let mut retry = request(&doc);
        retry.last_revision_ids.right = resumed.last_revision_id();
        retry.edits = &edits;
        assert_eq!(
            process(retry).unwrap_err(),
            Error::Review(tracked_changes::Error::NonMonotonicRevisionId {
                last: u32::MAX,
                requested: 5
            })
        );
    }

    #[test]
    fn unresolved_text_blocks_later_stages_and_preserves_conflict_details() {
        let base = [paragraph("a")];
        let left = [paragraph("b")];
        let right = [paragraph("c")];
        let mut input = request(&base);
        input.versions = Versions {
            base: &base,
            left: &left,
            right: &right,
        };
        input.styles_xml = "invalid";
        assert!(matches!(process(input), Err(Error::Conflicts(hunks))
            if matches!(hunks.as_slice(), [ConflictHunk { kind: ConflictKind::Text, .. }])));
        assert_eq!(base, [paragraph("a")]);
    }

    #[test]
    fn rejects_unused_cycles_and_wrong_kind_references() {
        let doc = [paragraph("a")];
        let cycle = format!(
            r#"<w:styles xmlns:w="{WML_NS}">
            <w:style w:styleId="a"><w:basedOn w:val="b"/></w:style>
            <w:style w:styleId="b"><w:basedOn w:val="a"/></w:style>
        </w:styles>"#
        );
        assert!(matches!(
            process(ReviewRequest {
                styles_xml: &cycle,
                ..request(&doc)
            }),
            Err(Error::Style(style_cascade::Error::InheritanceCycle(_)))
        ));
        let sheet = format!(r#"<w:styles xmlns:w="{WML_NS}"><w:style w:styleId="p"/></w:styles>"#);
        let mut styled = paragraph("a");
        styled.runs.first_mut().unwrap().style_id = Some("p".into());
        assert_eq!(
            process(ReviewRequest {
                styles_xml: &sheet,
                ..request(&[styled])
            })
            .unwrap_err(),
            Error::Style(style_cascade::Error::Invalid("style kind"))
        );
    }

    #[test]
    fn unsafe_or_unavailable_fields_cannot_fall_back_to_cached_text() {
        let doc = [paragraph("cached")];
        for (code, value, error) in [
            ("MERGEFIELD Name", " \u{feff}=1+2", mail::Error::UnsafeText),
            ("MERGEFIELD Name", "bad\0text", mail::Error::UnsafeText),
            (
                r#"IF 1 = 1 "={ MERGEFIELD Name }" "no""#,
                "ok",
                mail::Error::UnsafeText,
            ),
            ("MERGEFIELD Missing", "name", mail::Error::MissingColumn),
            ("NEXT", "name", mail::Error::NoRecord),
        ] {
            let instructions = BTreeMap::from([((42, 9), code)]);
            let records = [Record::from([("Name".into(), value.into())])];
            let mut input = request(&doc);
            input.mail = Some(MailMerge {
                instructions: &instructions,
                records: &records,
                start: 0,
            });
            assert_eq!(process(input).unwrap_err(), Error::Mail(error));
        }
        let instructions = BTreeMap::from([((42, 10), "NEXT")]);
        let mut input = request(&doc);
        input.mail = Some(MailMerge {
            instructions: &instructions,
            records: &[],
            start: 0,
        });
        assert_eq!(process(input).unwrap_err(), Error::MissingFieldTarget);
    }

    #[test]
    fn inserted_paragraph_does_not_redirect_fields_or_edits() {
        let doc = [paragraph("cached")];
        let intro = Paragraph {
            id: 1,
            ..paragraph("{NEXT}")
        };
        let left = [intro, paragraph("cached")];
        let instructions = BTreeMap::from([((42, 9), "MERGEFIELD Name")]);
        let records = [Record::from([("Name".into(), "Ana".into())])];
        let reviewer = by(2);
        let edits = [Edit::Insert {
            paragraph_id: 42,
            offset: 3,
            text: "!",
            by: &reviewer,
        }];
        let mut input = request(&doc);
        input.versions.left = &left;
        input.mail = Some(MailMerge {
            instructions: &instructions,
            records: &records,
            start: 0,
        });
        input.edits = &edits;
        let output = process(input).unwrap();
        assert_eq!(output.review.document().accepted_text(), "{NEXT}\nAna!");
        assert_eq!(output.record_index, Some(0));
    }

    #[test]
    fn rejects_ambiguous_comment_ids_and_empty_anchors() {
        let mut first = paragraph("a");
        first.comments.push(Comment {
            attribution: by(3),
            body: "check".into(),
            resolved: false,
        });
        let second = Paragraph {
            id: 43,
            ..first.clone()
        };
        let mut doc = [first, second];
        assert!(matches!(
            process(request(&doc)),
            Err(Error::Review(tracked_changes::Error::Review(
                tracked_changes::ReviewError::DuplicateCommentId(3)
            )))
        ));
        doc.first_mut().unwrap().runs.clear();
        assert!(matches!(
            process(request(&doc)),
            Err(Error::Review(tracked_changes::Error::Review(
                tracked_changes::ReviewError::EmptyRange { .. }
            )))
        ));
    }

    #[test]
    fn bounds_merge_and_cumulative_review_work() {
        let doc = [paragraph("a")];
        let mut input = request(&doc);
        input.limits.max_nodes = 5;
        assert_eq!(
            process(input).unwrap_err(),
            Error::Merge(MergeError::NodeLimitExceeded)
        );
        let mut edits = vec![Edit::Accept(0); MAX_EDITS];
        edits.push(Edit::Accept(0));
        assert_eq!(
            process(ReviewRequest {
                edits: &edits,
                ..request(&doc)
            })
            .unwrap_err(),
            Error::Limit("edits")
        );
        let long = "x".repeat(MAX_REVIEW_WORK / 2);
        let edit = Edit::Insert {
            paragraph_id: 42,
            offset: 0,
            text: &long,
            by: &by(1),
        };
        assert_eq!(
            process(ReviewRequest {
                edits: &[edit],
                ..request(&doc)
            })
            .unwrap_err(),
            Error::Limit("review work")
        );
    }
}
