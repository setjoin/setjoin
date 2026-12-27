use super::*;
use crate::model::sha256_hex;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ShapeDiff<'a> {
    pub slide: SlideId,
    pub object: ObjectId,
    pub before: Option<&'a str>,
    pub after: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Reorder {
    pub slide: SlideId,
    pub from: usize,
    pub to: usize,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct VersionDiff<'a> {
    pub slides: BTreeMap<SlideId, Change>,
    /// Zero-based display index changes, independent of content changes.
    pub reordered: Vec<Reorder>,
    pub shapes: Vec<ShapeDiff<'a>>,
    pub threads: BTreeMap<u32, Change>,
}

fn compare_shapes<'a>(
    slide: SlideId,
    a: &'a [ReviewShape],
    b: &'a [ReviewShape],
    diff: &mut VersionDiff<'a>,
) {
    let ids: BTreeSet<_> = a.iter().chain(b).map(|shape| shape.id).collect();
    for object in ids {
        let before = a.iter().find(|s| s.id == object).map(|s| s.text.as_str());
        let after = b.iter().find(|s| s.id == object).map(|s| s.text.as_str());
        if before != after {
            diff.shapes.push(ShapeDiff {
                slide,
                object,
                before,
                after,
            });
        }
    }
}

/// Check both revisions before examining either deck's contents.
pub fn compare_versions<'a>(
    member: Member<'_>,
    a: &'a DeckVersion,
    b: &'a DeckVersion,
) -> Result<VersionDiff<'a>> {
    member.read(a.revision)?;
    member.read(b.revision)?;
    let mut diff = VersionDiff::default();
    for (from, slide) in a.slides.iter().enumerate() {
        let id = slide.id;
        if let Some((to, other)) = b.slides.iter().enumerate().find(|(_, s)| s.id == id) {
            if from != to {
                diff.reordered.push(Reorder {
                    slide: id,
                    from,
                    to,
                });
            }
            if slide != other {
                diff.slides.insert(id, Change::Modified);
                compare_shapes(id, &slide.shapes, &other.shapes, &mut diff);
            }
        } else {
            diff.slides.insert(id, Change::Removed);
            compare_shapes(id, &slide.shapes, &[], &mut diff);
        }
    }
    for slide in &b.slides {
        if !a.slides.iter().any(|s| s.id == slide.id) {
            diff.slides.insert(slide.id, Change::Added);
            compare_shapes(slide.id, &[], &slide.shapes, &mut diff);
        }
    }
    for (&id, thread) in &a.threads {
        match b.threads.get(&id) {
            None => {
                diff.threads.insert(id, Change::Removed);
            }
            Some(other) if thread != other => {
                diff.threads.insert(id, Change::Modified);
            }
            Some(_) => {}
        }
    }
    for &id in b.threads.keys() {
        if !a.threads.contains_key(&id) {
            diff.threads.insert(id, Change::Added);
        }
    }
    Ok(diff)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    A,
    B,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    Whole(Source),
    /// Complete output order. Each slide brings all its own threads.
    Slides(Vec<(SlideId, Source)>),
}

#[derive(Debug, PartialEq, Eq)]
pub struct CopyReceipt {
    pub a_sha256: String,
    pub b_sha256: String,
    pub copy_sha256: String,
    pub selection: Selection,
    pub selected_by: Stamp,
    pub revision: u64,
}

/// Create an independent revision. Never renumber conflicting slides or threads.
pub fn select_copy(
    member: Member<'_>,
    a: &DeckVersion,
    b: &DeckVersion,
    selection: Selection,
    date: &str,
) -> Result<(DeckVersion, CopyReceipt)> {
    member.write()?;
    let selected_by = Stamp::new(member.actor, date)?;
    let revision = a
        .revision
        .max(b.revision)
        .checked_add(1)
        .ok_or(RevisionOverflow)?;
    let deck = |source| match source {
        Source::A => a,
        Source::B => b,
    };
    let copy = match &selection {
        Selection::Whole(source) => {
            let chosen = deck(*source);
            DeckVersion {
                revision,
                slides: chosen.slides.clone(),
                threads: chosen.threads.clone(),
            }
        }
        Selection::Slides(picks) => {
            if picks.len() > MAX_SLIDES {
                return Err(Limit);
            }
            let mut slides = Vec::new();
            for &(id, source) in picks {
                let slide = deck(source)
                    .slides
                    .iter()
                    .find(|s| s.id == id)
                    .ok_or(InvalidSlide)?;
                slides.push(slide.clone());
            }
            let mut copy = DeckVersion::build(revision, slides)?;
            for &(id, source) in picks {
                for (&key, thread) in &deck(source).threads {
                    if thread.anchor.slide == id {
                        copy.insert_thread(key, thread.clone())?;
                    }
                }
            }
            copy
        }
    };
    let receipt = CopyReceipt {
        a_sha256: sha256_hex(&a.export(member)?),
        b_sha256: sha256_hex(&b.export(member)?),
        copy_sha256: sha256_hex(&copy.export(member)?),
        selection,
        selected_by,
        revision,
    };
    Ok((copy, receipt))
}
