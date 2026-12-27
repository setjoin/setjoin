//! B05 Stage A. Project one full-depth TOC and its navigation tree from
//! paginated DOCX headings. The format engine owns XML, bookmark pairing,
//! field switches and pagination. This module only checks in-memory snapshots.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub use setjoin_office_docx::toc::{Entry as CachedEntry, Heading, MAX_ENTRIES, MAX_HEADINGS};

pub const MAX_DEPTH: u8 = 9;
const MAX_TEXT_BYTES: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    HeadingLimit,
    EntryLimit,
    TextLimit,
    ParagraphOrder { paragraph: usize },
    InvalidLevel { paragraph: usize },
    InvalidPage { paragraph: usize },
    EmptyHeading { paragraph: usize },
    BrokenBookmark { paragraph: usize },
    DuplicateAnchor { paragraph: usize },
    BrokenTarget { paragraph: usize },
    StaleEntry { paragraph: usize },
    EntryCount,
    InvalidNavigation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SkippedLevel {
    pub paragraph: usize,
    /// Zero denotes the document root.
    pub previous: u8,
    pub actual: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TocEntry {
    pub anchor: String,
    pub level: u8,
    pub display_text: String,
    /// Displayed page number, including any section numbering restart.
    pub page_number: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NavigationNode {
    pub paragraph: usize,
    /// Zero-based index in the navigation list. Roots have no parent.
    pub parent: Option<usize>,
    pub entry: TocEntry,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outline {
    nodes: Vec<NavigationNode>,
    skipped_levels: Vec<SkippedLevel>,
}

// Match the format engine's usable _Toc bookmark names.
fn valid_anchor(name: &str) -> bool {
    name.len() <= 40
        && name.starts_with("_Toc")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Supply the complete current heading list in global paragraph order.
/// Rebuild after edits, moves or deletions. A gap is reported without
/// inventing intermediate nodes or changing the heading's TOC level.
pub fn build_outline(headings: &[Heading]) -> Result<Outline, Error> {
    if headings.len() > MAX_HEADINGS {
        return Err(Error::HeadingLimit);
    }
    // One generated entry per heading. The engine allows more cached
    // entries than headings, so the heading limit bounds both outputs.
    let mut outline = Outline::default();
    let mut anchors = BTreeSet::new();
    let mut path: Vec<(u8, usize)> = Vec::with_capacity(usize::from(MAX_DEPTH));
    let mut remaining = MAX_TEXT_BYTES;
    for heading in headings {
        let paragraph = heading.paragraph;
        let level = heading.level;
        if !(1..=MAX_DEPTH).contains(&level) {
            return Err(Error::InvalidLevel { paragraph });
        }
        if heading.page_number == 0 {
            return Err(Error::InvalidPage { paragraph });
        }
        let anchor = heading
            .bookmark
            .as_deref()
            .filter(|name| valid_anchor(name))
            .ok_or(Error::BrokenBookmark { paragraph })?;
        if !anchors.insert(anchor) {
            return Err(Error::DuplicateAnchor { paragraph });
        }
        if outline
            .nodes
            .last()
            .is_some_and(|n| n.paragraph >= paragraph)
        {
            return Err(Error::ParagraphOrder { paragraph });
        }
        remaining = remaining
            .checked_sub(heading.text.len())
            .ok_or(Error::TextLimit)?;
        let text = heading.text.trim();
        if text.is_empty() {
            return Err(Error::EmptyHeading { paragraph });
        }

        let previous = path.last().map_or(0, |&(depth, _)| depth);
        if level.saturating_sub(previous) > 1 {
            outline.skipped_levels.push(SkippedLevel {
                paragraph,
                previous,
                actual: level,
            });
        }
        // Levels on the path strictly increase, so at most nine survive.
        while path.last().is_some_and(|&(depth, _)| depth >= level) {
            path.pop();
        }
        let parent = path.last().map(|&(_, index)| index);
        path.push((level, outline.nodes.len()));
        outline.nodes.push(NavigationNode {
            paragraph,
            parent,
            entry: TocEntry {
                anchor: anchor.to_owned(),
                level,
                display_text: text.replace(['\n', '\t', '\r'], " "),
                page_number: heading.page_number,
            },
        });
    }
    Ok(outline)
}

impl Outline {
    pub fn navigation(&self) -> &[NavigationNode] {
        &self.nodes
    }

    pub fn skipped_levels(&self) -> &[SkippedLevel] {
        &self.skipped_levels
    }

    /// Complete replacement in document order. No data from a stale field
    /// survives, even if two headings have the same title.
    pub fn toc(&self) -> impl ExactSizeIterator<Item = &TocEntry> {
        self.nodes.iter().map(|node| &node.entry)
    }

    /// Check the flat tree, including order, without following untrusted links.
    pub fn verify_navigation(&self, nodes: &[NavigationNode]) -> Result<(), Error> {
        if nodes.len() > MAX_HEADINGS {
            return Err(Error::HeadingLimit);
        }
        if nodes != self.navigation() {
            return Err(Error::InvalidNavigation);
        }
        Ok(())
    }

    /// Check a cached full-outline field. Every PAGEREF must resolve once.
    /// A hyperlink, when present, must point to that same bookmark.
    pub fn verify_toc(&self, entries: &[CachedEntry]) -> Result<(), Error> {
        if entries.len() > MAX_ENTRIES {
            return Err(Error::EntryLimit);
        }
        let targets: BTreeSet<_> = self.toc().map(|entry| entry.anchor.as_str()).collect();
        let mut seen = BTreeSet::new();
        for entry in entries {
            let paragraph = entry.paragraph;
            let target = entry
                .page_ref
                .as_deref()
                .filter(|&name| targets.contains(name))
                .ok_or(Error::BrokenTarget { paragraph })?;
            if entry
                .hyperlink
                .as_deref()
                .is_some_and(|link| link != target)
            {
                return Err(Error::BrokenTarget { paragraph });
            }
            if !seen.insert(target) {
                return Err(Error::DuplicateAnchor { paragraph });
            }
        }
        if entries.len() != self.nodes.len() {
            return Err(Error::EntryCount);
        }
        for (entry, expected) in entries.iter().zip(self.toc()) {
            if entry.page_ref.as_deref() != Some(expected.anchor.as_str())
                || entry.level != Some(expected.level)
                || entry.text != expected.display_text
                || entry.page_number != Some(expected.page_number)
            {
                return Err(Error::StaleEntry {
                    paragraph: entry.paragraph,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heading(paragraph: usize, level: u8, text: &str, page_number: u32) -> Heading {
        Heading {
            paragraph,
            level,
            text: text.to_owned(),
            page_number,
            section: 0,
            page_index: 0,
            bookmark: Some(format!("_Toc{paragraph}")),
        }
    }

    fn cached(outline: &Outline) -> Vec<CachedEntry> {
        outline
            .toc()
            .enumerate()
            .map(|(paragraph, item)| CachedEntry {
                paragraph,
                text: item.display_text.clone(),
                level: Some(item.level),
                page_number: Some(item.page_number),
                hyperlink: Some(item.anchor.clone()),
                page_ref: Some(item.anchor.clone()),
            })
            .collect()
    }

    #[test]
    fn document_order_and_nearest_ancestor_are_deterministic() -> Result<(), Error> {
        let headings = [
            heading(2, 1, "A", 1),
            heading(3, 2, "B", 1),
            heading(4, 3, "C", 2),
            heading(9, 2, "D", 3),
            heading(10, 1, "E", 4),
            heading(11, 2, "F", 4),
        ];
        let outline = build_outline(&headings)?;
        assert_eq!(outline, build_outline(&headings)?);
        assert!(outline.skipped_levels().is_empty());
        let nodes = outline.navigation();
        assert_eq!(
            nodes.iter().map(|n| n.parent).collect::<Vec<_>>(),
            [None, Some(0), Some(1), Some(0), None, Some(4)]
        );
        outline.verify_navigation(nodes)?;
        let mut corrupt = nodes.to_vec();
        for parent in [Some(1), Some(5), Some(usize::MAX), None] {
            corrupt[1].parent = parent;
            assert_eq!(
                outline.verify_navigation(&corrupt),
                Err(Error::InvalidNavigation)
            );
        }
        Ok(())
    }

    #[test]
    fn skipped_levels_include_initial_gap_and_keep_actual_depth() -> Result<(), Error> {
        let outline = build_outline(&[
            heading(0, 2, "Opening", 1),
            heading(1, 1, "Chapter", 1),
            heading(2, 4, "Detail", 2),
            heading(3, 3, "Sibling", 2),
        ])?;
        assert_eq!(
            outline.skipped_levels(),
            [
                SkippedLevel {
                    paragraph: 0,
                    previous: 0,
                    actual: 2
                },
                SkippedLevel {
                    paragraph: 2,
                    previous: 1,
                    actual: 4
                },
            ]
        );
        assert_eq!(outline.navigation()[0].parent, None);
        assert_eq!(outline.navigation()[2].parent, Some(1));
        assert_eq!(outline.navigation()[3].parent, Some(1));
        assert_eq!(
            outline.toc().map(|e| e.level).collect::<Vec<_>>(),
            [2, 1, 4, 3]
        );
        Ok(())
    }

    #[test]
    fn refresh_after_edit_move_and_delete_uses_live_anchors_and_pages() -> Result<(), Error> {
        let mut a = heading(4, 1, "Same", 3);
        let mut b = heading(6, 1, "Same", 7);
        let removed = heading(9, 2, "Obsolete", 8);
        let original = build_outline(&[a.clone(), b.clone(), removed])?;
        let old = cached(&original);
        a.text = "  Part\t二\nRevised  ".into();
        a.paragraph = 12;
        a.page_index = 10;
        a.section = 1;
        a.page_number = 1;
        a.level = 2;
        b.paragraph = 3;
        b.page_number = 5;
        let refreshed = build_outline(&[b, a])?;
        assert_eq!(
            refreshed
                .toc()
                .map(|e| (e.anchor.as_str(), e.display_text.as_str(), e.page_number))
                .collect::<Vec<_>>(),
            [("_Toc6", "Same", 5), ("_Toc4", "Part 二 Revised", 1)]
        );
        assert_eq!(refreshed.navigation()[1].parent, Some(0));
        assert_eq!(
            refreshed.verify_toc(&old),
            Err(Error::BrokenTarget { paragraph: 2 })
        );
        refreshed.verify_toc(&cached(&refreshed))?;
        let empty = build_outline(&[])?;
        assert_eq!(empty.toc().len(), 0);
        assert!(empty.navigation().is_empty());
        empty.verify_toc(&[])
    }

    #[test]
    fn checks_cached_order_text_level_and_page_independently() -> Result<(), Error> {
        let outline = build_outline(&[heading(4, 1, "A", 2), heading(6, 2, "B", 3)])?;
        let mut entries = cached(&outline);
        entries[0].hyperlink = None;
        outline.verify_toc(&entries)?;
        assert_eq!(outline.verify_toc(&entries[..1]), Err(Error::EntryCount));
        let stale = Err(Error::StaleEntry { paragraph: 0 });
        entries[0].page_number = Some(1);
        assert_eq!(outline.verify_toc(&entries), stale);
        entries[0].page_number = Some(2);
        entries[0].level = None;
        assert_eq!(outline.verify_toc(&entries), stale);
        entries[0].level = Some(1);
        entries[0].text = "Old".into();
        assert_eq!(outline.verify_toc(&entries), stale);
        entries[0].text = "A".into();
        entries.swap(0, 1);
        assert_eq!(
            outline.verify_toc(&entries),
            Err(Error::StaleEntry { paragraph: 1 })
        );
        Ok(())
    }

    #[test]
    fn rejects_missing_conflicting_dangling_and_duplicate_targets() -> Result<(), Error> {
        let outline = build_outline(&[heading(2, 1, "A", 1), heading(3, 2, "B", 1)])?;
        let mut entries = cached(&outline);
        let broken = Err(Error::BrokenTarget { paragraph: 1 });
        entries[1].page_ref = None;
        assert_eq!(outline.verify_toc(&entries), broken);
        entries[1].page_ref = Some("_Toc2".into());
        assert_eq!(outline.verify_toc(&entries), broken);
        entries[1].hyperlink = None;
        assert_eq!(
            outline.verify_toc(&entries),
            Err(Error::DuplicateAnchor { paragraph: 1 })
        );
        entries[1].page_ref = Some("_Toc99".into());
        assert_eq!(outline.verify_toc(&entries), broken);
        Ok(())
    }

    #[test]
    fn rejects_unusable_heading_bookmarks_and_duplicate_ids() {
        let mut h = heading(4, 1, "Title", 1);
        let overlong = format!("_Toc{}", "1".repeat(37));
        for bookmark in [
            None,
            Some(""),
            Some("_Toc x"),
            Some("other"),
            Some(overlong.as_str()),
        ] {
            h.bookmark = bookmark.map(str::to_owned);
            assert_eq!(
                build_outline(std::slice::from_ref(&h)),
                Err(Error::BrokenBookmark { paragraph: 4 })
            );
        }
        h.bookmark = Some("_Toc1".into());
        assert_eq!(
            build_outline(&[heading(1, 1, "Different", 2), h]),
            Err(Error::DuplicateAnchor { paragraph: 4 })
        );
    }

    #[test]
    fn enforces_levels_and_source_invariants() -> Result<(), Error> {
        let headings: Vec<_> = (1..=MAX_DEPTH)
            .map(|level| heading(usize::from(level), level, "Title", 1))
            .collect();
        let outline = build_outline(&headings)?;
        assert_eq!(outline.navigation()[8].parent, Some(7));
        assert!(outline.skipped_levels().is_empty());
        for level in [0, 10, u8::MAX] {
            assert_eq!(
                build_outline(&[heading(0, level, "A", 1)]),
                Err(Error::InvalidLevel { paragraph: 0 })
            );
        }
        assert_eq!(
            build_outline(&[heading(0, 1, "A", 0)]),
            Err(Error::InvalidPage { paragraph: 0 })
        );
        assert_eq!(
            build_outline(&[heading(0, 1, " \t", 1)]),
            Err(Error::EmptyHeading { paragraph: 0 })
        );
        assert_eq!(
            build_outline(&[heading(2, 1, "A", 1), heading(1, 1, "B", 1)]),
            Err(Error::ParagraphOrder { paragraph: 1 })
        );
        Ok(())
    }

    #[test]
    fn caps_snapshots_before_processing_and_bounds_total_text() -> Result<(), Error> {
        let mut headings: Vec<_> = (0..MAX_HEADINGS).map(|i| heading(i, 1, "A", 1)).collect();
        let outline = build_outline(&headings)?;
        assert_eq!(outline.toc().len(), MAX_HEADINGS);
        headings.push(heading(MAX_HEADINGS, 1, "B", 1));
        assert_eq!(build_outline(&headings), Err(Error::HeadingLimit));
        let mut entries = cached(&outline);
        entries.resize(MAX_ENTRIES + 1, entries[0].clone());
        assert_eq!(outline.verify_toc(&entries), Err(Error::EntryLimit));

        let full = heading(0, 1, &"x".repeat(MAX_TEXT_BYTES), 1);
        build_outline(std::slice::from_ref(&full))?;
        assert_eq!(
            build_outline(&[full, heading(1, 1, "y", 1)]),
            Err(Error::TextLimit)
        );
        Ok(())
    }
}
