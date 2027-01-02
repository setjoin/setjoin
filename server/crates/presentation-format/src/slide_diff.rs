//! Read-only structural comparison of PPTX packages. Parse once with
//! [`Deck::from_pptx`], then use [`diff_decks`] or [`detect_conflicts`].
//! This projection neither admits edits nor writes a merged presentation.
//!
//! Slides and masters use presentation IDs, top-level objects use slide-local
//! IDs, and media use OPC part names. Internal slide links follow presentation
//! IDs. Chart XML and embedded workbooks contribute to the referring object's
//! fingerprint. Groups, notes pages, transitions and master definitions are
//! each atomic. Layout/theme definitions, sections, document metadata and
//! rendering are outside this comparison.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use roxmltree::{Document, Node};
use sha2::{Digest, Sha256};

use crate::archive::{read_archive, Entries};
use crate::model::{ro, RT_SLIDE, RT_SLIDE_LAYOUT, RT_SLIDE_MASTER, RT_THEME};
use crate::ooxml::{is_el, parse_xml, part_bytes, part_text, MC_NS, PKG_REL_NS, PM_NS, R_NS};
use crate::{ObjectId, ReadOnlyCode, ReadOnlyReason, SlideId};

pub const MAX_SLIDES: usize = 1_000;
/// Drawing objects on one slide, including members of groups.
pub const MAX_ELEMENTS_PER_SLIDE: usize = 512;
/// Drawing objects across slides, slide masters and notes pages.
pub const MAX_ELEMENTS: usize = 16_384;
/// Total SHA-256 input across all parts, including expanded XML and framing.
const MAX_HASHED_BYTES: usize = 64 * 1024 * 1024;

type Result<T> = std::result::Result<T, ReadOnlyReason>;
type Fingerprint = [u8; 32];
type Parts = BTreeMap<Target, Fingerprint>;

/// Also defines the stable sort order for results. A slide change covers
/// properties such as visibility, background, timing and layout binding.
/// Element contents, notes and transitions have their own addresses.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    Slide(SlideId),
    Element(SlideId, ObjectId),
    SpeakerNotes(SlideId),
    Transition(SlideId),
    Master(u32),
    Media(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Deleted,
    Modified,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reorder {
    /// Zero-based positions in the original and resulting lists.
    pub from: usize,
    pub to: usize,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeckDiff {
    /// Added or deleted slides subsume all their children.
    pub changes: BTreeMap<Target, Change>,
    /// Slide and master list order and element stacking order, independent of edits.
    pub reordered: BTreeMap<Target, Reorder>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConflictKind {
    AddAdd,
    DeleteModify,
    ModifyModify,
    DeleteReorder,
    ReorderReorder,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Conflict {
    pub target: Target,
    pub kind: ConflictKind,
}

/// Only identities, order and digests are retained, including for private notes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Deck {
    order: Vec<SlideId>,
    master_order: Vec<u32>,
    slides: BTreeMap<SlideId, Slide>,
    shared: Parts,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Slide {
    order: Vec<ObjectId>,
    parts: Parts,
}

fn changes<'a, K: Ord, V: Eq>(
    before: &'a BTreeMap<K, V>,
    after: &'a BTreeMap<K, V>,
) -> impl Iterator<Item = (&'a K, Change)> {
    let existing = before
        .iter()
        .filter_map(|(key, value)| match after.get(key) {
            None => Some((key, Change::Deleted)),
            Some(other) if other != value => Some((key, Change::Modified)),
            _ => None,
        });
    existing.chain(
        after
            .keys()
            .filter(|k| !before.contains_key(k))
            .map(|k| (k, Change::Added)),
    )
}

fn positions<T: Copy + Ord>(order: &[T]) -> BTreeMap<T, usize> {
    order.iter().enumerate().map(|(i, &id)| (id, i)).collect()
}

impl DeckDiff {
    fn parts(&mut self, before: &Parts, after: &Parts) {
        self.changes
            .extend(changes(before, after).map(|(key, kind)| (key.clone(), kind)));
    }

    fn order<T: Copy + Ord>(&mut self, before: &[T], after: &[T], target: impl Fn(T) -> Target) {
        let old = positions(before);
        let new = positions(after);
        // Compare ranks among survivors only. Keep absolute indices for display.
        let mut survivors = before.iter().filter(|id| new.contains_key(id));
        for (to, &id) in after.iter().enumerate() {
            if let Some(&from) = old.get(&id) {
                if survivors.next() != Some(&id) {
                    self.reordered.insert(target(id), Reorder { from, to });
                }
            }
        }
    }
}

/// A move and an edit can both be present for the same identity.
pub fn diff_decks(before: &Deck, after: &Deck) -> DeckDiff {
    let mut diff = DeckDiff::default();
    diff.parts(&before.shared, &after.shared);
    diff.order(&before.order, &after.order, Target::Slide);
    diff.order(&before.master_order, &after.master_order, Target::Master);
    for (&id, change) in changes(&before.slides, &after.slides) {
        match (before.slides.get(&id), after.slides.get(&id)) {
            (Some(a), Some(b)) => {
                diff.parts(&a.parts, &b.parts);
                diff.order(&a.order, &b.order, |object| Target::Element(id, object));
            }
            _ => {
                diff.changes.insert(Target::Slide(id), change);
            }
        }
    }
    diff
}

fn divergent<K: Ord, V: Eq>(
    base: &BTreeMap<K, V>,
    ours: &BTreeMap<K, V>,
    theirs: &BTreeMap<K, V>,
    mut report: impl FnMut(&K, ConflictKind),
) {
    for (key, change) in changes(base, ours) {
        let other = theirs.get(key);
        if other == base.get(key) || other == ours.get(key) {
            continue;
        }
        let kind = match change {
            Change::Added => ConflictKind::AddAdd,
            Change::Deleted => ConflictKind::DeleteModify,
            Change::Modified if other.is_none() => ConflictKind::DeleteModify,
            Change::Modified => ConflictKind::ModifyModify,
        };
        report(key, kind);
    }
}

// Compare which peers each ID crossed, independent of insertions and deletions.
// This bounded pairwise check also catches incompatible moves to equal absolute
// indices and allows independent swaps in different parts of a list.
fn order_conflicts<T: Copy + Ord>(
    base: &[T],
    ours: &[T],
    theirs: &[T],
    target: impl Fn(T) -> Target,
    conflicts: &mut Vec<Conflict>,
) {
    if ours == theirs || ours == base || theirs == base {
        return;
    }
    let left = positions(ours);
    let right = positions(theirs);
    let original = positions(base);
    // A common new ID must have the same placement relative to all common peers.
    for (&id, &a) in &left {
        if let Some(&b) = right.get(&id).filter(|_| !original.contains_key(&id)) {
            if left
                .iter()
                .any(|(peer, x)| right.get(peer).is_some_and(|y| (a < *x) != (b < *y)))
            {
                conflicts.push(Conflict {
                    target: target(id),
                    kind: ConflictKind::AddAdd,
                });
            }
        }
    }
    let rows: Vec<_> = base
        .iter()
        .map(|&id| (id, left.get(&id), right.get(&id)))
        .collect();
    for (i, &(id, a, b)) in rows.iter().enumerate() {
        let (mut moved_a, mut moved_b, mut different) = (false, false, false);
        for (j, &(_, x, y)) in rows.iter().enumerate() {
            let crossed = |p: Option<&usize>, q: Option<&usize>| {
                p.zip(q).is_some_and(|(p, q)| (p < q) != (i < j))
            };
            if a.is_none() || b.is_none() || (x.is_some() && y.is_some()) {
                let (ca, cb) = (crossed(a, x), crossed(b, y));
                moved_a |= ca;
                moved_b |= cb;
                different |= ca != cb;
            }
        }
        if different && (a.is_none() || b.is_none() || (moved_a && moved_b)) {
            let kind = if a.is_none() || b.is_none() {
                ConflictKind::DeleteReorder
            } else {
                ConflictKind::ReorderReorder
            };
            conflicts.push(Conflict {
                target: target(id),
                kind,
            });
        }
    }
}

/// Report divergent edits relative to the same base in target/kind order.
/// Identical outcomes coalesce. A slide deletion competes with any edit
/// inside the slide. Reordering and content edits are independent.
pub fn detect_conflicts(base: &Deck, ours: &Deck, theirs: &Deck) -> Vec<Conflict> {
    let mut conflicts = Vec::new();
    divergent(&base.shared, &ours.shared, &theirs.shared, |key, kind| {
        conflicts.push(Conflict {
            target: key.clone(),
            kind,
        });
    });
    order_conflicts(
        &base.order,
        &ours.order,
        &theirs.order,
        Target::Slide,
        &mut conflicts,
    );
    order_conflicts(
        &base.master_order,
        &ours.master_order,
        &theirs.master_order,
        Target::Master,
        &mut conflicts,
    );
    divergent(
        &base.slides,
        &ours.slides,
        &theirs.slides,
        |&id, kind| match (
            base.slides.get(&id),
            ours.slides.get(&id),
            theirs.slides.get(&id),
        ) {
            (Some(base), Some(a), Some(b)) => {
                divergent(&base.parts, &a.parts, &b.parts, |key, kind| {
                    conflicts.push(Conflict {
                        target: key.clone(),
                        kind,
                    });
                });
                order_conflicts(
                    &base.order,
                    &a.order,
                    &b.order,
                    |obj| Target::Element(id, obj),
                    &mut conflicts,
                );
            }
            _ => conflicts.push(Conflict {
                target: Target::Slide(id),
                kind,
            }),
        },
    );
    conflicts.sort();
    conflicts.dedup();
    conflicts
}

const PRESENTATION: &str = "ppt/presentation.xml";
const CHART_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/chart";
const RT_CHART: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart";
const RT_PACKAGE: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/package";
const NOTES: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide";

fn invalid() -> ReadOnlyReason {
    ro(
        ReadOnlyCode::InconsistentPresentation,
        "missing or ambiguous PPTX identity",
    )
}

fn limit() -> ReadOnlyReason {
    ro(ReadOnlyCode::LimitExceeded, "slide diff budget exceeded")
}

fn xml<'a>(entries: &'a Entries, part: &str, ns: &str, name: &str) -> Result<Document<'a>> {
    let doc = parse_xml(part, part_text(entries, part)?)?;
    if !is_el(doc.root_element(), ns, name) {
        return Err(ro(
            ReadOnlyCode::MalformedXml,
            format!("expected {name} in {part}"),
        ));
    }
    Ok(doc)
}

fn numeric_id(node: Node<'_, '_>) -> Result<u32> {
    node.attribute("id")
        .and_then(|s| s.parse().ok())
        .filter(|&n| n != 0)
        .ok_or_else(invalid)
}

struct Relationship {
    kind: String,
    part: String,
}

type Relations = BTreeMap<String, Relationship>;

fn resolve(source: &str, target: &str) -> Result<String> {
    if target.len() > 1024 || target.contains([':', '\\', '%', '?', '#']) {
        return Err(invalid());
    }
    let mut path = Vec::new();
    let relative = if let Some(absolute) = target.strip_prefix('/') {
        absolute
    } else {
        let (dir, _) = source.rsplit_once('/').ok_or_else(invalid)?;
        path.extend(dir.split('/'));
        target
    };
    for segment in relative.split('/') {
        match segment {
            "" => return Err(invalid()),
            "." => {}
            ".." => {
                path.pop().ok_or_else(invalid)?;
            }
            _ => path.push(segment),
        }
    }
    Ok(path.join("/"))
}

fn relations(entries: &Entries, source: &str) -> Result<Relations> {
    let (dir, file) = source.rsplit_once('/').ok_or_else(invalid)?;
    let path = format!("{dir}/_rels/{file}.rels");
    let mut result = Relations::new();
    if !entries.contains_key(&path) {
        return Ok(result);
    }
    let doc = xml(entries, &path, PKG_REL_NS, "Relationships")?;
    for node in doc.root_element().children().filter(Node::is_element) {
        if !is_el(node, PKG_REL_NS, "Relationship") {
            return Err(invalid());
        }
        if !matches!(node.attribute("TargetMode"), None | Some("Internal")) {
            return Err(ro(
                ReadOnlyCode::ExternalRelationship,
                "expected local PPTX relationship",
            ));
        }
        let attr = |name| {
            node.attribute(name)
                .filter(|s| s.len() <= 1024 && !s.trim().is_empty())
                .ok_or_else(invalid)
        };
        let part = resolve(source, attr("Target")?)?;
        if !entries.contains_key(&part) {
            return Err(ro(
                ReadOnlyCode::BrokenRelationship,
                "missing PPTX relationship target",
            ));
        }
        let rel = Relationship {
            kind: attr("Type")?.into(),
            part,
        };
        if result.insert(attr("Id")?.into(), rel).is_some() {
            return Err(invalid());
        }
    }
    Ok(result)
}

fn binding<'a>(rels: &'a Relations, kind: &str) -> Result<Option<&'a str>> {
    let mut matches = rels.values().filter(|r| r.kind == kind);
    let part = matches.next().map(|r| r.part.as_str());
    if matches.next().is_some() {
        return Err(invalid());
    }
    Ok(part)
}

struct DeckReader<'a> {
    entries: &'a Entries,
    slide_ids: BTreeMap<String, SlideId>,
    charts: BTreeMap<String, Fingerprint>,
    workbooks: BTreeMap<String, Fingerprint>,
    drawings_left: usize,
    hash_bytes_left: usize,
}

impl<'a> DeckReader<'a> {
    fn new(entries: &'a Entries) -> Self {
        Self {
            entries,
            slide_ids: BTreeMap::new(),
            charts: BTreeMap::new(),
            workbooks: BTreeMap::new(),
            drawings_left: MAX_ELEMENTS,
            hash_bytes_left: MAX_HASHED_BYTES,
        }
    }

    // Each part has an independent digest but spends the same deck allowance.
    fn start_hash(&mut self) -> PartHash<'_, 'a> {
        PartHash {
            digest: Sha256::new(),
            reader: self,
        }
    }

    fn chart(&mut self, part: &str) -> Result<Fingerprint> {
        if let Some(&digest) = self.charts.get(part) {
            return Ok(digest);
        }
        let doc = xml(self.entries, part, CHART_NS, "chartSpace")?;
        let links = relations(self.entries, part)?;
        // A chart may reference an embedded package, never another chart.
        // Reject cycles before descending into the chart's XML.
        if links.values().any(|rel| rel.kind == RT_CHART) {
            return Err(invalid());
        }
        let digest = fingerprint(doc.root_element(), &links, self)?;
        self.charts.insert(part.to_owned(), digest);
        Ok(digest)
    }

    fn workbook(&mut self, part: &str) -> Result<Fingerprint> {
        if let Some(&digest) = self.workbooks.get(part) {
            return Ok(digest);
        }
        // Only the outer OPC part is read. Never unpack a nested archive.
        let bytes = part_bytes(self.entries, part)?;
        let mut hash = self.start_hash();
        hash.update(bytes)?;
        let digest = hash.finish();
        self.workbooks.insert(part.to_owned(), digest);
        Ok(digest)
    }
}

struct PartHash<'a, 'input> {
    digest: Sha256,
    reader: &'a mut DeckReader<'input>,
}

impl PartHash<'_, '_> {
    fn update(&mut self, bytes: &[u8]) -> Result<()> {
        let remaining = &mut self.reader.hash_bytes_left;
        *remaining = remaining.checked_sub(bytes.len()).ok_or_else(limit)?;
        self.digest.update(bytes);
        Ok(())
    }

    // Hash framed tokens, not serialized XML. Prefixes, attribute order, pretty
    // printing and relationship ID renumbering do not change a part's identity.
    fn token(&mut self, value: &str) -> Result<()> {
        self.update(&(value.len() as u64).to_be_bytes())?;
        self.update(value.as_bytes())
    }

    fn relationship(&mut self, rel: &Relationship) -> Result<()> {
        self.token(&rel.kind)?;
        if rel.kind == RT_SLIDE {
            let id = self.reader.slide_ids.get(&rel.part).ok_or_else(invalid)?;
            return self.update(&id.get().to_be_bytes());
        }
        self.token(&rel.part)?;
        if rel.kind == RT_CHART {
            let digest = self.reader.chart(&rel.part)?;
            self.update(&digest)?;
        }
        Ok(())
    }

    fn finish(self) -> Fingerprint {
        self.digest.finalize().into()
    }
}

fn hash_xml(
    hash: &mut PartHash<'_, '_>,
    node: Node<'_, '_>,
    rels: &Relations,
    skip: &BTreeSet<u32>,
) -> Result<()> {
    if skip.contains(&node.id().get()) {
        return Ok(());
    }
    let name = node.tag_name();
    // A single declaration can be referenced by every node in the document.
    if name.namespace().is_some_and(|ns| ns.len() > 1024)
        || node
            .attributes()
            .any(|attr| attr.namespace().is_some_and(|ns| ns.len() > 1024))
    {
        return Err(limit());
    }
    hash.update(&[1])?;
    hash.token(name.namespace().unwrap_or_default())?;
    hash.token(name.name())?;
    let mut attrs: Vec<_> = node.attributes().collect();
    attrs.sort_unstable_by_key(|a| (a.namespace(), a.name()));
    for attr in attrs {
        hash.update(&[2])?;
        hash.token(attr.namespace().unwrap_or_default())?;
        hash.token(attr.name())?;
        if attr.namespace() == Some(R_NS) && !attr.value().is_empty() {
            hash.relationship(rels.get(attr.value()).ok_or_else(invalid)?)?;
        } else {
            hash.token(attr.value())?;
        }
    }
    if is_el(node, CHART_NS, "externalData") {
        let workbook = node
            .attribute((R_NS, "id"))
            .and_then(|rid| rels.get(rid))
            .filter(|rel| rel.kind == RT_PACKAGE)
            .ok_or_else(invalid)?;
        let digest = hash.reader.workbook(&workbook.part)?;
        hash.update(&digest)?;
    }
    for item in node.children() {
        if item.is_element() {
            hash_xml(hash, item, rels, skip)?;
        } else if let Some(text) = item.text() {
            if name.name() == "t" || !text.trim().is_empty() {
                hash.update(&[3])?;
                hash.token(text)?;
            }
        }
    }
    hash.update(&[0])
}

fn fingerprint(
    node: Node<'_, '_>,
    rels: &Relations,
    reader: &mut DeckReader<'_>,
) -> Result<Fingerprint> {
    let mut hash = reader.start_hash();
    hash_xml(&mut hash, node, rels, &BTreeSet::new())?;
    Ok(hash.finish())
}

fn drawing(node: Node<'_, '_>) -> bool {
    node.tag_name().namespace() == Some(PM_NS)
        && matches!(
            node.tag_name().name(),
            "sp" | "pic" | "graphicFrame" | "grpSp" | "cxnSp" | "contentPart"
        )
}

fn count_drawings(root: Node<'_, '_>, remaining: &mut usize) -> Result<usize> {
    let count = root.descendants().filter(|n| drawing(*n)).count();
    *remaining = remaining.checked_sub(count).ok_or_else(limit)?;
    Ok(count)
}

fn unique_child<'a, 'input>(node: Node<'a, 'input>, name: &str) -> Result<Node<'a, 'input>> {
    let mut found = node.children().filter(|n| is_el(*n, PM_NS, name));
    let only = found.next().ok_or_else(invalid)?;
    if found.next().is_some() {
        return Err(invalid());
    }
    Ok(only)
}

pub(crate) fn drawing_id(object: Node<'_, '_>) -> Result<ObjectId> {
    let container = match object.tag_name().name() {
        "sp" => "nvSpPr",
        "pic" => "nvPicPr",
        "graphicFrame" => "nvGraphicFramePr",
        "grpSp" => "nvGrpSpPr",
        "cxnSp" => "nvCxnSpPr",
        "contentPart" => "nvContentPartPr",
        _ => return Err(invalid()),
    };
    let props = unique_child(object, container)?;
    numeric_id(unique_child(props, "cNvPr")?).map(ObjectId)
}

fn read_slide(
    reader: &mut DeckReader<'_>,
    part: &str,
    id: SlideId,
    used: &mut BTreeSet<String>,
) -> Result<Slide> {
    let entries = reader.entries;
    let doc = xml(entries, part, PM_NS, "sld")?;
    let root = doc.root_element();
    if count_drawings(root, &mut reader.drawings_left)? > MAX_ELEMENTS_PER_SLIDE {
        return Err(limit());
    }
    let rels = relations(entries, part)?;
    let mut slide = Slide::default();
    let mut skip = BTreeSet::new();
    let tree = unique_child(unique_child(root, "cSld")?, "spTree")?;
    for object in tree.children().filter(|n| drawing(*n)) {
        let object_id = drawing_id(object)?;
        let key = Target::Element(id, object_id);
        if slide
            .parts
            .insert(key, fingerprint(object, &rels, reader)?)
            .is_some()
        {
            return Err(invalid());
        }
        slide.order.push(object_id);
        skip.insert(object.id().get());
    }
    for n in root.children().filter(Node::is_element) {
        if is_el(n, PM_NS, "transition")
            || (is_el(n, MC_NS, "AlternateContent")
                && n.descendants().any(|c| is_el(c, PM_NS, "transition")))
        {
            if slide
                .parts
                .insert(Target::Transition(id), fingerprint(n, &rels, reader)?)
                .is_some()
            {
                return Err(invalid());
            }
            skip.insert(n.id().get());
        }
    }
    if let Some(notes) = binding(&rels, NOTES)? {
        if !used.insert(notes.to_owned()) {
            return Err(invalid());
        }
        let page = xml(entries, notes, PM_NS, "notes")?;
        count_drawings(page.root_element(), &mut reader.drawings_left)?;
        let digest = fingerprint(page.root_element(), &relations(entries, notes)?, reader)?;
        slide.parts.insert(Target::SpeakerNotes(id), digest);
    }
    let mut hash = reader.start_hash();
    hash_xml(&mut hash, root, &rels, &skip)?;
    hash.token(binding(&rels, RT_SLIDE_LAYOUT)?.unwrap_or_default())?;
    slide.parts.insert(Target::Slide(id), hash.finish());
    Ok(slide)
}

impl Deck {
    /// Inspect the standard presentation part and its local relationships.
    /// Archive, XML and object bounds apply alongside a 64 MiB deck-wide
    /// limit on hashed bytes, including expanded namespaces and relationships.
    /// Ambiguous IDs, broken references and over-budget inputs fail as a unit.
    pub fn from_pptx(bytes: &[u8]) -> Result<Self> {
        let entries = read_archive(bytes)?;
        let doc = xml(&entries, PRESENTATION, PM_NS, "presentation")?;
        let rels = relations(&entries, PRESENTATION)?;
        let mut deck = Self::default();
        let mut used = BTreeSet::new();
        let mut reader = DeckReader::new(&entries);
        // Index all destinations first, including forward links from masters
        // or earlier slides. A link never needs to traverse the target slide.
        let mut listed = Vec::new();
        for (list, item, kind) in [
            ("sldMasterIdLst", "sldMasterId", RT_SLIDE_MASTER),
            ("sldIdLst", "sldId", RT_SLIDE),
        ] {
            let mut lists = doc
                .root_element()
                .children()
                .filter(|n| is_el(*n, PM_NS, list));
            let Some(nodes) = lists.next() else {
                if kind == RT_SLIDE {
                    return Err(invalid());
                }
                continue;
            };
            if lists.next().is_some() {
                return Err(invalid());
            }
            if kind == RT_SLIDE && nodes.children().filter(Node::is_element).count() > MAX_SLIDES {
                return Err(limit());
            }
            for node in nodes.children().filter(Node::is_element) {
                if !is_el(node, PM_NS, item) {
                    return Err(invalid());
                }
                let id = numeric_id(node)?;
                let rel = node
                    .attribute((R_NS, "id"))
                    .and_then(|rid| rels.get(rid))
                    .ok_or_else(invalid)?;
                if rel.kind != kind || !used.insert(rel.part.clone()) {
                    return Err(invalid());
                }
                if kind == RT_SLIDE {
                    let slide = SlideId::from_ooxml(id).ok_or_else(invalid)?;
                    reader.slide_ids.insert(rel.part.clone(), slide);
                }
                listed.push((id, rel));
            }
        }
        for (id, rel) in listed {
            if rel.kind == RT_SLIDE {
                let id = SlideId(id);
                let slide = read_slide(&mut reader, &rel.part, id, &mut used)?;
                if deck.slides.insert(id, slide).is_some() {
                    return Err(invalid());
                }
                deck.order.push(id);
            } else {
                let master = xml(&entries, &rel.part, PM_NS, "sldMaster")?;
                count_drawings(master.root_element(), &mut reader.drawings_left)?;
                let links = relations(&entries, &rel.part)?;
                let mut hash = reader.start_hash();
                hash_xml(&mut hash, master.root_element(), &links, &BTreeSet::new())?;
                hash.token(binding(&links, RT_THEME)?.unwrap_or_default())?;
                if deck
                    .shared
                    .insert(Target::Master(id), hash.finish())
                    .is_some()
                {
                    return Err(invalid());
                }
                deck.master_order.push(id);
            }
        }
        for (part, data) in &entries {
            if part.starts_with("ppt/media/") && !part.ends_with(".rels") {
                let mut hash = reader.start_hash();
                hash.update(data)?;
                deck.shared
                    .insert(Target::Media(part.clone()), hash.finish());
            }
        }
        Ok(deck)
    }

    /// SHA-256 over the exact uncompressed payload of a media part.
    pub fn media_sha256(&self, part: &str) -> Option<[u8; 32]> {
        self.shared.get(&Target::Media(part.to_owned())).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::fixture::{Fixture, MASTER_PART, PRESENTATION_RELS_PART};

    const FIRST: SlideId = SlideId(256);
    const SLIDE: &str = "ppt/slides/slide1.xml";
    const RELS: &str = "ppt/slides/_rels/slide1.xml.rels";
    const MEDIA: &str = "ppt/media/image1.png";
    const CHART: &str = "ppt/charts/chart1.xml";
    const CHART_RELS: &str = "ppt/charts/_rels/chart1.xml.rels";
    const WORKBOOK: &str = "ppt/embeddings/data.xlsx";
    const FRAME: Target = Target::Element(FIRST, ObjectId(5));
    const PAGE: &str = "ppt/notesSlides/notesSlide7.xml";
    const TITLE: Target = Target::Element(FIRST, ObjectId(2));
    const MASTER: Target = Target::Master(2147483648);

    fn deck(f: &Fixture) -> Deck {
        Deck::from_pptx(&f.bytes()).unwrap()
    }

    fn ordered(ids: &[u32]) -> Fixture {
        let mut f = Fixture::without_sections();
        let items: String = ids
            .iter()
            .map(|id| format!(r#"<p:sldId id="{id}" r:id="rId{}"/>"#, id - 254))
            .collect();
        f.set(PRESENTATION, format!(r#"<p:presentation xmlns:p="{PM_NS}" xmlns:r="{R_NS}"><p:sldIdLst>{items}</p:sldIdLst></p:presentation>"#));
        f
    }

    fn rich(value: &str) -> Fixture {
        let mut f = Fixture::standard();
        f.replace(RELS, "</Relationships>", &format!(r#"<Relationship Id="notes" Type="{NOTES}" Target="../notesSlides/notesSlide7.xml"/></Relationships>"#));
        f.set(
            PAGE,
            format!(r#"<p:notes xmlns:p="{PM_NS}" xmlns:a="{}"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>{value}</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"#, crate::ooxml::A_NS),
        );
        f.set(MEDIA, value.as_bytes());
        f.replace(
            MASTER_PART,
            "<p:cSld>",
            &format!(r#"<p:cSld name="{value}">"#),
        );
        f.replace(
            SLIDE,
            "</p:sld>",
            &format!("<p:transition><p:{value}/></p:transition></p:sld>"),
        );
        f
    }

    #[test]
    fn equal_despite_xml_formatting_and_relationship_renumbering() {
        let mut f = Fixture::standard();
        let base = deck(&f);
        f.replace(PRESENTATION_RELS_PART, "rId2", "slideRef");
        f.replace(PRESENTATION, "rId2", "slideRef");
        f.replace(
            SLIDE,
            r#"<p:cNvPr id="2" name="Title 1"/>"#,
            &format!("\n<q:cNvPr xmlns:q=\"{PM_NS}\" name=\"Title 1\" id=\"2\"></q:cNvPr>"),
        );
        assert_eq!(diff_decks(&base, &deck(&f)), DeckDiff::default());
    }

    #[test]
    fn slide_jump_follows_the_listed_id_across_part_swaps() {
        let mut f = ordered(&[256, 257, 258]);
        f.replace(
            SLIDE,
            r#"<p:cNvPr id="2" name="Title 1"/>"#,
            r#"<p:cNvPr id="2" name="Title 1"><a:hlinkClick r:id="jump" action="ppaction://hlinksldjump"/></p:cNvPr>"#,
        );
        f.replace(
            RELS,
            "</Relationships>",
            &format!(
                r#"<Relationship Id="jump" Type="{RT_SLIDE}" Target="slide2.xml"/></Relationships>"#
            ),
        );
        let base = deck(&f);
        let second = "ppt/slides/slide2.xml";
        let third = "ppt/slides/slide3.xml";
        let old_second = f.text(second);
        f.set(second, f.text(third));
        f.set(third, old_second);
        f.replace(PRESENTATION_RELS_PART, "slide2.xml", "swap.xml");
        f.replace(PRESENTATION_RELS_PART, "slide3.xml", "slide2.xml");
        f.replace(PRESENTATION_RELS_PART, "swap.xml", "slide3.xml");
        assert_eq!(
            diff_decks(&base, &deck(&f)),
            DeckDiff {
                changes: BTreeMap::from([(TITLE, Change::Modified)]),
                reordered: BTreeMap::new(),
            }
        );

        f.replace(RELS, "slide2.xml", "slide3.xml");
        assert_eq!(deck(&f), base);
        // The fourth part exists in the archive but has no listed slide ID.
        f.replace(RELS, "slide3.xml", "slide4.xml");
        assert_eq!(Deck::from_pptx(&f.bytes()).unwrap_err(), invalid());
    }

    fn chart_fixture(value: u32) -> Fixture {
        let mut f = ordered(&[256]);
        f.replace(
            SLIDE,
            "</p:spTree>",
            &format!(
                r#"<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="5" name="Chart"/></p:nvGraphicFramePr>
                <a:graphic><a:graphicData uri="{CHART_NS}"><c:chart xmlns:c="{CHART_NS}" r:id="plot"/>
                </a:graphicData></a:graphic></p:graphicFrame></p:spTree>"#
            ),
        );
        f.replace(
            RELS,
            "</Relationships>",
            &format!(
                r#"<Relationship Id="plot" Type="{RT_CHART}" Target="../charts/chart1.xml"/></Relationships>"#
            ),
        );
        f.set(
            CHART,
            format!(
                r#"<c:chartSpace xmlns:c="{CHART_NS}" xmlns:r="{R_NS}">
                <c:chart><c:plotArea><c:barChart><c:ser><c:val><c:numRef>
                <c:numCache><c:pt idx="0"><c:v>{value}</c:v></c:pt></c:numCache>
                </c:numRef></c:val></c:ser></c:barChart></c:plotArea></c:chart>
                <c:externalData r:id="book"/></c:chartSpace>"#
            ),
        );
        f.set(
            CHART_RELS,
            format!(
                r#"<Relationships xmlns="{PKG_REL_NS}">
                <Relationship Id="book" Type="{RT_PACKAGE}" Target="../embeddings/data.xlsx"/>
                </Relationships>"#
            ),
        );
        f.set(WORKBOOK, b"original".as_slice());
        f
    }

    #[test]
    fn chart_cache_and_workbook_edits_belong_to_the_frame() {
        let mut f = chart_fixture(10);
        let base = deck(&f);
        let ours = deck(&chart_fixture(20));
        let theirs = deck(&chart_fixture(30));
        let expected = DeckDiff {
            changes: BTreeMap::from([(FRAME, Change::Modified)]),
            reordered: BTreeMap::new(),
        };
        assert_eq!(diff_decks(&base, &ours), expected);
        assert_eq!(
            detect_conflicts(&base, &ours, &theirs),
            [Conflict {
                target: FRAME,
                kind: ConflictKind::ModifyModify,
            }]
        );
        assert!(detect_conflicts(&base, &ours, &ours).is_empty());

        f.replace(CHART, r#"r:id="book""#, r#"r:id="renumbered""#);
        f.replace(CHART_RELS, r#"Id="book""#, r#"Id="renumbered""#);
        f.replace(CHART, "<c:pt ", "\n    <c:pt ");
        assert_eq!(deck(&f), base);
        f.set(WORKBOOK, b"edited".as_slice());
        assert_eq!(diff_decks(&base, &deck(&f)), expected);
    }

    #[test]
    fn shared_chart_payloads_spend_the_deck_budget_once() {
        let f = chart_fixture(10);
        let mut reader = DeckReader::new(&f.entries);
        let digest = reader.chart(CHART).unwrap();
        let cost = MAX_HASHED_BYTES - reader.hash_bytes_left;
        assert!(cost > f.entries[WORKBOOK].len());

        let mut short = DeckReader::new(&f.entries);
        short.hash_bytes_left = cost - 1;
        assert_eq!(short.chart(CHART).unwrap_err(), limit());

        reader.hash_bytes_left = 0;
        assert_eq!(reader.chart(CHART).unwrap(), digest);
        assert_eq!(
            reader.workbook(WORKBOOK).unwrap(),
            Fingerprint::from(Sha256::digest(b"original"))
        );
    }

    #[test]
    fn chart_relationships_fail_closed() {
        let mut f = chart_fixture(10);
        f.entries.remove(WORKBOOK);
        assert_eq!(
            Deck::from_pptx(&f.bytes()).unwrap_err().code,
            ReadOnlyCode::BrokenRelationship
        );
        f.replace(
            CHART_RELS,
            r#"Id="book""#,
            r#"Id="book" TargetMode="External""#,
        );
        assert_eq!(
            Deck::from_pptx(&f.bytes()).unwrap_err().code,
            ReadOnlyCode::ExternalRelationship
        );
        let mut cycle = chart_fixture(10);
        cycle.replace(CHART_RELS, RT_PACKAGE, RT_CHART);
        cycle.replace(CHART_RELS, "../embeddings/data.xlsx", "chart1.xml");
        assert_eq!(Deck::from_pptx(&cycle.bytes()).unwrap_err(), invalid());
    }

    #[test]
    fn additions_and_deletions_do_not_move_survivors() {
        let a = deck(&ordered(&[256, 257, 259]));
        let b = deck(&ordered(&[257, 258, 259]));
        assert_eq!(
            diff_decks(&a, &b),
            DeckDiff {
                changes: BTreeMap::from([
                    (Target::Slide(FIRST), Change::Deleted),
                    (Target::Slide(SlideId(258)), Change::Added)
                ]),
                reordered: BTreeMap::new(),
            }
        );
    }

    #[test]
    fn independent_slide_order_properties_and_object_edits() {
        let base = deck(&ordered(&[256, 257, 258]));
        let mut f = ordered(&[257, 256, 258]);
        f.replace(SLIDE, "Quarterly Plan", "Revised");
        f.replace(SLIDE, "<p:sld ", r#"<p:sld show="0" "#);
        let next = deck(&f);
        let diff = diff_decks(&base, &next);
        assert_eq!(
            diff.changes,
            BTreeMap::from([
                (TITLE, Change::Modified),
                (Target::Slide(FIRST), Change::Modified)
            ])
        );
        assert_eq!(
            diff.reordered,
            BTreeMap::from([
                (Target::Slide(FIRST), Reorder { from: 0, to: 1 }),
                (Target::Slide(SlideId(257)), Reorder { from: 1, to: 0 }),
            ])
        );
        assert_eq!(diff_decks(&base, &deck(&f)), diff);
    }

    #[test]
    fn master_notes_transition_and_payload_are_independent_and_stable() {
        let a = deck(&rich("fade"));
        let b = deck(&rich("wipe"));
        let targets = [
            Target::SpeakerNotes(FIRST),
            Target::Transition(FIRST),
            MASTER,
            Target::Media(MEDIA.into()),
        ];
        let diff = diff_decks(&a, &b);
        assert_eq!(
            diff.changes,
            targets.clone().map(|k| (k, Change::Modified)).into()
        );
        assert!(diff.reordered.is_empty());
        assert_eq!(a.media_sha256(MEDIA), Some(Sha256::digest(b"fade").into()));
        let c = deck(&rich("push"));
        let expected = targets.map(|target| Conflict {
            target,
            kind: ConflictKind::ModifyModify,
        });
        assert_eq!(detect_conflicts(&a, &b, &c), expected);
        assert_eq!(detect_conflicts(&a, &c, &b), expected);
        assert!(detect_conflicts(&a, &b, &b).is_empty());
        assert!(detect_conflicts(&a, &a, &b).is_empty());
    }

    #[test]
    fn master_order_uses_ids_and_is_separate_from_master_content() {
        let mut f = Fixture::standard();
        let old = deck(&f);
        f.set(
            "ppt/slideMasters/slideMaster2.xml",
            format!(r#"<p:sldMaster xmlns:p="{PM_NS}"/>"#),
        );
        f.replace(PRESENTATION_RELS_PART, "</Relationships>", &format!(
            r#"<Relationship Id="second" Type="{RT_SLIDE_MASTER}" Target="slideMasters/slideMaster2.xml"/></Relationships>"#
        ));
        let first = r#"<p:sldMasterId id="2147483648" r:id="rId1"/>"#;
        let second = r#"<p:sldMasterId id="2147483649" r:id="second"/>"#;
        f.replace(PRESENTATION, first, &format!("{first}{second}"));
        let added = deck(&f);
        let target = Target::Master(2147483649);
        assert_eq!(
            diff_decks(&old, &added).changes,
            BTreeMap::from([(target.clone(), Change::Added)])
        );
        f.replace(
            PRESENTATION,
            &format!("{first}{second}"),
            &format!("{second}{first}"),
        );
        let diff = diff_decks(&added, &deck(&f));
        assert!(diff.changes.is_empty());
        assert_eq!(
            diff.reordered,
            BTreeMap::from([
                (MASTER, Reorder { from: 0, to: 1 }),
                (target, Reorder { from: 1, to: 0 })
            ])
        );
    }

    #[test]
    fn object_order_and_deletion_are_separate_from_slide_properties() {
        let mut f = ordered(&[256]);
        f.set(SLIDE, objects(3));
        let a = deck(&f);
        f.replace(SLIDE, r#"id="2""#, r#"id="5""#);
        f.replace(SLIDE, r#"id="4""#, r#"id="2""#);
        let diff = diff_decks(&a, &deck(&f));
        assert_eq!(
            diff.changes,
            BTreeMap::from([
                (Target::Element(FIRST, ObjectId(4)), Change::Deleted),
                (Target::Element(FIRST, ObjectId(5)), Change::Added)
            ])
        );
        assert_eq!(
            diff.reordered.get(&TITLE),
            Some(&Reorder { from: 0, to: 2 })
        );
        assert_eq!(diff.reordered.len(), 2);
    }

    #[test]
    fn disjoint_edits_on_one_slide_merge_but_divergent_text_does_not() {
        let mut f = rich("fade");
        let base = deck(&f);
        f.replace(SLIDE, "Quarterly Plan", "Left");
        let a = deck(&f);
        let mut other = rich("fade");
        other.replace(PAGE, "fade", "private");
        other.replace(SLIDE, "Editable tail", "Right");
        let b = deck(&other);
        assert!(detect_conflicts(&base, &a, &b).is_empty());
        other.replace(SLIDE, "Quarterly Plan", "Right");
        assert_eq!(
            detect_conflicts(&base, &a, &deck(&other)),
            [Conflict {
                target: TITLE,
                kind: ConflictKind::ModifyModify
            }]
        );
    }

    #[test]
    fn parent_deletion_or_duplicate_addition_subsumes_child_changes() {
        let mut f = ordered(&[256, 257]);
        let original = deck(&f);
        f.replace(SLIDE, "Quarterly Plan", "Revised");
        let edited = deck(&f);
        let missing = deck(&ordered(&[257]));
        assert_eq!(
            detect_conflicts(&original, &edited, &missing),
            [Conflict {
                target: Target::Slide(FIRST),
                kind: ConflictKind::DeleteModify
            }]
        );
        assert_eq!(
            detect_conflicts(&missing, &original, &edited),
            [Conflict {
                target: Target::Slide(FIRST),
                kind: ConflictKind::AddAdd
            }]
        );
        assert!(detect_conflicts(&original, &missing, &missing).is_empty());
        let earlier = deck(&ordered(&[257, 256]));
        assert_eq!(
            detect_conflicts(&missing, &original, &earlier),
            [Conflict {
                target: Target::Slide(FIRST),
                kind: ConflictKind::AddAdd
            }]
        );
    }

    #[test]
    fn reorder_conflicts_use_relative_positions_and_ignore_disjoint_swaps() {
        let base = deck(&ordered(&[256, 257, 258, 259]));
        let left = deck(&ordered(&[257, 256, 258, 259]));
        let right = deck(&ordered(&[256, 258, 257, 259]));
        let disjoint = deck(&ordered(&[256, 257, 259, 258]));
        assert!(detect_conflicts(&base, &left, &disjoint).is_empty());
        assert_eq!(
            detect_conflicts(&base, &left, &right),
            [Conflict {
                target: Target::Slide(SlideId(257)),
                kind: ConflictKind::ReorderReorder
            }]
        );
        let deleted = deck(&ordered(&[256, 258, 259]));
        assert_eq!(
            detect_conflicts(&base, &deleted, &left),
            [Conflict {
                target: Target::Slide(SlideId(257)),
                kind: ConflictKind::DeleteReorder
            }]
        );
        let mut edited = ordered(&[256, 257, 258, 259]);
        edited.replace(SLIDE, "Quarterly Plan", "Edited");
        assert!(detect_conflicts(&base, &left, &deck(&edited)).is_empty());
    }

    #[test]
    fn reserved_slide_ids_cannot_enter_diff_or_playback() {
        for id in [255u32, 2_147_483_648] {
            let mut fixture = ordered(&[256]);
            fixture.replace(PRESENTATION, r#"id="256""#, &format!(r#"id="{id}""#));
            let bytes = fixture.bytes();
            assert_eq!(
                Deck::from_pptx(&bytes).unwrap_err().code,
                ReadOnlyCode::InconsistentPresentation
            );
            assert!(matches!(
                crate::deck_playback_facade::DeckPlayback::from_pptx(&bytes),
                Err(crate::deck_playback_facade::DeckError::Package(
                    ReadOnlyCode::InconsistentPresentation
                ))
            ));
        }
    }

    #[test]
    fn ambiguous_drawing_ids_cannot_enter_diff_or_playback() {
        for props in [
            r#"<p:nvSpPr><p:cNvPr id="2"/><p:cNvPr id="5"/></p:nvSpPr>"#,
            r#"<p:nvSpPr><p:cNvPr id="2"/></p:nvSpPr><p:nvSpPr><p:cNvPr id="5"/></p:nvSpPr>"#,
            r#"<p:extLst><p:cNvPr id="2"/></p:extLst>"#,
        ] {
            let mut fixture = ordered(&[256]);
            fixture.set(
                SLIDE,
                objects(1).replace(r#"<p:nvSpPr><p:cNvPr id="2"/></p:nvSpPr>"#, props),
            );
            let bytes = fixture.bytes();
            assert_eq!(Deck::from_pptx(&bytes).unwrap_err(), invalid());
            assert!(matches!(
                crate::deck_playback_facade::DeckPlayback::from_pptx(&bytes),
                Err(crate::deck_playback_facade::DeckError::Package(
                    ReadOnlyCode::InconsistentPresentation
                ))
            ));
        }
    }

    #[test]
    fn invalid_input_and_ambiguous_identities_are_rejected() {
        assert!(Deck::from_pptx(b"not a package").is_err());
        let mut duplicate = ordered(&[256, 257]);
        duplicate.replace(PRESENTATION, r#"id="257""#, r#"id="256""#);
        assert!(Deck::from_pptx(&duplicate.bytes()).is_err());
        let mut f = Fixture::standard();
        f.replace(SLIDE, r#"id="3""#, r#"id="2""#);
        assert!(Deck::from_pptx(&f.bytes()).is_err());
        let mut broken = rich("fade");
        broken.entries.remove(PAGE);
        assert_eq!(
            Deck::from_pptx(&broken.bytes()).unwrap_err().code,
            ReadOnlyCode::BrokenRelationship
        );
    }

    fn objects(count: usize) -> String {
        let shapes: String = (2..count + 2)
            .map(|id| format!(r#"<p:sp><p:nvSpPr><p:cNvPr id="{id}"/></p:nvSpPr></p:sp>"#))
            .collect();
        format!(
            r#"<p:sld xmlns:p="{PM_NS}"><p:cSld><p:spTree>{shapes}</p:spTree></p:cSld></p:sld>"#
        )
    }

    #[test]
    fn hash_budget_counts_framing_and_each_resolved_relationship() {
        let xml = format!(r#"<a xmlns:r="{R_NS}" r:id="x" r:embed="x"/>"#);
        let doc = Document::parse(&xml).unwrap();
        let rel = Relationship {
            kind: "urn:image".into(),
            part: MEDIA.into(),
        };
        // Two element markers, two attribute markers, and ten framed tokens.
        let expanded = R_NS.len() + rel.kind.len() + rel.part.len();
        let exact = 4 + 10 * 8 + "a".len() + "id".len() + "embed".len() + 2 * expanded;
        let rels = Relations::from([("x".into(), rel)]);
        let entries = Entries::new();
        let mut reader = DeckReader::new(&entries);
        reader.hash_bytes_left = exact;
        fingerprint(doc.root_element(), &rels, &mut reader).unwrap();
        assert_eq!(reader.hash_bytes_left, 0);
        reader.hash_bytes_left = exact - 1;
        assert_eq!(
            fingerprint(doc.root_element(), &rels, &mut reader)
                .unwrap_err()
                .code,
            ReadOnlyCode::LimitExceeded
        );
    }

    #[test]
    fn repeated_namespace_expansion_exhausts_the_deck_hash_budget() {
        // Each slide expands to 32 MiB of namespace bytes alone. Vary the
        // attribute so the archive's compression ratio guard doesn't fire.
        let ns = format!("urn:{}", "x".repeat(1020));
        let nodes: String = (0..32_768).map(|i| format!(r#"<x:a n="{i}"/>"#)).collect();
        let slide = format!(
            r#"<p:sld xmlns:p="{PM_NS}" xmlns:x="{ns}"><p:cSld><p:spTree>{nodes}</p:spTree></p:cSld></p:sld>"#
        );
        let mut f = ordered(&[256, 257]);
        f.set(SLIDE, slide.as_bytes());
        assert!(Deck::from_pptx(&f.bytes()).is_ok());
        f.set("ppt/slides/slide2.xml", slide);
        assert_eq!(Deck::from_pptx(&f.bytes()).unwrap_err(), limit());
    }

    #[test]
    fn budgets_fail_without_truncating_results() {
        let mut f = ordered(&[256]);
        f.set(SLIDE, objects(MAX_ELEMENTS_PER_SLIDE));
        assert_eq!(deck(&f).slides[&FIRST].order.len(), MAX_ELEMENTS_PER_SLIDE);
        let mut reader = DeckReader::new(&f.entries);
        reader.drawings_left = MAX_ELEMENTS_PER_SLIDE - 1;
        assert_eq!(
            read_slide(&mut reader, SLIDE, FIRST, &mut BTreeSet::new())
                .unwrap_err()
                .code,
            ReadOnlyCode::LimitExceeded
        );
        f.set(SLIDE, objects(MAX_ELEMENTS_PER_SLIDE + 1));
        assert_eq!(
            Deck::from_pptx(&f.bytes()).unwrap_err().code,
            ReadOnlyCode::LimitExceeded
        );
        f.replace(
            SLIDE,
            "<p:spTree>",
            r#"<p:spTree><p:grpSp><p:nvGrpSpPr><p:cNvPr id="600"/></p:nvGrpSpPr>"#,
        );
        f.replace(SLIDE, "</p:spTree>", "</p:grpSp></p:spTree>");
        assert_eq!(
            Deck::from_pptx(&f.bytes()).unwrap_err().code,
            ReadOnlyCode::LimitExceeded
        );
        let ids: Vec<_> = (256..=256 + MAX_SLIDES as u32).collect();
        assert_eq!(
            Deck::from_pptx(&ordered(&ids).bytes()).unwrap_err().code,
            ReadOnlyCode::LimitExceeded
        );
    }
}
