//! In-memory export of a trusted Notes tree and current page revisions.
//! Supply fresh grants bound to the verified actor and intended recipients.
//! Write only the projected JSON and authorized attachment bytes. Resolve each
//! attachment again at download time and enforce its planned length.
#![forbid(unsafe_code)]

use crate::canonical::{
    self, NotesError, CONTENT_BYTES_MAX, FILES_MAX, PAGE_DEPTH_MAX, SUBTREE_MAX, TITLE_MAX,
    UPLOAD_BYTES_MAX,
};
use crate::recovery::Protection;
use crate::uuid_text;
use serde_json::{Map, Value};
use setjoin_contracts::json::parse_json;
use std::collections::{BTreeMap, BTreeSet};

pub type Id = [u8; 16];

pub const MAX_SECTIONS: usize = SUBTREE_MAX;
pub const MAX_PAGES: usize = SUBTREE_MAX;
pub const MAX_ATTACHMENTS: usize = 1_000;
/// Uncompressed page JSON plus all attachment payloads, excluding archive framing.
pub const MAX_BYTES: u64 = UPLOAD_BYTES_MAX;
const MAX_MAIL_REFS: usize = 50;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Notebook,
    Section(Id),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audience {
    Owner,
    Shared,
    External,
}

/// Each decision covers export to this audience, including any required
/// sharing consent. A page grant alone never authorizes downloads or mail.
pub trait Access {
    fn actor(&self) -> i64;
    fn can_export_page(
        &self,
        notebook: Id,
        section: Id,
        page: Id,
        revision: i64,
        audience: Audience,
    ) -> bool;
    fn can_export_attachment(&self, page: Id, attachment: Id, audience: Audience) -> bool;
    fn can_read_mail(&self, page: Id, reference: Id) -> bool;
}

pub struct Notebook<'a> {
    pub id: Id,
    pub owner: i64,
    pub shared: bool,
    pub sections: &'a [Section<'a>],
}

pub struct Section<'a> {
    pub id: Id,
    pub position: i64,
    pub title: &'a str,
    pub protection: Protection,
    pub pages: &'a [Page<'a>],
}

pub struct Page<'a> {
    pub id: Id,
    pub parent: Option<Id>,
    pub position: i64,
    pub revision: i64,
    pub title: &'a str,
    /// A single v1 body, never a page detail envelope.
    pub content_json: &'a [u8],
    pub attachments: &'a [Attachment<'a>],
    /// Opaque note-side IDs only. Resolved mail metadata stays at its source.
    pub mail_refs: &'a [Id],
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    pub id: Id,
    pub filename: &'a str,
    pub size_bytes: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PlannedAttachment {
    pub id: Id,
    pub entry_name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct PlannedPage {
    pub id: Id,
    pub entry_name: String,
    pub json: Vec<u8>,
    pub attachments: Vec<PlannedAttachment>,
}

#[derive(Debug, Eq, PartialEq)]
pub struct ExportPlan {
    pub pages: Vec<PlannedPage>,
    pub attachment_count: usize,
    pub total_bytes: u64,
}

fn charge(total: &mut u64, bytes: u64) -> Result<(), NotesError> {
    *total = total
        .checked_add(bytes)
        .filter(|n| *n <= MAX_BYTES)
        .ok_or(NotesError::DocumentTooLarge)?;
    Ok(())
}

fn title(raw: &str) -> Result<String, NotesError> {
    if raw.len() > TITLE_MAX * 4 {
        return Err(NotesError::InvalidTitle);
    }
    canonical::normalize_title(raw)
}

// Positions are unique only among siblings. Validate ancestry separately
// from display order since a child can precede its parent in notes_tree.
fn validate_tree(pages: &[Page<'_>], seen: &mut BTreeSet<Id>) -> Result<(), NotesError> {
    let mut parents = BTreeMap::new();
    let mut positions = BTreeSet::new();
    for page in pages {
        if page.id == [0; 16]
            || page.revision <= 0
            || page.position < 0
            || !seen.insert(page.id)
            || !positions.insert((page.parent, page.position))
        {
            return Err(NotesError::InvalidRequest);
        }
        parents.insert(page.id, page.parent);
    }
    for page in pages {
        let mut next = page.parent;
        for _ in 1..PAGE_DEPTH_MAX {
            let Some(parent) = next else { break };
            next = *parents.get(&parent).ok_or(NotesError::InvalidMove)?;
        }
        if next.is_some() {
            // Cycles also fail this bounded walk.
            return Err(NotesError::SubtreeLimit);
        }
    }
    Ok(())
}

struct Planner<'a> {
    access: &'a dyn Access,
    audience: Audience,
    attachment_ids: BTreeSet<Id>,
    total_bytes: u64,
}

impl Planner<'_> {
    fn attachments(
        &mut self,
        page: &Page<'_>,
        stem: &str,
    ) -> Result<(Vec<PlannedAttachment>, Value), NotesError> {
        if page.attachments.len() > FILES_MAX {
            return Err(NotesError::DocumentTooLarge);
        }
        let mut files = page.attachments.to_vec();
        files.sort_unstable_by_key(|file| file.id);
        let mut planned = Vec::new();
        let mut metadata = Vec::new();
        for (index, file) in files.iter().enumerate() {
            if self.attachment_ids.len() >= MAX_ATTACHMENTS {
                return Err(NotesError::DocumentTooLarge);
            }
            if file.id == [0; 16] || !self.attachment_ids.insert(file.id) {
                return Err(NotesError::InvalidRequest);
            }
            if !self
                .access
                .can_export_attachment(page.id, file.id, self.audience)
            {
                return Err(NotesError::NotFound);
            }
            if file.size_bytes == 0
                || file.filename.len() > 255 * 4
                || !canonical::valid_filename(file.filename)
                || file.filename.contains(':')
            {
                return Err(NotesError::InvalidRequest);
            }
            charge(&mut self.total_bytes, file.size_bytes)?;
            // Only generated ASCII ordinals enter paths. Even identical display
            // names, device names and encoded separators cannot alias an entry.
            let entry_name = format!("{stem}-file-{index:02}.bin");
            metadata.push(Value::Object(Map::from_iter([
                ("entry".into(), Value::String(entry_name.clone())),
                ("filename".into(), Value::from(file.filename)),
                ("sizeBytes".into(), Value::from(file.size_bytes)),
            ])));
            planned.push(PlannedAttachment {
                id: file.id,
                entry_name,
                size_bytes: file.size_bytes,
            });
        }
        Ok((planned, Value::Array(metadata)))
    }

    fn page(
        &mut self,
        notebook: &Notebook<'_>,
        section: &Section<'_>,
        section_title: &str,
        page: &Page<'_>,
        index: usize,
    ) -> Result<PlannedPage, NotesError> {
        if !self.access.can_export_page(
            notebook.id,
            section.id,
            page.id,
            page.revision,
            self.audience,
        ) {
            return Err(NotesError::NotFound);
        }
        if page.content_json.len() > CONTENT_BYTES_MAX {
            return Err(NotesError::DocumentTooLarge);
        }
        let body: Value = parse_json(page.content_json).map_err(|_| NotesError::InvalidDocument)?;
        canonical::validate_content(&body)?;
        canonical::search_text(&body)?;

        let stem = format!("page-{index:04}");
        let (attachments, metadata) = self.attachments(page, &stem)?;
        let mut fields = Map::from_iter([
            ("id".into(), Value::String(uuid_text(page.id))),
            ("sectionId".into(), Value::String(uuid_text(section.id))),
            ("sectionTitle".into(), Value::from(section_title)),
            (
                "parentPageId".into(),
                Value::from(page.parent.map(uuid_text)),
            ),
            ("title".into(), Value::String(title(page.title)?)),
            ("revision".into(), Value::from(page.revision)),
            ("content".into(), body),
            ("attachments".into(), metadata),
        ]);

        // Never inspect, resolve, count or emit references across the boundary.
        if self.audience == Audience::Owner && !notebook.shared {
            if page.mail_refs.len() > MAX_MAIL_REFS {
                return Err(NotesError::DocumentTooLarge);
            }
            let mut ids = BTreeSet::new();
            for &id in page.mail_refs {
                if id == [0; 16] || !ids.insert(id) {
                    return Err(NotesError::InvalidRequest);
                }
                if !self.access.can_read_mail(page.id, id) {
                    return Err(NotesError::NotFound);
                }
            }
            if !ids.is_empty() {
                let refs = ids
                    .into_iter()
                    .map(|id| Value::String(uuid_text(id)))
                    .collect();
                fields.insert("mailRefs".into(), Value::Array(refs));
            }
        }
        let json = serde_json::to_vec(&fields).map_err(|_| NotesError::InvalidDocument)?;
        let size = u64::try_from(json.len()).map_err(|_| NotesError::DocumentTooLarge)?;
        charge(&mut self.total_bytes, size)?;
        Ok(PlannedPage {
            id: page.id,
            entry_name: format!("{stem}.json"),
            json,
            attachments,
        })
    }
}

/// Plan every page in the selected scope or fail without a partial plan.
/// Match notes_tree's flat (position, UUID) order at both levels. Preserve
/// parent IDs in JSON. Empty scopes and missing sections return NotFound.
pub fn plan_export(
    notebook: &Notebook<'_>,
    scope: Scope,
    audience: Audience,
    access: &dyn Access,
) -> Result<ExportPlan, NotesError> {
    let actor = access.actor();
    if notebook.id == [0; 16]
        || notebook.owner <= 0
        || actor <= 0
        || (actor != notebook.owner && (!notebook.shared || audience == Audience::Owner))
    {
        return Err(NotesError::NotFound);
    }
    if notebook.sections.len() > MAX_SECTIONS {
        return Err(NotesError::SubtreeLimit);
    }
    let mut sections = Vec::new();
    let mut ids = BTreeSet::new();
    let mut positions = BTreeSet::new();
    let mut count = 0usize;
    for section in notebook.sections {
        if section.id == [0; 16] || !ids.insert(section.id) {
            return Err(NotesError::InvalidRequest);
        }
        if matches!(scope, Scope::Section(id) if id != section.id) {
            continue;
        }
        if section.position < 0 || !positions.insert(section.position) {
            return Err(NotesError::InvalidRequest);
        }
        match section.protection {
            Protection::Open => {}
            Protection::UnlockedFor(id) if id == actor => {}
            _ => return Err(NotesError::NotFound),
        }
        count = count
            .checked_add(section.pages.len())
            .filter(|n| *n <= MAX_PAGES)
            .ok_or(NotesError::SubtreeLimit)?;
        sections.push(section);
    }
    if count == 0 {
        return Err(NotesError::NotFound);
    }

    let mut planner = Planner {
        access,
        audience,
        attachment_ids: BTreeSet::new(),
        total_bytes: 0,
    };
    let mut pages = Vec::with_capacity(count);
    let mut page_ids = BTreeSet::new();
    sections.sort_unstable_by_key(|s| (s.position, s.id));
    for section in sections {
        let section_title = title(section.title)?;
        if section_title.is_empty() {
            return Err(NotesError::InvalidTitle);
        }
        validate_tree(section.pages, &mut page_ids)?;
        let mut ordered: Vec<_> = section.pages.iter().collect();
        ordered.sort_unstable_by_key(|page| (page.position, page.id));
        for page in ordered {
            pages.push(planner.page(notebook, section, &section_title, page, pages.len())?);
        }
    }
    Ok(ExportPlan {
        pages,
        attachment_count: planner.attachment_ids.len(),
        total_bytes: planner.total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Grants {
        actor: i64,
        downloads: bool,
        mail: Option<bool>,
    }

    const OWNER: Grants = Grants {
        actor: 1,
        downloads: true,
        mail: None,
    };

    impl Access for Grants {
        fn actor(&self) -> i64 {
            self.actor
        }

        fn can_export_page(&self, book: Id, _: Id, _: Id, revision: i64, _: Audience) -> bool {
            book == [10; 16] && revision == 1
        }

        fn can_export_attachment(&self, _: Id, _: Id, _: Audience) -> bool {
            self.downloads
        }

        fn can_read_mail(&self, _: Id, _: Id) -> bool {
            self.mail.expect("shared exports must not resolve mail")
        }
    }

    fn page<'a>(n: u8) -> Page<'a> {
        Page {
            id: [n; 16],
            parent: None,
            position: n.into(),
            revision: 1,
            title: "Title",
            content_json: br#"{"type":"doc","content":[]}"#,
            attachments: &[],
            mail_refs: &[],
        }
    }

    fn section<'a>(n: u8, pages: &'a [Page<'a>]) -> Section<'a> {
        Section {
            id: [n; 16],
            position: n.into(),
            title: "Section",
            protection: Protection::Open,
            pages,
        }
    }

    fn book<'a>(sections: &'a [Section<'a>]) -> Notebook<'a> {
        Notebook {
            id: [10; 16],
            owner: 1,
            shared: false,
            sections,
        }
    }

    fn export(pages: &[Page<'_>]) -> Result<ExportPlan, NotesError> {
        plan_export(
            &book(&[section(1, pages)]),
            Scope::Notebook,
            Audience::Owner,
            &OWNER,
        )
    }

    fn file(n: u8) -> Attachment<'static> {
        Attachment {
            id: [n; 16],
            filename: "same.txt",
            size_bytes: 7,
        }
    }

    #[test]
    fn flat_tree_order_matches_position_then_uuid_even_across_parents() {
        let mut pages = [
            Page {
                position: 9,
                ..page(2)
            },
            Page {
                parent: Some([2; 16]),
                position: 1,
                ..page(3)
            },
            Page {
                position: 1,
                ..page(4)
            },
        ];
        let other = [page(1)];
        let mut sections = [
            Section {
                position: 20,
                ..section(1, &other)
            },
            Section {
                position: 10,
                ..section(2, &pages)
            },
        ];
        let plan = |sections: &[Section<'_>], scope| {
            plan_export(&book(sections), scope, Audience::Owner, &OWNER).unwrap()
        };
        let all = plan(&sections, Scope::Notebook);
        assert_eq!(
            all.pages.iter().map(|p| p.id).collect::<Vec<_>>(),
            [[3; 16], [4; 16], [2; 16], [1; 16]]
        );
        let first: Value = parse_json(&all.pages[0].json).unwrap();
        assert_eq!(first["parentPageId"], uuid_text([2; 16]));
        sections.reverse();
        assert_eq!(plan(&sections, Scope::Notebook), all);
        let selected = plan(&sections, Scope::Section([1; 16]));
        assert_eq!(selected.pages.len(), 1);
        assert_eq!(selected.pages[0].id, [1; 16]);
        pages.reverse();
        let reversed = plan(&[section(2, &pages)], Scope::Notebook);
        assert_eq!(reversed.pages, all.pages[..3]);
    }

    #[test]
    fn shared_and_external_plans_are_identical_with_or_without_mail() {
        let refs = [[47; 16]];
        let pages = [Page {
            mail_refs: &refs,
            ..page(1)
        }];
        let sections = [section(1, &pages)];
        let mut notebook = book(&sections);
        let clean = export(&[page(1)]).unwrap();
        for audience in [Audience::Shared, Audience::External] {
            let plan = plan_export(&notebook, Scope::Notebook, audience, &OWNER).unwrap();
            assert_eq!(plan, clean);
            let json: Value = parse_json(&plan.pages[0].json).unwrap();
            assert!(json.get("mailRefs").is_none());
        }
        let allowed = Grants {
            mail: Some(true),
            ..OWNER
        };
        let private = plan_export(&notebook, Scope::Notebook, Audience::Owner, &allowed).unwrap();
        let json: Value = parse_json(&private.pages[0].json).unwrap();
        assert_eq!(json["mailRefs"][0], uuid_text(refs[0]));
        let denied = Grants {
            mail: Some(false),
            ..OWNER
        };
        assert_eq!(
            plan_export(&notebook, Scope::Notebook, Audience::Owner, &denied),
            Err(NotesError::NotFound)
        );
        notebook.shared = true;
        assert_eq!(
            plan_export(&notebook, Scope::Notebook, Audience::Owner, &OWNER),
            Ok(clean)
        );
        let member = Grants { actor: 2, ..OWNER };
        assert_eq!(
            plan_export(&notebook, Scope::Notebook, Audience::Owner, &member),
            Err(NotesError::NotFound)
        );
    }

    #[test]
    fn body_cannot_smuggle_mail_metadata_or_duplicate_keys() {
        for content_json in [
            br#"{"type":"doc","content":[],"mailRefs":[{"messageId":5}]}"#.as_slice(),
            br#"{"type":"doc","content":[{"type":"paragraph","mail_ref":"secret"}]}"#,
            br#"{"type":"doc","content":[],"content":[]}"#,
        ] {
            let pages = [Page {
                content_json,
                ..page(1)
            }];
            assert_eq!(
                plan_export(
                    &book(&[section(1, &pages)]),
                    Scope::Notebook,
                    Audience::External,
                    &OWNER
                ),
                Err(NotesError::InvalidDocument)
            );
        }
        let oversized = vec![b' '; CONTENT_BYTES_MAX + 1];
        assert_eq!(
            export(&[Page {
                content_json: &oversized,
                ..page(1)
            }]),
            Err(NotesError::DocumentTooLarge)
        );
    }

    #[test]
    fn no_fallback_or_partial_plan_on_missing_locked_or_stale_data() {
        let first = [page(1)];
        let last = [Page {
            revision: 2,
            ..page(2)
        }];
        let sections = [
            section(1, &first),
            Section {
                protection: Protection::Locked,
                ..section(2, &last)
            },
        ];
        let notebook = book(&sections);
        for scope in [
            Scope::Notebook,
            Scope::Section([2; 16]),
            Scope::Section([3; 16]),
        ] {
            assert_eq!(
                plan_export(&notebook, scope, Audience::Owner, &OWNER),
                Err(NotesError::NotFound)
            );
        }
        assert_eq!(
            plan_export(&notebook, Scope::Section([1; 16]), Audience::Owner, &OWNER),
            export(&first)
        );
        assert_eq!(export(&last), Err(NotesError::NotFound));
        assert_eq!(export(&[]), Err(NotesError::NotFound));
    }

    #[test]
    fn malformed_or_too_deep_trees_fail_closed() {
        assert_eq!(export(&[page(1), page(1)]), Err(NotesError::InvalidRequest));
        assert_eq!(
            export(&[Page {
                parent: Some([2; 16]),
                ..page(1)
            }]),
            Err(NotesError::InvalidMove)
        );
        let cycle = [
            Page {
                parent: Some([2; 16]),
                ..page(1)
            },
            Page {
                parent: Some([1; 16]),
                ..page(2)
            },
        ];
        assert_eq!(export(&cycle), Err(NotesError::SubtreeLimit));
        let mut deep = vec![page(1)];
        for i in 2..=9 {
            deep.push(Page {
                parent: Some([i - 1; 16]),
                ..page(i)
            });
        }
        assert!(export(&deep[..PAGE_DEPTH_MAX]).is_ok());
        assert_eq!(export(&deep), Err(NotesError::SubtreeLimit));
    }

    #[test]
    fn entry_names_are_generated_and_files_need_separate_grants() {
        let files = [file(2), file(1)];
        let pages = [Page {
            title: "../CON",
            attachments: &files,
            ..page(1)
        }];
        let plan = export(&pages).unwrap();
        let entry = &plan.pages[0];
        assert_eq!(entry.entry_name, "page-0000.json");
        assert_eq!(entry.attachments[0].id, [1; 16]);
        assert_eq!(entry.attachments[0].entry_name, "page-0000-file-00.bin");
        assert_eq!(entry.attachments[1].entry_name, "page-0000-file-01.bin");
        assert_eq!(plan.attachment_count, 2);
        assert_eq!(plan.total_bytes, entry.json.len() as u64 + 14);
        let denied = Grants {
            downloads: false,
            ..OWNER
        };
        assert_eq!(
            plan_export(
                &book(&[section(1, &pages)]),
                Scope::Notebook,
                Audience::Shared,
                &denied
            ),
            Err(NotesError::NotFound)
        );
        for filename in [
            "",
            "..",
            "../escape",
            r"..\escape",
            "/absolute",
            "a:b",
            "x\0y",
        ] {
            let files = [Attachment {
                filename,
                ..file(1)
            }];
            assert_eq!(
                export(&[Page {
                    attachments: &files,
                    ..page(1)
                }]),
                Err(NotesError::InvalidRequest)
            );
        }
    }

    #[test]
    fn aggregate_attachment_limit_counts_across_pages() {
        let files: Vec<_> = (1..=MAX_ATTACHMENTS + 1)
            .map(|i| Attachment {
                id: (i as u128).to_be_bytes(),
                ..file(1)
            })
            .collect();
        let pages = |files: &[Attachment<'static>]| {
            let batch: Vec<_> = files
                .chunks(FILES_MAX)
                .enumerate()
                .map(|(index, attachments)| Page {
                    id: ((index + 1) as u128).to_be_bytes(),
                    position: index as i64,
                    attachments,
                    ..page(1)
                })
                .collect();
            export(&batch)
        };
        assert_eq!(
            pages(&files[..MAX_ATTACHMENTS]).unwrap().attachment_count,
            MAX_ATTACHMENTS
        );
        assert_eq!(pages(&files), Err(NotesError::DocumentTooLarge));
    }

    #[test]
    fn page_file_and_aggregate_byte_limits_are_enforced() {
        let many: Vec<_> = (0..=MAX_PAGES).map(|_| page(1)).collect();
        assert_eq!(export(&many), Err(NotesError::SubtreeLimit));
        let files = [file(1); FILES_MAX + 1];
        assert_eq!(
            export(&[Page {
                attachments: &files,
                ..page(1)
            }]),
            Err(NotesError::DocumentTooLarge)
        );
        let files = [file(1); 2];
        assert_eq!(
            export(&[Page {
                attachments: &files,
                ..page(1)
            }]),
            Err(NotesError::InvalidRequest)
        );
        for size_bytes in [MAX_BYTES, u64::MAX] {
            let files = [Attachment {
                size_bytes,
                ..file(1)
            }];
            assert_eq!(
                export(&[
                    page(1),
                    Page {
                        attachments: &files,
                        ..page(2)
                    }
                ]),
                Err(NotesError::DocumentTooLarge)
            );
        }
        let mut total = MAX_BYTES - 1;
        assert_eq!(charge(&mut total, 1), Ok(()));
        assert_eq!(charge(&mut total, 1), Err(NotesError::DocumentTooLarge));
    }
}
