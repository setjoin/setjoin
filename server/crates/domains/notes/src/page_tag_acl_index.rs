//! Request-scoped Notes tag projections. Load a bounded, trusted snapshot
//! independently of viewer queries. Supply live access on every projection
//! and never cache a result across requests or grant changes.
#![forbid(unsafe_code)]

use crate::canonical::{CATEGORY_LEN_MAX, CATEGORY_MAX, SUBTREE_MAX};
use crate::notes_workspace_facade::MAX_MAIL_REFS;
use crate::recovery::{PageId, PageKey};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

pub type Id = [u8; 16];
pub const MAX_TAG_DEPTH: usize = 8;
/// Raw tags per visibility scope, before deduplication.
pub const MAX_TAGS: usize = CATEGORY_MAX;
pub const MAX_TAG_BYTES: usize = CATEGORY_LEN_MAX * 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IndexError {
    InvalidSnapshot,
    InvalidTag,
    LimitExceeded,
    Unavailable,
}

/// One current revision from trusted storage. Keep owner annotations out of
/// the page's tag field, including when the owner edits a shared copy.
#[derive(Clone, Copy)]
pub struct PageTags<'a> {
    pub key: PageKey,
    pub revision: i64,
    pub page_tags: &'a [&'a str],
    pub personal_tags: &'a [&'a str],
    /// Opaque note-side references on private originals only.
    pub mail_refs: &'a [Id],
}

/// Bind to one verified principal. Deny missing, stale or failed decisions.
pub trait Access {
    fn actor(&self) -> i64;
    /// Check entitlement, section protection, current revision and page ACL.
    fn can_read_page(&self, key: PageKey, revision: i64) -> bool;
    /// Verify attachment to this page and independent live mail access.
    fn can_read_mail_ref(&self, _key: PageKey, _reference: Id) -> bool {
        false
    }
}

pub struct PageTagAclIndex<'a> {
    pages: &'a [PageTags<'a>],
}

#[derive(Default)]
pub struct TagView {
    pub shared: TagIndex,
    pub owner_private: OwnerPrivateIndex,
}

/// Private originals and the owner's annotations on shared copies. Keep the
/// underlying index private so it cannot be passed to a shared index writer.
#[derive(Default)]
pub struct OwnerPrivateIndex {
    tags: TagIndex,
    mail_backlinks: BTreeMap<Id, Vec<Id>>,
}

impl OwnerPrivateIndex {
    pub fn counts(&self) -> impl Iterator<Item = (&str, usize)> {
        self.tags.counts()
    }

    pub fn pages_for_tag(&self, tag: &str) -> Result<&[Id], IndexError> {
        self.tags.pages_for_tag(tag)
    }

    /// Unknown and inaccessible references both have no matches.
    pub fn pages_for_mail_ref(&self, reference: Id) -> &[Id] {
        self.mail_backlinks
            .get(&reference)
            .map_or(&[], Vec::as_slice)
    }
}

#[derive(Default)]
pub struct TagIndex {
    pages: BTreeMap<String, Vec<Id>>,
}

impl TagIndex {
    /// Canonical paths in lexical order, including all visible ancestors.
    pub fn counts(&self) -> impl Iterator<Item = (&str, usize)> {
        self.pages
            .iter()
            .map(|(tag, ids)| (tag.as_str(), ids.len()))
    }

    /// Each matching page occurs once, including matches through descendants.
    pub fn pages_for_tag(&self, tag: &str) -> Result<&[Id], IndexError> {
        let path = normalize_path(tag)?;
        Ok(self.pages.get(&path).map_or(&[], Vec::as_slice))
    }

    fn add<'a>(&mut self, id: Id, tags: impl Iterator<Item = &'a str>) -> Result<(), IndexError> {
        let mut paths = BTreeSet::new();
        for (index, raw) in tags.enumerate() {
            if index >= MAX_TAGS {
                return Err(IndexError::LimitExceeded);
            }
            let mut path = normalize_path(raw)?;
            while let Some(split) = path.rfind('/') {
                paths.insert(path.clone());
                path.truncate(split);
            }
            paths.insert(path);
        }
        for path in paths {
            self.pages.entry(path).or_default().push(id);
        }
        Ok(())
    }
}

impl<'a> PageTagAclIndex<'a> {
    /// Storage admission only. Never expose the size of a candidate batch or
    /// its admission errors as a viewer query result.
    pub fn new(pages: &'a [PageTags<'a>]) -> Result<Self, IndexError> {
        if pages.len() > SUBTREE_MAX {
            return Err(IndexError::LimitExceeded);
        }
        Ok(Self { pages })
    }

    pub fn project(&self, access: &dyn Access) -> Result<TagView, IndexError> {
        let actor = access.actor();
        if actor <= 0 {
            return Err(IndexError::Unavailable);
        }
        // Denied pages cannot affect duplicate detection, validation, budgets,
        // ordering, ancestor creation or totals. Owners also need live access.
        let mut visible = BTreeMap::new();
        for page in self.pages {
            let key = page.key;
            let id = match key.page {
                PageId::PrivateOriginal(_) if actor != key.owner => continue,
                PageId::PrivateOriginal(id) | PageId::SharedCopy(id) => id,
            };
            if key.owner <= 0 || key.section == [0; 16] || id == [0; 16] || page.revision <= 0 {
                continue;
            }
            if access.can_read_page(key, page.revision) && visible.insert(id, page).is_some() {
                return Err(IndexError::InvalidSnapshot);
            }
        }

        let mut view = TagView::default();
        for (id, page) in visible {
            let private = &mut view.owner_private;
            match page.key.page {
                PageId::SharedCopy(_) => {
                    view.shared.add(id, page.page_tags.iter().copied())?;
                    if actor == page.key.owner {
                        private.tags.add(id, page.personal_tags.iter().copied())?;
                    }
                }
                PageId::PrivateOriginal(_) => {
                    let tags = page.page_tags.iter().chain(page.personal_tags).copied();
                    private.tags.add(id, tags)?;
                    if page.mail_refs.len() > MAX_MAIL_REFS {
                        return Err(IndexError::LimitExceeded);
                    }
                    let mut seen = BTreeSet::new();
                    for &reference in page.mail_refs {
                        if reference != [0; 16]
                            && seen.insert(reference)
                            && access.can_read_mail_ref(page.key, reference)
                        {
                            private
                                .mail_backlinks
                                .entry(reference)
                                .or_default()
                                .push(id);
                        }
                    }
                }
            }
        }
        Ok(view)
    }
}

/// Literal slash separates levels. Normalize case and whitespace per level
/// without compatibility expansions that could introduce new separators.
fn normalize_path(raw: &str) -> Result<String, IndexError> {
    if raw.len() > MAX_TAG_BYTES {
        return Err(IndexError::LimitExceeded);
    }
    if raw.chars().any(|c| {
        c.is_control()
            || matches!(c, '\\' | '\u{061c}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    }) {
        return Err(IndexError::InvalidTag);
    }
    let mut path = String::new();
    for (depth, part) in raw.split('/').enumerate() {
        if depth >= MAX_TAG_DEPTH {
            return Err(IndexError::LimitExceeded);
        }
        let level = part.split_whitespace().collect::<Vec<_>>().join(" ");
        if matches!(level.as_str(), "" | "." | "..") {
            return Err(IndexError::InvalidTag);
        }
        if depth != 0 {
            path.push('/');
        }
        path.extend(level.nfc().flat_map(char::to_lowercase).nfc());
    }
    if path.chars().count() > CATEGORY_LEN_MAX {
        return Err(IndexError::LimitExceeded);
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: i64 = 7;
    const COLLABORATOR: i64 = 9;
    const SHARED: PageTags<'static> = PageTags {
        key: PageKey {
            owner: OWNER,
            section: [1; 16],
            page: PageId::SharedCopy([2; 16]),
        },
        revision: 1,
        page_tags: &["Work/Plan"],
        personal_tags: &["Work/Private"],
        mail_refs: &[[3; 16]],
    };
    const ORIGINAL: PageTags<'static> = PageTags {
        key: PageKey {
            page: PageId::PrivateOriginal([4; 16]),
            ..SHARED.key
        },
        ..SHARED
    };

    struct Grants {
        actor: i64,
        readable: bool,
        mail: bool,
    }

    impl Access for Grants {
        fn actor(&self) -> i64 {
            self.actor
        }

        fn can_read_page(&self, key: PageKey, revision: i64) -> bool {
            self.readable && key.section == SHARED.key.section && revision == 1
        }

        fn can_read_mail_ref(&self, key: PageKey, reference: Id) -> bool {
            assert_eq!(self.actor, OWNER);
            assert_eq!(key, ORIGINAL.key);
            self.mail && reference == [3; 16]
        }
    }

    const VIEWER: Grants = Grants {
        actor: COLLABORATOR,
        readable: true,
        mail: true,
    };

    #[test]
    fn hidden_pages_and_metadata_cannot_change_counts_or_errors() -> Result<(), IndexError> {
        let hidden = PageTags {
            revision: 2,
            page_tags: &["Work/Plan", "Hidden/Child", "bad//path"],
            ..SHARED
        };
        let oversized = ["secret"; MAX_TAGS + 1];
        let refs = [[3; 16]; MAX_MAIL_REFS + 1];
        let pages = [
            hidden,
            ORIGINAL,
            PageTags {
                personal_tags: &oversized,
                mail_refs: &refs,
                ..SHARED
            },
        ];
        let view = PageTagAclIndex::new(&pages)?.project(&VIEWER)?;
        assert_eq!(
            view.shared.counts().collect::<Vec<_>>(),
            [("work", 1), ("work/plan", 1)]
        );
        for path in ["hidden", "work/private", "secret", "absent"] {
            assert!(view.shared.pages_for_tag(path)?.is_empty());
        }
        assert_eq!(view.owner_private.counts().count(), 0);
        assert!(view.owner_private.pages_for_mail_ref([3; 16]).is_empty());
        Ok(())
    }

    #[test]
    fn owning_one_page_does_not_grant_private_access_to_another() -> Result<(), IndexError> {
        let pages = [
            SHARED,
            ORIGINAL,
            PageTags {
                key: PageKey {
                    owner: COLLABORATOR,
                    page: PageId::SharedCopy([6; 16]),
                    ..SHARED.key
                },
                personal_tags: &["Work/Plan"],
                ..SHARED
            },
        ];
        let view = PageTagAclIndex::new(&pages)?.project(&VIEWER)?;
        assert_eq!(view.shared.pages_for_tag("work/plan")?, &[[2; 16], [6; 16]]);
        assert_eq!(view.owner_private.pages_for_tag("work/plan")?, &[[6; 16]]);
        assert!(view.owner_private.pages_for_tag("work/private")?.is_empty());
        assert!(view.owner_private.pages_for_mail_ref([3; 16]).is_empty());
        Ok(())
    }

    #[test]
    fn owner_scopes_and_live_mail_and_page_revocation() -> Result<(), IndexError> {
        let pages = [
            SHARED,
            PageTags {
                mail_refs: &[[3; 16], [3; 16], [5; 16], [0; 16]],
                ..ORIGINAL
            },
        ];
        let index = PageTagAclIndex::new(&pages)?;
        let mut grants = Grants {
            actor: OWNER,
            ..VIEWER
        };
        let view = index.project(&grants)?;
        assert_eq!(view.shared.pages_for_tag("work")?, &[[2; 16]]);
        assert!(view.shared.pages_for_tag("work/private")?.is_empty());
        let private = view.owner_private;
        assert_eq!(private.pages_for_tag("work")?, &[[2; 16], [4; 16]]);
        assert_eq!(private.pages_for_tag("work/plan")?, &[[4; 16]]);
        assert_eq!(private.pages_for_mail_ref([3; 16]), &[[4; 16]]);
        assert!(private.pages_for_mail_ref([5; 16]).is_empty());
        assert!(private.pages_for_mail_ref([0; 16]).is_empty());

        grants.mail = false;
        let revoked = index.project(&grants)?;
        assert!(revoked.owner_private.pages_for_mail_ref([3; 16]).is_empty());
        assert_eq!(revoked.owner_private.counts().count(), 3);
        grants.readable = false;
        for actor in [OWNER, COLLABORATOR] {
            grants.actor = actor;
            let denied = index.project(&grants)?;
            assert_eq!(denied.shared.counts().count(), 0);
            assert_eq!(denied.owner_private.counts().count(), 0);
            assert!(denied.owner_private.mail_backlinks.is_empty());
        }
        Ok(())
    }

    #[test]
    fn canonical_paths_count_distinct_pages_per_level_in_stable_order() -> Result<(), IndexError> {
        let pages = [
            PageTags {
                key: PageKey {
                    page: PageId::SharedCopy([8; 16]),
                    ..SHARED.key
                },
                page_tags: &[
                    "Café",
                    " CAFÉ / 月  報 ",
                    "cafe\u{301}/月\u{3000}報",
                    "Café/日",
                ],
                ..SHARED
            },
            PageTags {
                page_tags: &["café/日/一", "CAFÉ/日", "Cafés"],
                ..SHARED
            },
        ];
        let tags = PageTagAclIndex::new(&pages)?.project(&VIEWER)?.shared;
        assert_eq!(
            tags.counts().collect::<Vec<_>>(),
            [
                ("café", 2),
                ("café/日", 2),
                ("café/日/一", 1),
                ("café/月 報", 1),
                ("cafés", 1)
            ]
        );
        assert_eq!(tags.pages_for_tag("CAFE\u{301} / 日")?, &[[2; 16], [8; 16]]);
        assert_eq!(tags.pages_for_tag("CAFÉ/月 報")?, &[[8; 16]]);
        assert!(tags.pages_for_tag("caf")?.is_empty());
        Ok(())
    }

    #[test]
    fn malformed_levels_and_limits_reject_the_whole_projection() -> Result<(), IndexError> {
        for raw in [
            "",
            " ",
            "/a",
            "a/",
            "a/ /b",
            ".",
            "a/..",
            "a\\b",
            "a\0b",
            "a\u{202e}b",
        ] {
            assert_eq!(normalize_path(raw), Err(IndexError::InvalidTag));
        }
        let deep = ["a"; MAX_TAG_DEPTH].join("/");
        assert_eq!(normalize_path(&deep)?, deep);
        let exact = "𠀀".repeat(CATEGORY_LEN_MAX);
        assert_eq!(normalize_path(&exact)?, exact);
        for raw in [
            format!("{deep}/z"),
            format!("{exact} "),
            "a".repeat(CATEGORY_LEN_MAX + 1),
            "İ".repeat(CATEGORY_LEN_MAX),
        ] {
            assert_eq!(normalize_path(&raw), Err(IndexError::LimitExceeded));
        }
        let tags = ["same"; MAX_TAGS + 1];
        let check = |page_tags: &[&str]| {
            let pages = [PageTags {
                page_tags,
                ..SHARED
            }];
            PageTagAclIndex::new(&pages)?.project(&VIEWER)
        };
        assert_eq!(check(&tags[..MAX_TAGS])?.shared.counts().count(), 1);
        assert!(matches!(check(&tags), Err(IndexError::LimitExceeded)));
        assert!(matches!(
            check(&["ok", "bad//tag"]),
            Err(IndexError::InvalidTag)
        ));
        let pages = [PageTags {
            personal_tags: &tags[..MAX_TAGS],
            ..ORIGINAL
        }];
        assert!(matches!(
            PageTagAclIndex::new(&pages)?.project(&Grants {
                actor: OWNER,
                ..VIEWER
            }),
            Err(IndexError::LimitExceeded)
        ));
        Ok(())
    }

    #[test]
    fn invalid_principals_ambiguous_pages_and_excess_input_fail_closed() -> Result<(), IndexError> {
        let pages = [SHARED, SHARED];
        let index = PageTagAclIndex::new(&pages)?;
        assert!(matches!(
            index.project(&VIEWER),
            Err(IndexError::InvalidSnapshot)
        ));
        assert!(matches!(
            index.project(&Grants { actor: 0, ..VIEWER }),
            Err(IndexError::Unavailable)
        ));
        assert!(matches!(
            PageTagAclIndex::new(&vec![SHARED; SUBTREE_MAX + 1]),
            Err(IndexError::LimitExceeded)
        ));
        let refs = [[3; 16]; MAX_MAIL_REFS + 1];
        let pages = [PageTags {
            mail_refs: &refs,
            ..ORIGINAL
        }];
        let index = PageTagAclIndex::new(&pages)?;
        assert!(matches!(
            index.project(&Grants {
                actor: OWNER,
                ..VIEWER
            }),
            Err(IndexError::LimitExceeded)
        ));
        Ok(())
    }
}
